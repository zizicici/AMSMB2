//
//  Stream.swift
//  AMSMB2
//
//  Created by Amir Abbas on 10/14/24.
//  Copyright © 2024 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation

extension Stream {
    func withOpenStream(_ handler: () throws -> Void) throws {
        let shouldCloseStream = streamStatus == .notOpen
        if shouldCloseStream {
            open()
        }
        defer {
            if shouldCloseStream {
                close()
            }
        }
        if streamStatus == .error { throw streamError ?? POSIXError(.EIO) }
        try handler()
    }
    

}

extension InputStream {
    func read(into data: inout Data) throws -> Int {
        let count = data.withUnsafeMutableBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            guard let address = bytes.baseAddress else { return 0 }
            return read(address, maxLength: bytes.count)
        }
        guard count >= 0, count <= data.count else {
            throw streamError ?? POSIXError(.ioError, description: "Input stream could not complete the read.")
        }
        return count
    }
}

extension OutputStream {
    func copyContents(length: Int64, chunkSize: Int, read: (Int) throws -> Data,
                      progress: SMB2Manager.ReadProgressHandler) throws {
        func readChunk(remaining: Int64) throws -> Data {
            try read(Int(min(remaining, Int64(chunkSize))))
        }

        // Opening a file output stream truncates it. The first read can fail
        // even after the server has opened the source and returned its size.
        var data = length > 0 ? try readChunk(remaining: length) : Data()
        try withOpenStream {
            var written: Int64 = 0
            while !data.isEmpty {
                try writeAll(data)
                written += Int64(data.count)
                guard progress?(written, length) != false, written < length else { break }
                data = try readChunk(remaining: length - written)
            }
        }
    }

    func writeAll(_ data: Data) throws {
        try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let bytes = raw.bindMemory(to: UInt8.self)
            guard let start = bytes.baseAddress else { return }
            var offset = 0
            while offset < bytes.count {
                let remaining = bytes.count - offset
                let count = write(start.advanced(by: offset), maxLength: remaining)
                guard count > 0, count <= remaining else {
                    throw streamError ?? POSIXError(.ioError, description: "Output stream could not complete the write.")
                }
                offset += count
            }
        }
    }
}

extension AsyncThrowingStream where Element == Data, Failure == any Error {
    init(url: URL, chunkSize: Int = 1_048_576) {
        self.init { continuation in
            do {
                let fileHandle = try FileHandle(forReadingFrom: url)
                defer {
                    try? fileHandle.close()
                }

                while true {
                    let data: Data?
                    if #available(macOS 10.15.4, iOS 13.4, watchOS 6.2, tvOS 13.4, *) {
                        data = try fileHandle.read(upToCount: chunkSize)
                    } else {
                        data = fileHandle.readData(ofLength: chunkSize)
                    }
                    if let data = data, !data.isEmpty {
                        continuation.yield(data)
                    } else {
                        break
                    }
                }
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
    }
    

}

/// A ring for ordinary chunks. An oversized element occupies the buffer by
/// itself until drained, without being copied into a second allocation.
struct SMB2UploadBuffer {
    let highWaterMark: Int
    private var storage = Data()
    private var start = 0
    private(set) var count = 0
    var capacity: Int { storage.count }

    init(highWaterMark: Int = 4 << 20) {
        self.highWaterMark = highWaterMark
    }

    func hasSpace(for nextCount: Int?) -> Bool {
        if count == 0 { return true }
        guard capacity <= highWaterMark else { return false }
        if let nextCount { return nextCount <= highWaterMark - count }
        return count < highWaterMark
    }

    mutating func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        // Ordinary Data slices can point into a much larger producer allocation.
        // Only borrow an element when it must occupy the buffer by itself.
        if count == 0, chunk.count > highWaterMark {
            storage = chunk
            start = 0
            count = chunk.count
            return
        }
        let required = count + chunk.count
        if required > capacity {
            var larger = Data(count: min(highWaterMark, max(required, capacity * 2)))
            if count > 0 {
                larger.withUnsafeMutableBytes { copyPrefix(to: $0.baseAddress!, length: count) }
            }
            storage = larger
            start = 0
        }
        let tail = (start + count) % capacity
        let first = min(chunk.count, capacity - tail)
        chunk.withUnsafeBytes { source in
            storage.withUnsafeMutableBytes { target in
                target.baseAddress!.advanced(by: tail).copyMemory(from: source.baseAddress!, byteCount: first)
                if first < chunk.count {
                    target.baseAddress!.copyMemory(from: source.baseAddress!.advanced(by: first), byteCount: chunk.count - first)
                }
            }
        }
        count = required
    }

    mutating func read(into buffer: UnsafeMutablePointer<UInt8>, maxLength: Int) -> (count: Int, discarded: Data?) {
        let length = min(count, maxLength)
        guard length > 0 else { return (0, nil) }
        copyPrefix(to: buffer, length: length)
        count -= length
        if count == 0 {
            start = 0
            if capacity > highWaterMark {
                let discarded = storage
                storage = Data()
                return (length, discarded)
            }
        } else {
            start = (start + length) % capacity
        }
        return (length, nil)
    }

    private func copyPrefix(to destination: UnsafeMutableRawPointer, length: Int) {
        guard length > 0 else { return }
        let first = min(length, capacity - start)
        storage.withUnsafeBytes { raw in
            destination.copyMemory(from: raw.baseAddress!.advanced(by: start), byteCount: first)
            if first < length {
                destination.advanced(by: first).copyMemory(from: raw.baseAddress!, byteCount: length - first)
            }
        }
    }
}

public class AsyncInputStream<Seq>: InputStream, @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
    private var makeIterator: (@Sendable () -> Seq.AsyncIterator)?
    private let spaceAvailable = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    private var producer: Task<Void, Never>?
    private let condition = NSCondition()

    // All guarded by `condition`.
    private var buffer = SMB2UploadBuffer()
    private var isProducerFinished = false
    private var producerError: (any Error)?
    private var status: Stream.Status = .notOpen
    private var theError: (any Error)?

    init(stream: Seq) where Seq: Sendable {
        makeIterator = { stream.makeAsyncIterator() }
        super.init(data: Data())
    }

    deinit {
        producer?.cancel()
    }

    override public var streamStatus: Stream.Status {
        condition.lock()
        defer { condition.unlock() }
        return status
    }

    override public var streamError: (any Error)? {
        condition.lock()
        defer { condition.unlock() }
        return theError
    }

    override public func open() {
        condition.lock()
        if status == .notOpen, let makeIterator {
            self.makeIterator = nil
            status = .open
            producer = prefetchData(makeIterator)
        }
        condition.unlock()
    }

    override public func close() {
        close(error: nil)
    }

    func cancel() {
        close(error: CancellationError())
    }

    private func close(error: (any Error)?) {
        condition.lock()
        if let error { theError = error }
        status = .closed
        let discarded = (buffer, makeIterator)
        buffer = SMB2UploadBuffer()
        let task = producer
        makeIterator = nil
        producer = nil
        condition.broadcast()
        condition.unlock()
        // A borrowed element can have a producer-provided deallocator.
        withExtendedLifetime(discarded) {}
        // Cancellation can synchronously invoke an upstream termination handler.
        spaceAvailable.continuation.finish()
        task?.cancel()
    }

    override public func read(_ buffer: UnsafeMutablePointer<UInt8>, maxLength len: Int) -> Int {
        var discarded: Data?
        condition.lock()
        defer {
            condition.unlock()
            withExtendedLifetime(discarded) {}
        }
        guard len > 0 else { return 0 }

        while true {
            switch status {
            case .notOpen, .opening, .closed, .error:
                return -1
            case .atEnd:
                return 0
            case .open, .reading, .writing:
                break
            @unknown default:
                return -1
            }

            let count: Int
            (count, discarded) = self.buffer.read(into: buffer, maxLength: len)
            if count > 0 {
                if self.buffer.count == 0, isProducerFinished {
                    if let error = producerError {
                        theError = error
                        status = .error
                    } else {
                        status = .atEnd
                    }
                }
                spaceAvailable.continuation.yield(())
                return count
            }

            // Buffer drained. Block until the producer delivers, finishes or
            // fails; EOF must never be reported while the sequence can still
            // yield.
            if isProducerFinished {
                if let error = producerError {
                    theError = error
                    status = .error
                    return -1
                }
                status = .atEnd
                return 0
            }
            condition.wait()
        }
    }

    override public var hasBytesAvailable: Bool {
        condition.lock()
        defer { condition.unlock() }
        return buffer.count > 0 || (!isProducerFinished && status == .open)
    }

    // Synchronous helpers so NSCondition stays out of async contexts.

    private func prefetchHasSpace(for count: Int?) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        return buffer.hasSpace(for: count)
    }

    private func prepareForAppend(_ chunk: Data) -> (chunk: Data, mustWait: Bool) {
        condition.lock()
        let mustWait = !buffer.hasSpace(for: chunk.count)
        let copy = mustWait && chunk.count <= buffer.highWaterMark
        condition.unlock()
        // A short prefix may share its producer's entire allocation. Detach it
        // before a slow reader makes us suspend with that prefix outstanding.
        if copy { return (chunk.withUnsafeBytes { Data($0) }, true) }
        return (chunk, mustWait)
    }

    /// Appends a chunk, waking a blocked reader. Returns false when the
    /// stream was closed and the chunk is dropped.
    private func prefetchAppend(_ chunk: Data) -> Bool {
        condition.lock()
        defer {
            condition.unlock()
            withExtendedLifetime(chunk) {}
        }
        guard status != .closed else { return false }
        buffer.append(chunk)
        condition.broadcast()
        return true
    }

    private func producerDidFinish(error: (any Error)?) {
        condition.lock()
        defer { condition.unlock() }
        isProducerFinished = true
        if let error {
            producerError = error
        }
        condition.broadcast()
    }

    private func prefetchData(_ makeIterator: @escaping @Sendable () -> Seq.AsyncIterator) -> Task<Void, Never> {
        // [weak self]: a producer parked in next() forever must not pin the
        // stream (and its residual buffer) after the consumer went away.
        // self is re-resolved per block, so the strong reference only spans
        // the chunk handoff, never the await.
        let space = spaceAvailable.stream
        return Task { @Sendable [weak self] in
            var iterator = makeIterator()
            var wake = space.makeAsyncIterator()
            do {
                while !Task.isCancelled {
                    while self?.prefetchHasSpace(for: nil) == false {
                        guard await wake.next() != nil else { return }
                    }
                    let pending: (chunk: Data, mustWait: Bool)
                    do {
                        guard !Task.isCancelled, let element = try await iterator.next() else { break }
                        guard let stream = self else { return }
                        // Data.init(sequence:) can copy even a contiguous bytesNoCopy element.
                        pending = stream.prepareForAppend((element as? Data) ?? Data(element))
                    }
                    if pending.mustWait {
                        while self?.prefetchHasSpace(for: pending.chunk.count) == false {
                            guard await wake.next() != nil else { return }
                        }
                    }
                    guard self?.prefetchAppend(pending.chunk) == true else { return }
                }
                self?.producerDidFinish(error: nil)
            } catch {
                self?.producerDidFinish(error: error)
            }
        }
    }
}
