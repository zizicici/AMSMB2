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

/// Prefetch pauses once this many bytes are buffered, so a fast producer
/// cannot grow an AsyncInputStream's buffer without bound.
private let asyncInputStreamHighWaterMark = 4 << 20

public class AsyncInputStream<Seq>: InputStream, @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
    private var makeIterator: (@Sendable () -> Seq.AsyncIterator)?
    private let spaceAvailable = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    private var producer: Task<Void, Never>?
    private let condition = NSCondition()

    // All guarded by `condition`. `buffer` is only ever grown by append and
    // reset as a whole, so its indices stay zero-based; consumption is
    // tracked with `bufferOffset` instead of re-slicing.
    private var buffer = Data()
    private var bufferOffset = 0
    private var isProducerFinished = false
    private var producerError: (any Error)?
    private var status: Stream.Status = .notOpen
    private var theError: (any Error)?

    /// Prefetch pauses once this many bytes are buffered, so a fast producer
    /// cannot grow the buffer without bound.
    private var highWaterMark: Int { asyncInputStreamHighWaterMark }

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
        let task = producer
        makeIterator = nil
        producer = nil
        condition.broadcast()
        condition.unlock()
        // Cancellation can synchronously invoke an upstream termination handler.
        spaceAvailable.continuation.finish()
        task?.cancel()
    }

    override public func read(_ buffer: UnsafeMutablePointer<UInt8>, maxLength len: Int) -> Int {
        condition.lock()
        defer { condition.unlock() }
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

            if bufferOffset < self.buffer.count {
                let count = min(len, self.buffer.count - bufferOffset)
                self.buffer.withUnsafeBytes { raw in
                    _ = memcpy(buffer, raw.baseAddress! + bufferOffset, count)
                }
                bufferOffset += count
                if bufferOffset == self.buffer.count {
                    self.buffer.removeAll()
                    bufferOffset = 0
                    if isProducerFinished {
                        // Draining after the producer ended decides the
                        // terminal state: an error must surface through the
                        // next read, never decay into EOF.
                        if let error = producerError {
                            theError = error
                            status = .error
                        } else {
                            status = .atEnd
                        }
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
        return bufferOffset < buffer.count || (!isProducerFinished && status == .open)
    }

    // Synchronous helpers so NSCondition stays out of async contexts.

    private func prefetchHasSpace(for count: Int?) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        let buffered = buffer.count - bufferOffset
        // An empty buffer always accepts, even an oversized chunk: a single
        // element larger than the mark would otherwise wait for space that
        // can never free up (the consumer cannot drain what was never
        // buffered) and deadlock the stream.
        if buffered == 0 { return true }
        // A partially consumed oversized allocation stays resident until drained.
        guard buffer.count <= highWaterMark else { return false }
        if let count { return count <= highWaterMark - buffered }
        return buffered < highWaterMark
    }

    /// Appends a chunk, waking a blocked reader. Returns false when the
    /// stream was closed and the chunk is dropped.
    private func prefetchAppend(_ chunk: Data) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard status != .closed else { return false }
        // Release the consumed prefix before growing: otherwise a fast
        // producer and a slow reader keep every byte resident until the
        // buffer is fully drained, which for a large stream never happens.
        if bufferOffset > 0 {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        if buffer.isEmpty { buffer = chunk } else { buffer.append(chunk) }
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
                    guard !Task.isCancelled, let data = try await iterator.next() else { break }
                    let chunk = Data(data)
                    while self?.prefetchHasSpace(for: chunk.count) == false {
                        guard await wake.next() != nil else { return }
                    }
                    guard self?.prefetchAppend(chunk) == true else { return }
                }
                self?.producerDidFinish(error: nil)
            } catch {
                self?.producerDidFinish(error: error)
            }
        }
    }
}
