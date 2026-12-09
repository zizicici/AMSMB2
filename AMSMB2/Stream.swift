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

extension OutputStream {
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

/// Coalesce small elements in one writable batch. A reader can drain the
/// previous batch without shifting unread bytes or wrapping a ring buffer.
struct SMB2UploadBuffer {
    let highWaterMark: Int
    private var reading = Data()
    private var pending = Data()
    private(set) var oversizedOwner: Data?

    var count: Int { reading.count + pending.count }

    init(highWaterMark: Int = 4 << 20) { self.highWaterMark = highWaterMark }

    func hasSpace(for nextCount: Int?) -> Bool {
        if count == 0 { return true }
        if oversizedOwner != nil { return false }
        return nextCount.map { $0 <= highWaterMark - count } ?? (count < highWaterMark)
    }

    mutating func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        if chunk.count > highWaterMark {
            oversizedOwner = chunk
            pending = chunk
        } else {
            chunk.withUnsafeBytes { bytes in
                pending.append(bytes.bindMemory(to: UInt8.self).baseAddress!, count: bytes.count)
            }
        }
    }

    mutating func take(upTo limit: Int) -> Data {
        if reading.isEmpty { swap(&reading, &pending) }
        let chunk = reading.prefix(limit)
        if chunk.count == reading.count {
            reading = Data()
            oversizedOwner = nil
        } else {
            reading = reading.dropFirst(chunk.count)
        }
        return chunk
    }
}

final class SMBUploadSource<Seq>: @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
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
    }

    deinit {
        producer?.cancel()
    }

    var streamStatus: Stream.Status {
        condition.lock()
        defer { condition.unlock() }
        return status
    }

    var streamError: (any Error)? {
        condition.lock()
        defer { condition.unlock() }
        return theError
    }

    func open(batchSize: Int = 4 << 20) {
        condition.lock()
        if status == .notOpen, let makeIterator {
            self.makeIterator = nil
            buffer = SMB2UploadBuffer(highWaterMark: min(batchSize, 4 << 20))
            status = .open
            producer = prefetchData(makeIterator, batchSize: buffer.highWaterMark)
        }
        condition.unlock()
    }

    func close() {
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

    func next(upTo limit: Int) throws -> Data {
        var borrowed: Data?
        condition.lock()
        defer {
            condition.unlock()
            withExtendedLifetime(borrowed) {}
        }
        while true {
            switch status {
            case .open:
                if buffer.count > 0 {
                    borrowed = buffer.oversizedOwner
                    let chunk = buffer.take(upTo: limit)
                    if buffer.count == 0, isProducerFinished {
                        theError = producerError
                        status = producerError == nil ? .atEnd : .error
                    }
                    spaceAvailable.continuation.yield(())
                    return chunk
                }
                if isProducerFinished {
                    theError = producerError
                    status = producerError == nil ? .atEnd : .error
                } else {
                    condition.wait()
                }
            case .atEnd:
                return Data()
            default:
                throw theError ?? POSIXError(.EBADF)
            }
        }
    }

    var hasBytesAvailable: Bool {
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

    private enum Offer {
        case accepted(roomForNext: Bool), waiting(Data), closed
    }

    private func offer(_ chunk: Data) -> Offer {
        condition.lock()
        guard status == .open else {
            condition.unlock()
            return .closed
        }
        guard buffer.hasSpace(for: chunk.count) else {
            let copy = chunk.count <= buffer.highWaterMark
            condition.unlock()
            // A short slice can otherwise pin an arbitrarily large allocation while suspended.
            return .waiting(copy ? chunk.withUnsafeBytes { Data($0) } : chunk)
        }
        let wasEmpty = buffer.count == 0
        buffer.append(chunk)
        if wasEmpty && !chunk.isEmpty { condition.broadcast() }
        let room = buffer.hasSpace(for: nil)
        condition.unlock()
        withExtendedLifetime(chunk) {}
        return .accepted(roomForNext: room)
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

    // A segmented DataProtocol element can represent an entire file. Materialize
    // only the next write batch and leave the remainder in the producer's storage.
    private func offerPrefix(_ bytes: Seq.Element.SubSequence, upTo length: Int,
                             remaining: inout Seq.Element.SubSequence?) -> Offer {
        let end = bytes.index(bytes.startIndex, offsetBy: length, limitedBy: bytes.endIndex) ?? bytes.endIndex
        remaining = end == bytes.endIndex ? nil : bytes[end...]
        return offer(Data(bytes[..<end]))
    }

    private func prefetchData(_ makeIterator: @escaping @Sendable () -> Seq.AsyncIterator,
                              batchSize: Int) -> Task<Void, Never> {
        let space = spaceAvailable.stream
        return Task { @Sendable [weak self] in
            var iterator = makeIterator()
            var wake = space.makeAsyncIterator()
            var remaining: Seq.Element.SubSequence?
            do {
                while !Task.isCancelled {
                    var offered: Offer
                    if let bytes = remaining, let source = self {
                        offered = source.offerPrefix(bytes, upTo: batchSize, remaining: &remaining)
                    } else {
                        guard let element = try await iterator.next(), let source = self else { break }
                        if let data = element as? Data { offered = source.offer(data) }
                        else { offered = source.offerPrefix(element[...], upTo: batchSize, remaining: &remaining) }
                    }
                    if case let .waiting(chunk) = offered {
                        while self?.prefetchHasSpace(for: chunk.count) == false {
                            guard await wake.next() != nil else { return }
                        }
                        guard let source = self else { return }
                        offered = source.offer(chunk)
                    }
                    guard case let .accepted(roomForNext) = offered else { return }
                    if !roomForNext {
                        while self?.prefetchHasSpace(for: nil) == false {
                            guard await wake.next() != nil else { return }
                        }
                    }
                }
                self?.producerDidFinish(error: nil)
            } catch {
                self?.producerDidFinish(error: error)
            }
        }
    }
}

/// Foundation stream adapter retained for programs that consume InputStream.
public class AsyncInputStream<Seq>: InputStream, @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
    private let source: SMBUploadSource<Seq>

    init(stream: Seq) where Seq: Sendable {
        source = SMBUploadSource(stream: stream)
        super.init(data: Data())
    }

    override public var streamStatus: Stream.Status { source.streamStatus }
    override public var streamError: (any Error)? { source.streamError }
    override public var hasBytesAvailable: Bool { source.hasBytesAvailable }
    override public func open() { source.open() }
    override public func close() { source.close() }

    override public func read(_ buffer: UnsafeMutablePointer<UInt8>, maxLength len: Int) -> Int {
        guard len > 0 else { return 0 }
        do {
            let data = try source.next(upTo: len)
            data.copyBytes(to: buffer, count: data.count)
            return data.count
        } catch { return -1 }
    }
}
