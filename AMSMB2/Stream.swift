//
//  Stream.swift
//  AMSMB2
//
//  Created by Amir Abbas on 10/14/24.
//  Copyright © 2024 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation

/// Coalesce small elements in one writable batch. A reader can drain the
/// previous batch without shifting unread bytes or wrapping a ring buffer.
struct SMB2UploadBuffer {
    let highWaterMark: Int
    private var reading = Data()
    private var pending = Data()
    private enum OversizedBatch {
        case buffered(Data)
        case finalSliceInUse
    }
    private var oversizedBatch: OversizedBatch?

    var oversizedOwner: Data? {
        if case let .buffered(owner) = oversizedBatch { return owner }
        return nil
    }

    var count: Int { reading.count + pending.count }

    init(highWaterMark: Int = 4 << 20) { self.highWaterMark = highWaterMark }

    func hasSpace(for nextCount: Int?) -> Bool {
        if oversizedBatch != nil { return false }
        if count == 0 { return true }
        return nextCount.map { $0 <= highWaterMark - count } ?? (count < highWaterMark)
    }

    mutating func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        if chunk.count > highWaterMark {
            oversizedBatch = .buffered(chunk)
            pending = chunk
        } else {
            // Once a batch reaches 64 KiB, grow it directly to its final capacity.
            // Incremental growth leaves large intermediate allocations in Darwin's malloc cache.
            let threshold = 64 << 10
            if pending.count < threshold, pending.count + chunk.count >= threshold {
                pending.reserveCapacity(highWaterMark)
            }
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
            if oversizedBatch != nil { oversizedBatch = .finalSliceInUse }
        } else {
            reading = reading.dropFirst(chunk.count)
        }
        return chunk
    }

    mutating func acknowledgeRead() -> Bool {
        guard case .finalSliceInUse = oversizedBatch else { return false }
        oversizedBatch = nil
        return true
    }
}

/// Walk a fragmented element once, retaining the position within the current region between writes.
private struct SMBUploadRegions<Bytes: DataProtocol> {
    private var regions: Bytes.Regions.Iterator
    private var region: Bytes.Regions.Element?
    private var offset = 0
    private(set) var remaining: Int

    init(_ bytes: Bytes) {
        regions = bytes.regions.makeIterator()
        remaining = bytes.count
    }

    mutating func next(upTo limit: Int) -> Data? {
        let length = min(limit, remaining)
        guard length > 0 else { return nil }
        var batch = Data(capacity: length)
        while batch.count < length {
            if region == nil { region = regions.next() }
            guard let current = region else { break }
            current.withUnsafeBytes { bytes in
                let count = min(bytes.count - offset, length - batch.count)
                if count > 0, let start = bytes.bindMemory(to: UInt8.self).baseAddress {
                    batch.append(start.advanced(by: offset), count: count)
                }
                offset += count
                if offset == bytes.count {
                    region = nil
                    offset = 0
                }
            }
        }
        remaining -= batch.count
        return batch.isEmpty ? nil : batch
    }
}

final class SMBUploadSource<Seq>: @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
    private var makeIterator: (@Sendable () -> Seq.AsyncIterator)?
    private let spaceAvailable = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    private var producer: Task<Void, Never>?
    private let condition = NSCondition()

    // All guarded by `condition`.
    private var buffer = SMB2UploadBuffer()
    private var producerResult: Result<Void, any Error>?
    private var waitingReader: CheckedContinuation<Void, Never>?
    private var status: Stream.Status = .notOpen
    private var theError: (any Error)?

    init(stream: Seq) where Seq: Sendable {
        makeIterator = { stream.makeAsyncIterator() }
    }

    deinit {
        close()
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
        guard status == .notOpen, let factory = makeIterator.take() else {
            condition.unlock()
            return
        }
        buffer = SMB2UploadBuffer(highWaterMark: min(batchSize, 4 << 20))
        status = .open
        producer = prefetchData(factory, batchSize: buffer.highWaterMark)
        condition.unlock()
        withExtendedLifetime(factory) {}
    }

    func close(error: (any Error)? = nil) {
        condition.lock()
        guard status != .closed else {
            condition.unlock()
            return
        }
        let drained = status == .atEnd
        let discarded = (buffer, makeIterator, theError, producerResult, task: producer)
        let needsCancellation = producerResult == nil
        if let error { theError = error }
        status = .closed
        buffer = SMB2UploadBuffer()
        producerResult = nil
        makeIterator = nil
        producer = nil
        wakeReaders()
        condition.unlock()
        guard !drained else {
            withExtendedLifetime(discarded) {}
            return
        }
        // Upstream termination handlers and borrowed element deallocators can
        // wait for the upload or reenter the caller's cancellation queue.
        DispatchQueue.global().async { [wake = spaceAvailable.continuation] in
            if needsCancellation { discarded.task?.cancel() }
            wake.finish()
            withExtendedLifetime(discarded) {}
        }
    }

    func next(upTo limit: Int) throws -> Data {
        var borrowed: Data?
        condition.lock()
        defer {
            condition.unlock()
            withExtendedLifetime(borrowed) {}
        }
        // The previous slice can share the whole oversized allocation. The
        // writer drops it before requesting more data.
        if buffer.acknowledgeRead() { spaceAvailable.continuation.yield(()) }
        while true {
            switch status {
            case .open:
                if buffer.count == 0 && producerResult == nil {
                    condition.wait()
                    continue
                }
                var chunk: Data?
                if buffer.count > 0 {
                    borrowed = buffer.oversizedOwner
                    chunk = buffer.take(upTo: limit)
                    if buffer.hasSpace(for: nil) { spaceAvailable.continuation.yield(()) }
                }
                if buffer.count == 0, let producerResult {
                    switch producerResult {
                    case .success: status = .atEnd
                    case let .failure(error):
                        theError = error
                        status = .error
                    }
                }
                if let chunk { return chunk }
            case .atEnd:
                return Data()
            default:
                throw theError ?? POSIXError(.EBADF)
            }
        }
    }

    /// The stream uploader has a single consumer. Suspend it until the same
    /// condition used by the synchronous InputStream adapter becomes ready.
    func nextBatch(upTo limit: Int) async throws -> Data {
        await withCheckedContinuation { (reader: CheckedContinuation<Void, Never>) in
            condition.lock()
            if buffer.acknowledgeRead() { spaceAvailable.continuation.yield(()) }
            if status == .open, buffer.count == 0, producerResult == nil {
                waitingReader = reader
                condition.unlock()
            } else {
                condition.unlock()
                reader.resume()
            }
        }
        return try next(upTo: limit)
    }

    // Called with the condition locked on new data, producer completion, and close.
    private func wakeReaders() {
        condition.broadcast()
        waitingReader.take()?.resume()
    }

    var hasBytesAvailable: Bool {
        condition.lock()
        defer { condition.unlock() }
        return buffer.count > 0 || (producerResult == nil && status == .open)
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
        if wasEmpty && !chunk.isEmpty { wakeReaders() }
        let room = buffer.hasSpace(for: nil)
        condition.unlock()
        withExtendedLifetime(chunk) {}
        return .accepted(roomForNext: room)
    }

    private func producerDidFinish(_ result: Result<Void, any Error>) {
        condition.lock()
        defer { condition.unlock() }
        guard status == .open else { return }
        producerResult = result
        wakeReaders()
    }

    private func prefetchData(_ makeIterator: @escaping @Sendable () -> Seq.AsyncIterator,
                              batchSize: Int) -> Task<Void, Never> {
        let space = spaceAvailable.stream
        var factory: (@Sendable () -> Seq.AsyncIterator)? = makeIterator
        return Task { [weak self] in
            // The task takes the factory once. Only the iterator belongs to the read loop.
            var iterator = factory.take()!()
            var wake = space.makeAsyncIterator()
            var regions: SMBUploadRegions<Seq.Element>?
            do {
                while !Task.isCancelled {
                    var offered: Offer
                    if let next = regions?.next(upTo: batchSize) {
                        if regions?.remaining == 0 { regions = nil }
                        guard let source = self else { return }
                        offered = source.offer(next)
                    } else {
                        regions = nil
                        guard let element = try await iterator.next(), let source = self else { break }
                        if let data = element as? Data {
                            offered = source.offer(data)
                        } else if element.count <= batchSize {
                            offered = source.offer(element.contiguousSnapshot())
                        } else {
                            regions = SMBUploadRegions(element)
                            continue
                        }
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
                self?.producerDidFinish(.success(()))
            } catch {
                self?.producerDidFinish(.failure(error))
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
