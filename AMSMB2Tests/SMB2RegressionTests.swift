//
//  SMB2RegressionTests.swift
//  AMSMB2
//
//  Regression tests for issues found in the full-repository review:
//  each asserts the fixed behavior.
//
//  Distributed under MIT license.
//

import XCTest
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
#if canImport(System)
import System
#else
import SystemPackage
import FoundationNetworking
#endif
@testable import AMSMB2
import Atomics
import SMB2

final class SMB2RegressionTests: XCTestCase {
    func testDisconnectRetiresPreviouslyQueuedConnectsWithoutAPublishedSession() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: URL(string: "smb://127.0.0.1:1")!, credential: nil))
        for graceful in [false, true] {
            let connect = expectation(description: "old connect cancelled")
            let disconnect = expectation(description: "disconnect completed")
            manager.q.suspend()
            manager.connectShare(name: "old") { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECANCELED)
                connect.fulfill()
            }
            manager.disconnectShare(gracefully: graceful) { error in
                XCTAssertNil(error)
                disconnect.fulfill()
            }
            manager.q.resume()
            await fulfillment(of: [connect, disconnect], timeout: 5)
            XCTAssertNil(manager.client)
        }
    }

    func testRecursiveRemovalRequiresANamedItemBeforeOpeningTheShare() throws {
        let client = try SMB2Client()
        for path in ["", "/", ".", "folder/.", "folder/.."] {
            XCTAssertThrowsError(try SMB2RemovalPlan(path, on: client)) {
                XCTAssertEqual(($0 as? POSIXError)?.code, .EINVAL)
            }
        }
    }

    func testInvalidPathsFailBeforeSubmittingFileOperations() throws {
        let client = try SMB2Client()
        let path = "name" + String(UnicodeScalar(0)) + "suffix"
        for operation: () throws -> Void in [
            { _ = try SMB2FileHandle(forReadingAtPath: path, on: client) },
            { _ = try SMB2RemovalPlan(path, on: client) },
            { _ = try client.stat(path) },
            { try client.rename("name", to: path) },
            { try client.resize(path, to: 0) },
        ] {
            XCTAssertThrowsError(try operation()) {
                XCTAssertEqual(($0 as? POSIXError)?.code, .EINVAL)
            }
        }
    }

    func testCopyParentIdentifiesOnlyKnownDirectories() {
        var entry = smb2_stat_64()
        entry.smb2_type = UInt32(SMB2_TYPE_DIRECTORY)
        XCTAssertFalse(SMB2CopyDirectory.matchesParent(entry, id: 0))
        entry.smb2_ino = 27
        XCTAssertTrue(SMB2CopyDirectory.matchesParent(entry, id: 27))
        XCTAssertFalse(SMB2CopyDirectory.matchesParent(entry, id: 11))
        entry.smb2_type = UInt32(SMB2_TYPE_FILE)
        XCTAssertFalse(SMB2CopyDirectory.matchesParent(entry, id: 27))
    }

    func testCopyParentComparesServerNamesAsUTF16Components() {
        for separator in ["/", "\\"] {
            let leaf = "\u{301}file"
            let parts = ("parent" + separator + leaf).pathComponents
            XCTAssertEqual(parts.dirName, "parent")
            XCTAssertTrue(parts.fileName.utf8.elementsEqual(leaf.utf8))
        }
        XCTAssertTrue(SMB2CopyDirectory.contains(["Long Source"], ["Long Source", "deep"]))
        XCTAssertFalse(SMB2CopyDirectory.contains(["Long Source"], ["LONG SOURCE", "deep"]))
        XCTAssertFalse(SMB2CopyDirectory.contains(["Long Source"], ["Long Source 2"]))
        XCTAssertFalse(SMB2CopyDirectory.contains(["é"], ["e\u{301}"]))
    }

    // MARK: contents(atPath:range:) must fail fast when not connected

    func test_contentsAsyncStreamFailsWhenNotConnected() {
        let manager = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: nil)!
        let stream = manager.contents(atPath: "file", range: 0..<16)
        let finished = expectation(description: "stream finished")
        Task {
            var iterator = stream.makeAsyncIterator()
            do {
                _ = try await iterator.next()
                XCTFail("Expected the stream to fail instead of hanging or yielding")
            } catch {
                XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN)
            }
            finished.fulfill()
        }
        wait(for: [finished], timeout: 2)
    }

    // MARK: AsyncInputStream bridges async producers with blocking semantics

    func testUploadReleasesSequenceWhileItsIteratorIsStillReading() async throws {
        final class Storage: Sendable {
            let released: XCTestExpectation
            init(_ released: XCTestExpectation) { self.released = released }
            deinit { released.fulfill() }
        }
        struct Source: AsyncSequence, Sendable {
            let feed: AsyncThrowingStream<Data, any Error>
            let storage: Storage

            func makeAsyncIterator() -> AsyncThrowingStream<Data, any Error>.Iterator { feed.makeAsyncIterator() }
        }

        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: .global())
        let released = expectation(description: "Sequence storage released")
        let (feed, producer) = AsyncThrowingStream<Data, any Error>.makeStream()
        let upload = Task {
            try await session.write(stream: Source(feed: feed, storage: Storage(released)), toPath: "file", progress: nil)
        }
        await fulfillment(of: [released], timeout: 5)
        // Finish the pending first read before a remote file is created.
        producer.finish(throwing: POSIXError(.EIO))
        do {
            try await upload.value
            XCTFail("Expected the producer error")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .EIO)
        }
    }

    func testUploadReleasesOrdinarySourceSlicesBeforeTheFirstRead() {
        let (source, producer) = AsyncStream<Data>.makeStream()
        let stream = AsyncInputStream(stream: source)
        let released = expectation(description: "Both producer allocations released")
        released.expectedFulfillmentCount = 2
        func publish(_ length: Int, value: UInt8) {
            let size = 8 << 20
            let bytes = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
            bytes.initializeMemory(as: UInt8.self, repeating: value, count: length)
            let owner = Data(bytesNoCopy: bytes, count: size, deallocator: .custom { pointer, _ in
                pointer.deallocate()
                released.fulfill()
            })
            producer.yield(owner.prefix(length))
        }
        stream.open()
        defer { stream.close() }
        publish(3 << 20, value: 42)
        publish(2 << 20, value: 43) // waits for space in the 4 MiB ring
        producer.finish()
        wait(for: [released], timeout: 5)
        var received = [UInt8](repeating: 0, count: 3 << 20)
        XCTAssertEqual(stream.read(&received, maxLength: received.count), 3 << 20)
        XCTAssertEqual(received.last, 42)
        XCTAssertEqual(stream.read(&received, maxLength: received.count), 2 << 20)
        XCTAssertEqual(received[(2 << 20) - 1], 43)
    }

    func testLargeNonDataElementIsMaterializedInBoundedBatches() throws {
        let bytes = (0..<262_144).map(UInt8.init(truncatingIfNeeded:))
        let sequence = AsyncStream<[UInt8]> { $0.yield(bytes); $0.finish() }
        let source = SMBUploadSource(stream: sequence)
        source.open(batchSize: 4096)
        defer { source.close() }
        var received = Data()
        while true {
            let batch = try source.next(upTo: .max)
            if batch.isEmpty { break }
            XCTAssertLessThanOrEqual(batch.count, 4096)
            received.append(batch)
        }
        XCTAssertTrue(received.elementsEqual(bytes))
    }

    func testSegmentedUploadSlicePreservesBytesAcrossBatches() throws {
        var segmented = DispatchData.empty
        var expected = Data()
        for value in UInt8(0)..<12 {
            let region = Data(repeating: value, count: 1024)
            segmented.append(region.withUnsafeBytes { DispatchData(bytes: $0) })
            expected.append(region)
        }
        let slice = segmented[123..<11_987]
        XCTAssertEqual(slice.contiguousSnapshot(), expected[123..<11_987])

        #if canImport(Darwin)
        let sequence = AsyncStream { $0.yield(slice); $0.finish() }
        #else
        // The Linux DispatchData overlay lacks Sendable. Exercise one region spanning several writes.
        let sequence = AsyncStream { $0.yield(Array(expected)[123..<11_987]); $0.finish() }
        #endif
        let source = SMBUploadSource(stream: sequence)
        source.open(batchSize: 4096)
        defer { source.close() }

        var received = Data()
        while true {
            let batch = try source.next(upTo: .max)
            if batch.isEmpty { break }
            XCTAssertLessThanOrEqual(batch.count, 4096)
            received.append(batch)
        }
        XCTAssertEqual(received, expected[123..<11_987])
    }

    func testUploadBatchesTinyElementsWithoutChangingTheirBytes() {
        var batches = SMB2UploadBuffer(highWaterMark: 4096)
        let expected = Data((0..<8192).map(UInt8.init(truncatingIfNeeded:)))
        var received = Data()
        for byte in expected {
            if !batches.hasSpace(for: 1) { received.append(batches.take(upTo: 701)) }
            batches.append(Data([byte]))
            XCTAssertLessThanOrEqual(batches.count, 4096)
        }
        while batches.count > 0 { received.append(batches.take(upTo: 701)) }
        XCTAssertEqual(received, expected)
    }

    func testUploadSourceReadWaitsForFirstChunk() {
        let base = AsyncStream<Data> { continuation in
            Task {
                try? await Task.sleep(nanoseconds: 300_000_000)
                continuation.yield(Data([1, 2, 3]))
                continuation.finish()
            }
        }
        let stream = SMBUploadSource(stream: base)
        stream.open()
        // Read on a bounded expectation: a regression to "never wake up"
        // must fail the test, not hang the suite.
        let readDone = expectation(description: "read returned")
        DispatchQueue.global().async {
            defer { readDone.fulfill() }
            do {
                let first = try stream.next(upTo: 16)
                XCTAssertEqual(first, Data([1, 2, 3]))
                let end = try stream.next(upTo: 16)
                XCTAssertTrue(end.isEmpty)
            } catch { XCTFail("Unexpected read error: \(error)") }
        }
        wait(for: [readDone], timeout: 5)
    }

    func testUploadSourceShutdownReturnsBeforeUpstreamTermination() {
        for error in [nil, CancellationError()] {
            let iteratorStarted = expectation(description: "iterator waiting for input")
            let terminated = expectation(description: "upstream cancellation completed")
            let closeReturned = DispatchSemaphore(value: 0)
            let sequence = AsyncStream<Data>(unfolding: {
                await withTaskCancellationHandler {
                    iteratorStarted.fulfill()
                    try? await Task.sleep(nanoseconds: 10_000_000_000)
                    return nil
                } onCancel: {
                    XCTAssertEqual(closeReturned.wait(timeout: .now() + 2), .success)
                    terminated.fulfill()
                }
            })
            let source = SMBUploadSource(stream: sequence)
            source.open()
            wait(for: [iteratorStarted], timeout: 5)
            source.close(error: error)
            closeReturned.signal()
            XCTAssertEqual(source.streamStatus, .closed)
            XCTAssertThrowsError(try source.next(upTo: 1)) {
                if error != nil {
                    XCTAssertTrue($0 is CancellationError)
                } else {
                    XCTAssertEqual(($0 as? POSIXError)?.code, .EBADF)
                }
            }
            wait(for: [terminated], timeout: 5)
        }
    }

    func test_AsyncInputStreamDoesNotSignalEOFWhileProducerYields() {
        let base = AsyncStream<Data> { continuation in
            continuation.yield(Data([1, 2, 3]))
            Task {
                try? await Task.sleep(nanoseconds: 800_000_000)
                continuation.yield(Data([4, 5, 6]))
                continuation.finish()
            }
        }
        let stream = AsyncInputStream(stream: base)
        stream.open()
        Thread.sleep(forTimeInterval: 0.2) // first chunk is buffered
        var buffer = [UInt8](repeating: 0, count: 16)
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), 3)
        XCTAssertEqual(stream.streamStatus, .open, "a drained buffer is not EOF while the producer can still yield")
        Thread.sleep(forTimeInterval: 1.0) // second chunk arrives and the sequence finishes
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), 3)
        XCTAssertEqual(Array(buffer.prefix(3)), [4, 5, 6])
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), 0)
    }

    func test_AsyncInputStreamPropagatesProducerErrorAfterDrain() {
        // Deterministic ordering: the first chunk is read out before the
        // producer is failed, so the failure can only surface on the next
        // read. read() blocks until the chunk arrives, no polling needed.
        let (base, producer) = AsyncThrowingStream<Data, any Error>.makeStream()
        let stream = AsyncInputStream(stream: base)
        stream.open()
        producer.yield(Data([1, 2, 3]))
        var buffer = [UInt8](repeating: 0, count: 16)
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), 3, "buffered data stays readable before the error")
        producer.finish(throwing: POSIXError(.EIO))
        // Blocks until the producer failure surfaces, then reports it.
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), -1)
        XCTAssertEqual(stream.streamStatus, .error)
        XCTAssertNotNil(stream.streamError)
    }

    func test_AsyncInputStreamErrorBeforeDrainIsNotEOF() {
        // The producer fails before the buffered chunk is consumed: draining
        // the buffer must not decay the stream into EOF and swallow the error.
        let (base, producer) = AsyncThrowingStream<Data, any Error>.makeStream()
        let stream = AsyncInputStream(stream: base)
        stream.open()
        producer.yield(Data([1, 2, 3]))
        producer.finish(throwing: POSIXError(.EIO))
        Thread.sleep(forTimeInterval: 0.2) // both the chunk and the failure are recorded
        var buffer = [UInt8](repeating: 0, count: 16)
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), 3, "buffered data is still delivered")
        XCTAssertEqual(stream.read(&buffer, maxLength: buffer.count), -1, "the failure surfaces after the buffer drains")
        XCTAssertEqual(stream.streamStatus, .error)
        XCTAssertNotNil(stream.streamError)
    }

    func testUploadSourceAcceptsOversizedChunk() {
        // A single element larger than the prefetch high-water mark must not
        // deadlock the stream waiting for space that can never free up.
        let oversized = 5 << 20
        let first = ManagedAtomic(true)
        let nextPull = DispatchSemaphore(value: 0)
        let (chunks, publisher) = AsyncStream<Data>.makeStream()
        let base = AsyncStream<Data>(unfolding: {
            if first.exchange(false, ordering: .relaxed) {
                var iterator = chunks.makeAsyncIterator()
                return await iterator.next()
            }
            nextPull.signal()
            return nil
        })
        let stream = SMBUploadSource(stream: base)
        stream.open()
        let released = DispatchSemaphore(value: 0)
        do {
            let bytes = UnsafeMutableRawPointer.allocate(byteCount: oversized, alignment: 16)
            bytes.initializeMemory(as: UInt8.self, repeating: 0x41, count: oversized)
            publisher.yield(Data(bytesNoCopy: bytes, count: oversized, deallocator: .custom { [weak stream] pointer, _ in
                pointer.deallocate()
                // An upstream owner can call back into the stream during release.
                XCTAssertNotNil(stream?.streamStatus)
                released.signal()
            }))
            publisher.finish()
        }
        let finished = expectation(description: "oversized chunk fully read")
        DispatchQueue.global().async {
            defer {
                stream.close() // stop the prefetch task on failure paths too
                finished.fulfill()
            }
            let initial = (try? stream.next(upTo: 1).count) ?? -1
            XCTAssertEqual(initial, 1)
            XCTAssertEqual(released.wait(timeout: .now()), .timedOut)
            XCTAssertEqual(nextPull.wait(timeout: .now() + 0.15), .timedOut,
                           "Do not pull another element while the oversized allocation is resident")
            do {
                // Hold the final slice as the writer does while waiting for WRITE and progress.
                let tail = try stream.next(upTo: oversized)
                XCTAssertEqual(tail.count + initial, oversized)
                withExtendedLifetime(tail) {
                    XCTAssertEqual(released.wait(timeout: .now()), .timedOut)
                    XCTAssertEqual(nextPull.wait(timeout: .now() + 0.15), .timedOut,
                                   "Do not pull while the writer is consuming the final oversized slice")
                }
            } catch {
                XCTFail("Unexpected read error: \(error)")
            }
            XCTAssertEqual(try? stream.next(upTo: 64 * 1024).count, 0)
            XCTAssertEqual(nextPull.wait(timeout: .now() + 2), .success)
            XCTAssertEqual(released.wait(timeout: .now() + 2), .success)
        }
        wait(for: [finished], timeout: 10)
    }

    func testAlreadyCancelledUploadReturnsCancellationBeforeConnecting() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: URL(string: "smb://localhost")!, credential: nil))
        let upload = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            let source = AsyncStream<Data> { $0.finish() }
            try await smb.write(stream: source, toPath: "file", progress: nil)
        }
        do {
            try await upload.value
            XCTFail("Cancelled upload returned success")
        } catch {
            XCTAssertTrue(error is CancellationError, "Unexpected upload error: \(error)")
        }
    }

    func testUploadSourceCloseInterruptsBlockedRead() {
        let base = AsyncStream<Data> { continuation in
            // Never yields, never finishes.
        }
        let stream = SMBUploadSource(stream: base)
        stream.open()
        let readReturned = expectation(description: "blocked read returned")
        DispatchQueue.global().async {
            do { _ = try stream.next(upTo: 16); XCTFail("Read succeeded on a closed source") }
            catch { XCTAssertEqual((error as? POSIXError)?.code, .EBADF) }
            readReturned.fulfill()
        }
        Thread.sleep(forTimeInterval: 0.2)
        stream.close()
        wait(for: [readReturned], timeout: 2)
    }

    // MARK: customMirror shows domain/workstation only when set, once each

    func testFirstDownloadReadFailurePreservesExistingLocalFile() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let original = Data("existing contents".utf8)
        try original.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        XCTAssertThrowsError(try SMB2DownloadDestination.file(url).copyContents(length: 100, chunkSize: 64, read: { _ in
            throw POSIXError(.EIO)
        }, progress: nil)) { XCTAssertEqual(($0 as? POSIXError)?.code, .EIO) }
        XCTAssertEqual(try Data(contentsOf: url), original)
    }

    func testDownloadToFIFOReportsAClosedReader() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        guard mkfifo(url.path, 0o600) == 0 else { throw POSIXError(.EIO) }
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try FileDescriptor.open(url.path, .readOnly, options: .nonBlocking)
        var readerClosed = false
        defer { if !readerClosed { try? reader.close() } }
        try url.writeDownloadedFile { write in
            try write(Data([1]))
            var byte: UInt8 = 0
            XCTAssertEqual(try withUnsafeMutableBytes(of: &byte) { try reader.read(into: $0) }, 1)
            XCTAssertEqual(byte, 1)
            try reader.close()
            readerClosed = true
            XCTAssertThrowsError(try write(Data([2])))
            return nil
        }
    }

    func testPrematureDownloadEOFPreservesUnwrittenLocalBytes() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let original = Data("existing contents".utf8)
        for prefix in [Data(), Data("new".utf8)] {
            try original.write(to: url)
            var chunk = prefix
            XCTAssertThrowsError(try SMB2DownloadDestination.file(url).copyContents(length: 8, chunkSize: 4, read: { _ in
                defer { chunk = Data() }
                return chunk
            }, progress: nil)) { XCTAssertEqual(($0 as? POSIXError)?.code, .EIO) }
            XCTAssertEqual(try Data(contentsOf: url), prefix + original.dropFirst(prefix.count))
        }
    }

    func testCompletedDownloadTrimsATailAppendedDuringTransfer() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data("old".utf8).write(to: url)
        try url.writeDownloadedFile { write in
            try write(Data("ab".utf8))
            let appender = try FileHandle(forWritingTo: url)
            defer { try? appender.close() }
            _ = try appender.seekToEnd()
            try appender.write(contentsOf: Data("extra".utf8))
            try write(Data("cd".utf8))
            return 4
        }
        XCTAssertEqual(try Data(contentsOf: url), Data("abcd".utf8))
    }

    func testMemoryDownloadCollectsShortReadsUntilEOFOrProgressStops() throws {
        for keepReading in [true, false] {
            var chunks = [Data([1, 2]), Data([3]), Data()].makeIterator()
            var contents = Data()
            var reads = 0
            try SMB2DownloadDestination.collect { contents.append($0) }.copyContents(
                length: 8, chunkSize: 4, read: { _ in
                    reads += 1
                    return try XCTUnwrap(chunks.next())
                }, progress: { _, total in
                    XCTAssertEqual(total, 8)
                    return keepReading
                }
            )
            XCTAssertEqual(contents, keepReading ? Data([1, 2, 3]) : Data([1, 2]))
            XCTAssertEqual(reads, keepReading ? 3 : 1)
        }
    }

    func testDebugOutputRedactsURLPassword() throws {
        let url = try XCTUnwrap(URL(string: "smb://user:sample%2Dsecret@server/share"))
        let manager = try XCTUnwrap(SMB2Manager(url: url, credential: nil))
        var output = manager.debugDescription
        dump(manager, to: &output)
        XCTAssertFalse(output.contains("secret"))
        XCTAssertTrue(output.contains("server/share"))
        XCTAssertEqual(manager.url, url)
    }

    func test_customMirrorWorkstationAndDomain() {
        let empty = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: nil)!
        XCTAssertEqual(
            empty.debugDescription.components(separatedBy: "workstation").count - 1, 0,
            "workstation is not shown when empty"
        )
        XCTAssertEqual(
            empty.debugDescription.components(separatedBy: "domain").count - 1, 0,
            "domain is not shown when empty"
        )

        let credential = URLCredential(user: "host\\user", password: "", persistence: .forSession)
        let set = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: credential)!
        let description = set.debugDescription
        XCTAssertEqual(description.components(separatedBy: "workstation").count - 1, 1)
        XCTAssertEqual(description.components(separatedBy: "domain").count - 1, 0, "no domain in this credential")
    }

    // MARK: an op whose reply was delivered must succeed despite a following socket failure

    func test_ReadSucceedsWhenSocketFailsAfterReply() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Late garbage peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
                // A complete READ reply: data starts at absolute offset 80,
                // so the body must be 16 bytes before the data.
                let count = 16
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(count), at: 4)
                var reply = response(for: request) + body + Data(repeating: 0x41, count: count)
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                // ...immediately followed by garbage (a "reply" without the
                // server-to-redirector flag) in the same burst, so one
                // smb2_service() call processes both.
                var garbageHeader = response(for: request)
                garbageHeader.put(UInt32(0), at: 16) // clear SMB2_FLAGS_SERVER_TO_REDIR
                var garbage = garbageHeader
                var garbageLength = UInt32(garbage.count).bigEndian
                garbage = withUnsafeBytes(of: &garbageLength) { Data($0) } + garbage
                try sendAll(peer, reply + garbage)
                var byte: UInt8 = 0
                _ = recv(peer, &byte, 1, 0)
            } catch {
                XCTFail("Garbage peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        // The read itself completed before the connection failed; it must
        // succeed (the failure surfaces on the next operation, like libsmb2's
        // own synchronous loop).
        let data = try file.read(length: 64)
        XCTAssertEqual(data, Data(repeating: 0x41, count: 16))
        XCTAssertFalse(client.isActive)
        XCTAssertThrowsError(try client.echo())
    }

    func testDeletedTreeOrUnusableSessionRetiresTheClient() throws {
        // CREATE returns raw NTSTATUS. READ returns a translated errno; FILE_CLOSED
        // and NETWORK_NAME_DELETED map to the same errno but have different scopes.
        for (status, read, lostSession) in [(SMB2_STATUS_NETWORK_NAME_DELETED, false, true),
                                            (SMB2_STATUS_USER_SESSION_DELETED, true, true),
                                            (0xC000_035C, false, true), // STATUS_NETWORK_SESSION_EXPIRED
                                            (0xC000_035C, true, true),
                                            (SMB2_STATUS_FILE_CLOSED, true, false)] {
            let (client, peer) = try makeClient()
            let finished = expectation(description: "Peer sent the error reply")
            defer {
                wait(for: [finished], timeout: 5)
                client.destroyContext()
                _ = close(peer)
            }
            DispatchQueue.global().async {
                defer { finished.fulfill() }
                do {
                    let request = try receivePacket(peer)
                    var reply = response(for: request) + Data([9, 0, 0, 0, 0, 0, 0, 0, 0])
                    reply.put(status, at: 8)
                    var size = UInt32(reply.count).bigEndian
                    try sendAll(peer, withUnsafeBytes(of: &size) { Data($0) } + reply)
                    // Keep the peer open so the SMB status alone determines liveness.
                } catch { XCTFail("Error peer: \(error)") }
            }
            XCTAssertThrowsError(try {
                if read {
                    let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
                    _ = try file.read(length: 1)
                } else {
                    _ = try SMB2FileHandle(forReadingAtPath: "file", on: client)
                }
            }()) { error in
                XCTAssertEqual((error as? POSIXError)?.code.rawValue, nterror_to_errno(status))
            }
            XCTAssertEqual(client.isActive, !lostSession)
        }
    }

    func testAnErrnoWithoutFreshTreeLossKeepsTheClient() throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        try client.withThreadSafeContext { $0.pointee.nterror = Int32(bitPattern: SMB2_STATUS_NETWORK_NAME_DELETED) }
        XCTAssertThrowsError(try client.async_await { context, callback in
            SMB2Client.generic_handler(context, -ENETRESET, nil, callback)
            return 0
        })
        XCTAssertTrue(client.isActive)
    }

    // MARK: changeNotify semantics: bounded by the PDU timeout, connection torn down

    func test_changeNotifyCappedByTimeout() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Notify peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                _ = try receivePacket(peer) // the CHANGE_NOTIFY request itself
                var byte: UInt8 = 0
                XCTAssertEqual(recv(peer, &byte, 1, 0), 0, "Client must close the timed out connection")
            } catch {
                XCTFail("Notify peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertThrowsError(try file.changeNotify(for: .fileName)) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ETIMEDOUT)
        }
        XCTAssertFalse(client.isActive, "the monitor's PDU timeout tears down the whole connection")
    }

    // MARK: a pending request on a dropped connection reports ENOTCONN, not a bare EPERM

    func test_ReadThrowsNotConnectedWhenSocketDropsWithoutReply() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Closing peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                _ = try receivePacket(peer) // the READ request itself
                // No reply at all: the socket just dies while the request is
                // in flight (the common disconnect scenario).
            } catch {
                XCTFail("Closing peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertThrowsError(try file.read(length: 64)) { error in
            XCTAssertEqual(
                (error as? POSIXError)?.code,
                .ENOTCONN,
                "teardown of a still-pending request must surface the connection failure, not a placeholder EPERM"
            )
        }
        XCTAssertFalse(client.isActive)
    }

    // MARK: a server that acknowledges writes with zero progress must not spin the write loop

    func test_WriteThrowsWhenServerReportsZeroProgress() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Zero-write peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                // Answer every WRITE with count = 0. The zero-progress guard
                // must turn this into an error after the first reply; without
                // it the short-write loop would re-send forever (each round
                // trip is individually successful, so no timeout fires).
                while true {
                    let request = try receivePacket(peer)
                    XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_WRITE.rawValue))
                    XCTAssertEqual(request.count, 64 + 112, "header + fixed body + the 64 payload bytes, exactly")
                    // StructureSize 17 means the fixed part occupies 16 bytes
                    // (the decoder checks (17 & 0xfffe) == body length).
                    var body = Data(repeating: 0, count: 16)
                    body.put(UInt16(17), at: 0) // struct_size
                    body.put(UInt32(0), at: 4) // count: zero bytes written
                    var reply = response(for: request) + body
                    var length = UInt32(reply.count).bigEndian
                    reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                    try sendAll(peer, reply)
                }
            } catch {
                // The client tore the socket down after the error — done.
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertThrowsError(try file.write(toAbsoluteOffset: 0, data: Data(repeating: 0x42, count: 64))) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EIO)
        }
    }

    // MARK: a zero negotiated size must not wrap the request count

    func test_WriteWithZeroNegotiatedSizeSendsExactlyTheCallerBytes() throws {
        // max_write_size == 0 (unnegotiated context, or a hostile server
        // negotiating zero) used to clamp count to 0; the unsigned
        // (count - 1) credit computation then wrapped and tens of KiB read
        // past the caller's buffer went on the wire (libsmb2 fork 8262429).
        let (client, peer) = try makeClient()
        try client.withThreadSafeContext { $0.pointee.max_write_size = 0 }
        let finished = expectation(description: "Zero-size write peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let prefix = try receiveAll(peer, 4)
                let declared = prefix.reduce(0) { ($0 << 8) | Int($1) }
                XCTAssertEqual(declared, 64 + 112, "header + fixed body + exactly the 64 payload bytes")
                guard declared >= 64 + 48, declared <= 8 << 20 else { return }
                let request = try receiveAll(peer, declared)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_WRITE.rawValue))
                XCTAssertEqual(request.number(at: 64 + 4, UInt32.self), 64, "Write Length field")
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0) // struct_size
                body.put(UInt32(64), at: 4) // count
                var reply = response(for: request) + body
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)
                var byte: UInt8 = 0
                _ = recv(peer, &byte, 1, 0)
            } catch {
                XCTFail("Zero-size write peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertEqual(try file.write(toAbsoluteOffset: 0, data: Data(repeating: 0x42, count: 64)), 64)
    }

    func test_ReadWithZeroNegotiatedSizeRequestsExactlyTheCallerLength() throws {
        // Same wrap on the read path, where it is worse: the inflated
        // Length lets the server answer with more than the caller's buffer.
        let (client, peer) = try makeClient()
        try client.withThreadSafeContext { $0.pointee.max_read_size = 0 }
        let finished = expectation(description: "Zero-size read peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
                XCTAssertEqual(request.number(at: 64 + 4, UInt32.self), 64, "Read Length field")
                let count = 16
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(count), at: 4)
                var reply = response(for: request) + body + Data(repeating: 0x41, count: count)
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)
                var byte: UInt8 = 0
                _ = recv(peer, &byte, 1, 0)
            } catch {
                XCTFail("Zero-size read peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertEqual(try file.read(length: 64), Data(repeating: 0x41, count: 16))
    }

    func test_ReadReturnsInlineFullReadAndEmptyEndOfFile() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Read peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 68, UInt32.self), 3)
                XCTAssertEqual(request.number(at: 72, UInt64.self), 5)
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(3), at: 4)
                var reply = response(for: request) + body + Data([4, 5, 6])
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)

                let eofRequest = try receivePacket(peer)
                body[2] = 0
                body.put(UInt32(0), at: 4)
                reply = response(for: eofRequest) + body
                length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)
            } catch {
                XCTFail("Read peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        let bytes = try file.read(toAbsoluteOffset: 5, length: 3)
        XCTAssertTrue(try file.read(length: 64).isEmpty)
        XCTAssertEqual(bytes, Data([4, 5, 6]))
    }

    // MARK: the credit balance must never be multiplied into a request length

    func test_NegativeCreditBalanceNeverInflatesQueuedRequests() throws {
        // A server granting 65535 credits per reply used to walk the int
        // balance negative; `count = credits * 65536` then produced a ~4 GiB
        // Length that the server could answer into the caller's 64-byte
        // buffer (read) or that shipped 4 GiB of the caller's memory (write)
        // — libsmb2 fork amsmb2-fork-11. The balance is capped now (next
        // test), but the clamp and the send gate must hold on their own:
        // forge the negative balance and inspect what queues.
        let (client, peer) = try makeClient()
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 64)
        buffer.initialize(repeating: 0x42, count: 64)
        defer {
            // Teardown completes the queued PDUs that still reference buffer.
            client.destroyContext()
            buffer.deallocate()
            _ = close(peer)
        }
        let noop: smb2_command_cb = { _, _, _, _ in }
        var fileId: smb2_file_id = UUID().uuid
        try client.withThreadSafeContext { context in
            context.pointee.credits = -1000
            let handle = try smb2_fh_from_file_id(context, &fileId).unwrap()
            XCTAssertEqual(smb2_pread_async(context, handle, buffer, 64, 0, noop, nil), 0)
            XCTAssertEqual(smb2_pwrite_async(context, handle, buffer, 64, 0, noop, nil), 0)

            // Nothing may reach the wire on a negative balance, so both
            // requests are still queued. This locks the send gate because
            // smb2_add_to_outqueue() flushes opportunistically at queue
            // time: with the gate intact the flush is a no-op and the PDUs
            // stay here; with the gate broken they are sent and the queue
            // is empty (which is what the [] failure looks like).
            // out.iov[1] is the fixed request body; Length sits at offset
            // 4 for READ and WRITE alike.
            var lengths: [UInt32] = []
            var pdu = context.pointee.outqueue
            while let current = pdu {
                let body = withUnsafePointer(to: &current.pointee.out.iov) {
                    $0.withMemoryRebound(to: smb2_iovec.self, capacity: 2) { $0[1] }
                }
                let raw = UnsafeRawPointer(try body.buf.unwrap())
                lengths.append(UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: 4, as: UInt32.self)))
                pdu = current.pointee.next
            }
            XCTAssertEqual(lengths, [64, 64], "both requests stay queued carrying the caller's length")
        }
    }

    func test_CreditGrantsAreCappedAtMaxCredits() throws {
        // The balance only ever grows by what replies grant; without a cap
        // ~32k replies granting 65535 each overflow it. The client never
        // asks for more than MAX_CREDITS in total, so cap it there.
        let (client, peer) = try makeClient()
        try client.withThreadSafeContext { $0.pointee.credits = 1000 }
        let finished = expectation(description: "Granting peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                let count = 16
                var header = response(for: request)
                header.put(UInt16.max, at: 14) // CreditResponse: the largest possible grant
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(count), at: 4)
                var reply = header + body + Data(repeating: 0x41, count: count)
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)
                var byte: UInt8 = 0
                _ = recv(peer, &byte, 1, 0)
            } catch {
                XCTFail("Granting peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertEqual(try file.read(length: 64), Data(repeating: 0x41, count: 16))
        let balance = try client.withThreadSafeContext { $0.pointee.credits }
        XCTAssertEqual(balance, MAX_CREDITS, "1000 - 1 + 65535 must saturate at MAX_CREDITS")
    }

    // MARK: nonces and challenges come from a CSPRNG on every platform

    func test_RandomBytesComeFromAStrongSource() {
        // smb2_random_bytes() returns 0 when a strong source filled the
        // buffer and -1 when it fell back to random() (~32 bits of
        // guessable seed). The source is picked in include/apple/config.h:
        // arc4random_buf on Darwin, getrandom/urandom on Linux.
        var first = [UInt8](repeating: 0, count: 32)
        var second = [UInt8](repeating: 0, count: 32)
        XCTAssertEqual(smb2_random_bytes(&first, UInt32(first.count)), 0)
        XCTAssertEqual(smb2_random_bytes(&second, UInt32(second.count)), 0)
        XCTAssertNotEqual(first, second)
        XCTAssertNotEqual(first, [UInt8](repeating: 0, count: 32))
    }

    // MARK: the write clamp must match the encoder's non-multi-credit clamp

    func test_WriteClampMatchesEncodeLayerForNonMultiCredit() throws {
        // With dialect > 0202 but multi-credit not negotiated, the encoder
        // truncates Write requests to 64 KiB. The pwrite-side clamp used to
        // miss that, so the reply ceiling stayed at the full request size
        // and a forged reply claiming (64 KiB, request] bytes silently
        // skipped data in sequential writes (libsmb2 fork amsmb2-fork-12).
        let (client, peer) = try makeClient() // supports_multi_credit = 0
        // Negotiate a max write larger than the request, so only the
        // encoder's non-multi-credit clamp (the one under test) can reduce
        // it. With the 64 KiB default in makeClient the first size clamp
        // would mask the mutant.
        try client.withThreadSafeContext { $0.pointee.max_write_size = 1 << 20 }
        // Lock-strength note: with credits < 8 the credit clamp alone would
        // also reduce the count below the forged 512 KiB claim and this test
        // would stop distinguishing the encoder-alignment clamp (see the
        // round-11 mutation audit). makeClient's 32 leaves 4x margin.
        let finished = expectation(description: "Forging peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                while true {
                    let request = try receivePacket(peer)
                    XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_WRITE.rawValue))
                    XCTAssertEqual(
                        request.number(at: 64 + 4, UInt32.self), 65536,
                        "wire Length is the encoder's 64 KiB clamp"
                    )
                    // Forged: claims 512 KiB written — more than the 64 KiB
                    // on the wire, inside the unfixed clamp's window.
                    var body = Data(repeating: 0, count: 16)
                    body.put(UInt16(17), at: 0)
                    body.put(UInt32(512 * 1024), at: 4)
                    var reply = response(for: request) + body
                    var length = UInt32(reply.count).bigEndian
                    reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                    try sendAll(peer, reply)
                }
            } catch {
                // The client tore the socket down after rejecting the reply.
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        XCTAssertThrowsError(try file.write(toAbsoluteOffset: 0, data: Data(repeating: 0x42, count: 1 << 20))) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EIO)
        }
    }

    // MARK: the recursive-listing budget bounds hostile walks

    func test_RecursiveListingBudget() throws {
        // The walk is server-driven; a hostile server can produce directory
        // entries forever (the self-referential form keeps the path constant,
        // so only the entry cap stops it) or grow paths past the 16-bit
        // CREATE NameLength wrap. Both caps must trip fail-closed.
        let maxEntries = SMB2Directory.recursiveListingMaxEntries
        let maxPath = SMB2Directory.recursiveListingMaxPathUTF16Count

        XCTAssertNoThrow(try SMB2Directory.checkRecursiveListingBudget(entries: maxEntries, pathUTF16Count: maxPath))
        XCTAssertThrowsError(try SMB2Directory.checkRecursiveListingBudget(entries: maxEntries + 1, pathUTF16Count: 1)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EFBIG)
        }
        XCTAssertThrowsError(try SMB2Directory.checkRecursiveListingBudget(entries: 1, pathUTF16Count: maxPath + 1)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EINVAL)
        }
    }

    // MARK: validation failures still deliver completions asynchronously

    func test_ValidationErrorsDeliverCompletionAsynchronously() {
        // The class documents that completions run on an internal queue.
        // The validation-failure paths (negative offset, unrepresentable
        // date) used to call back synchronously on the caller's thread,
        // which deadlocks callers that dispatch_sync back into that queue.
        // Thread identity is compared via description (Thread itself is not
        // Sendable; Thread.current returns the same instance — and thus the
        // same description — for the same thread).
        final class SendableBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value = ""
            func set(_ description: String) {
                lock.lock(); value = description; lock.unlock()
            }
            func get() -> String {
                lock.lock(); defer { lock.unlock() }; return value
            }
        }
        let manager = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: nil)!
        let callerDescription = Thread.current.description
        let appendFinished = expectation(description: "append completion delivered")
        let attributesFinished = expectation(description: "setAttributes completion delivered")
        let appendBox = SendableBox()
        let attributesBox = SendableBox()

        manager.append(data: Data([1]), toPath: "file", offset: -5, progress: nil) { _ in
            appendBox.set(Thread.current.description)
            appendFinished.fulfill()
        }
        manager.setAttributes(
            attributes: [.contentModificationDateKey: Date.distantPast], ofItemAtPath: "file"
        ) { _ in
            attributesBox.set(Thread.current.description)
            attributesFinished.fulfill()
        }
        wait(for: [appendFinished, attributesFinished], timeout: 5)
        XCTAssertNotEqual(appendBox.get(), callerDescription, "append completion must not run on the caller's thread")
        XCTAssertNotEqual(attributesBox.get(), callerDescription, "setAttributes completion must not run on the caller's thread")
    }

    // MARK: teardown sweeps handles the caller never closed

    func test_DestroyContextSweepsUnclosedHandles() throws {
        // smb2_destroy_context() promises to free any open smb2fh/smb2dir.
        // Open handles and drop them without closing: the teardown must sweep
        // them (under ASan: exactly once, no double free, no corruption).
        // Note: SMB2FileHandle.deinit closes its handle first, so on the
        // happy path the sweep is a no-op — this case guards the teardown
        // not crashing when state is torn down around live handles; the
        // sweep itself is verified by the malloc-zone probe in FORK.md
        // (macOS ASan cannot detect the leak).
        let (client, peer) = try makeClient()
        let finished = expectation(description: "sweep peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            var byte: UInt8 = 0
            _ = recv(peer, &byte, 1, 0) // context torn down without traffic
        }
        var handles = [SMB2FileHandle]()
        for _ in 0..<64 {
            handles.append(try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client))
        }
        handles.removeAll()
        client.destroyContext()
        XCTAssertFalse(client.isActive)
        wait(for: [finished], timeout: 10)
    }

    // MARK: a reply delivered right before the peer hangs up must survive

    func test_ReadSucceedsWhenPeerClosesRightAfterReply() throws {
        // POLLIN|POLLHUP are reported together when the peer answers and
        // immediately closes: the reply sitting in the socket buffer must be
        // processed (fork "drain POLLHUP input") instead of being discarded
        // in favor of a connection error — that would report a write the
        // server already performed as failed.
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Closing-after-reply peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
                let count = 16
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(count), at: 4)
                var reply = response(for: request) + body + Data(repeating: 0x42, count: count)
                var length = UInt32(reply.count).bigEndian
                reply = withUnsafeBytes(of: &length) { Data($0) } + reply
                try sendAll(peer, reply)
                // The reply lands and the socket dies in the same burst; the
                // kernel reports POLLIN|POLLHUP together.
            } catch {
                XCTFail("Reply-then-close peer: \(error)")
            }
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        let data = try file.read(length: 64)
        XCTAssertEqual(data, Data(repeating: 0x42, count: 16))
    }

    // MARK: fd 0 is a valid socket

    func test_FileDescriptorZeroIsValidSocket() {
        XCTAssertTrue(FileDescriptor(rawValue: 0).isValidSocket)
        XCTAssertFalse(FileDescriptor.invalid.isValidSocket)
    }

    // MARK: notify chain is traversed exactly once per entry and freed

    func test_NotifyChainTraversalAndFree() throws {
        let client = try SMB2Client()
        defer { client.destroyContext() }

        func makeNode(_ name: String, action: UInt32)
            -> UnsafeMutablePointer<smb2_file_notify_change_information>
        {
            let node = UnsafeMutablePointer<smb2_file_notify_change_information>.allocate(capacity: 1)
            // strdup so the name is freed by C's free(), matching the
            // chain's ownership contract exactly.
            node.initialize(
                to: smb2_file_notify_change_information(action: action, name: strdup(name), next: nil)
            )
            return node
        }

        // three linked entries
        let first = makeNode("first", action: 3)
        let second = makeNode("second", action: 2)
        let third = makeNode("third", action: 1)
        first.pointee.next = second
        second.pointee.next = third

        // The initializer takes ownership of the chain and frees it via
        // free_smb2_file_notify_change_information(); do not touch it after.
        let changes = try client.withThreadSafeContext { try [SMB2FileChangeInfo]($0, first) }
        // Exactly one entry per node: the old loop duplicated the first and
        // dropped the last.
        XCTAssertEqual(changes.count, 3)
        XCTAssertEqual(changes[0].fileName, "first")
        XCTAssertEqual(changes[0].action.rawValue, 3)
        XCTAssertEqual(changes[1].fileName, "second")
        XCTAssertEqual(changes[2].fileName, "third")
    }

    // MARK: queue-time encryption abort completes the compound immediately

    func test_StatWithSealButNoKeyFailsFast() throws {
        // With seal negotiated but no session key, smb2_queue_pdu() fails to
        // encrypt and aborts the whole compound before it is sent. The
        // members' callbacks must fire at once (libsmb2 fork commit
        // "complete compound state on queue-time aborts") with
        // SMB2_STATUS_SHUTDOWN, which maps to EIO (not EPERM/ENOTCONN).
        let client = try SMB2Client()
        defer { client.destroyContext() }
        try client.withThreadSafeContext { context in
            context.pointee.seal = 1
            context.pointee.fd = -1
        }
        client.timeout = 5
        let started = Date()
        XCTAssertThrowsError(try client.stat("file")) { error in
            // EIO + immediacy (asserted below) is the contract; without the
            // fork fix the callback never runs, the caller sees a bare
            // ENOTCONN from the dead socket, and the call only ends at the
            // timeout backstop. The STATUS_SHUTDOWN text is a Darwin-only
            // bonus: on Linux the same status surfaces through the errno
            // description ("Input/output error") instead.
            XCTAssertEqual((error as? POSIXError)?.code, .EIO)
            #if canImport(Darwin)
            XCTAssertTrue(
                (error as? POSIXError)?.localizedDescription.contains("SHUTDOWN") == true,
                "expected the teardown status in the description, got: \(error)"
            )
            #endif
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 3, "must fail immediately, not via the timeout backstop")
    }

    // MARK: append rejects negative offsets locally

    func test_AppendRejectsNegativeOffset() {
        let manager = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: nil)!
        let finished = expectation(description: "append rejected")
        manager.append(data: Data([1]), toPath: "file", offset: -5, progress: nil) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EINVAL)
            finished.fulfill()
        }
        wait(for: [finished], timeout: 5)
    }

    // MARK: a refused connect surfaces ECONNREFUSED on every platform

    func test_ConnectRefusedSurfacesConnectionRefused() throws {
        // Reserve a port and release it again: connecting to the now-unbound
        // port is refused. macOS reports that as POLLHUP (without POLLERR),
        // and the connect callback must still complete with the real socket
        // error instead of a teardown placeholder (which used to degrade
        // into ENODATA "Invalid/Empty data." at the public API).
        let reserved = socket(AF_INET, streamSocket, 0)
        guard reserved >= 0 else { throw POSIXError(.EIO) }
        defer { _ = close(reserved) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let addressSize = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                #if canImport(Darwin)
                Darwin.bind(reserved, $0, addressSize)
                #else
                Glibc.bind(reserved, $0, addressSize)
                #endif
            }
        }
        XCTAssertEqual(bound, 0)
        var size = addressSize
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(reserved, $0, &size) }
        }
        XCTAssertEqual(named, 0)
        let port = UInt16(bigEndian: address.sin_port)
        _ = close(reserved) // release: the port is unbound, connects get RST

        let manager = SMB2Manager(url: URL(string: "smb://127.0.0.1:\(port)")!, credential: nil)!
        manager.timeout = 5
        let finished = expectation(description: "connect failed")
        manager.connectShare(name: "share") { error in
            defer { finished.fulfill() }
            guard let posixError = error as? POSIXError else {
                return XCTFail("Expected a POSIXError, got: \(String(describing: error))")
            }
            XCTAssertEqual(posixError.code, .ECONNREFUSED, "\(posixError)")
        }
        wait(for: [finished], timeout: 15)
    }
}

// Socketpair helpers mirroring SMB2LifetimeTests (file-private there).
private var streamSocket: Int32 {
    #if canImport(Darwin)
    SOCK_STREAM
    #else
    Int32(SOCK_STREAM.rawValue)
    #endif
}

private func makeClient() throws -> (SMB2Client, Int32) {
    var sockets: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, streamSocket, 0, &sockets) == 0 else { throw POSIXError(.EIO) }
    let client = try SMB2Client()
    try client.withThreadSafeContext { context in
        context.pointee.fd = sockets[0]
        context.pointee.credits = 32
        context.pointee.dialect = UInt16(SMB2_VERSION_0302.rawValue)
        context.pointee.max_read_size = 65_536
        context.pointee.max_write_size = 65_536
        context.pointee.max_transact_size = 65_536
    }
    XCTAssertEqual(fcntl(sockets[0], F_SETFL, O_NONBLOCK), 0)
    var deadline = timeval(tv_sec: 8, tv_usec: 0)
    _ = setsockopt(sockets[1], SOL_SOCKET, SO_RCVTIMEO, &deadline, socklen_t(MemoryLayout<timeval>.size))
    #if canImport(Darwin)
    var noSignal: Int32 = 1
    _ = setsockopt(sockets[1], SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
    #endif
    client.timeout = 1
    return (client, sockets[1])
}

private func receiveAll(_ fd: Int32, _ count: Int) throws -> Data {
    var data = Data(repeating: 0, count: count)
    var offset = 0
    while offset < count {
        let received = data.withUnsafeMutableBytes {
            recv(fd, $0.baseAddress!.advanced(by: offset), count - offset, 0)
        }
        guard received > 0 else { throw POSIXError(.EIO) }
        offset += received
    }
    return data
}

private func receivePacket(_ fd: Int32) throws -> Data {
    let prefix = try receiveAll(fd, 4)
    let count = prefix.reduce(0) { ($0 << 8) | Int($1) }
    guard count >= 64, count <= 8 << 20 else { throw POSIXError(.EIO) }
    return try receiveAll(fd, count)
}

private func sendAll(_ fd: Int32, _ data: Data) throws {
    var offset = 0
    while offset < data.count {
        let sent = data.withUnsafeBytes { bytes in
            #if canImport(Darwin)
            send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
            #else
            send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, Int32(MSG_NOSIGNAL))
            #endif
        }
        guard sent > 0 else { throw POSIXError(.EIO) }
        offset += sent
    }
}

private func response(for request: Data) -> Data {
    var header = Data(request.prefix(64))
    header.put(UInt32(0), at: 8)
    header.put(UInt16(1), at: 14)
    header.put(UInt32(SMB2_FLAGS_SERVER_TO_REDIR), at: 16)
    header.put(UInt32(0), at: 20)
    return header
}

private extension Data {
    mutating func put<T: FixedWidthInteger>(_ value: T, at offset: Int) {
        var value = value.littleEndian
        Swift.withUnsafeBytes(of: &value) { replaceSubrange(offset..<offset + $0.count, with: $0) }
    }

    func number<T: FixedWidthInteger>(at offset: Int, _ type: T.Type) -> T {
        withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: type)) }
    }
}
