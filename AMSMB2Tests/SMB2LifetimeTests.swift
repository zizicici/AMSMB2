//
//  SMB2LifetimeTests.swift
//  AMSMB2
//
//  Distributed under MIT license.
//

import XCTest
import SMB2
#if canImport(Darwin)
import Darwin
#else
import Glibc
import FoundationNetworking
#endif
@testable import AMSMB2

final class SMB2LifetimeTests: XCTestCase {
    func testCancelledSymlinkDeletesTheFileCreatedForItsReparsePoint() async throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: .global())
        func reply(to request: Data, body: Data) throws {
            let packet = response(for: request) + body
            var length = UInt32(packet.count).bigEndian
            try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + packet)
        }

        let link = Task { try await session.createSymbolicLink(atPath: "link", withDestinationPath: "target") }
        let create = try receivePacket(peer)
        XCTAssertEqual(create.number(at: 12, UInt16.self), UInt16(SMB2_CREATE.rawValue))
        let read = SMB2_FILE_READ_DATA | SMB2_FILE_READ_ATTRIBUTES | SMB2_FILE_READ_EA | SMB2_READ_CONTROL
        let write = SMB2_FILE_WRITE_DATA | SMB2_FILE_APPEND_DATA | SMB2_FILE_WRITE_ATTRIBUTES | SMB2_FILE_WRITE_EA
        XCTAssertEqual(create.number(at: 88, UInt32.self), UInt32(read | write | SMB2_DELETE | SMB2_SYNCHRONIZE))
        XCTAssertEqual(create.number(at: 96, UInt32.self), UInt32(SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE))
        XCTAssertEqual(create.number(at: 100, UInt32.self), UInt32(SMB2_FILE_CREATE))
        XCTAssertEqual(create.number(at: 104, UInt32.self), UInt32(SMB2_FILE_NO_INTERMEDIATE_BUFFERING | SMB2_FILE_OPEN_REPARSE_POINT))
        link.cancel()
        let fileID = Data((1...16).map(UInt8.init))
        var created = Data(repeating: 0, count: 88)
        created.put(UInt16(89), at: 0)
        created.replaceSubrange(64..<80, with: fileID)
        try reply(to: create, body: created)

        let deletion = try receivePacket(peer)
        guard deletion.number(at: 12, UInt16.self) == UInt16(SMB2_SET_INFO.rawValue) else {
            XCTFail("Cancellation must mark the new file for deletion before closing it")
            return
        }
        XCTAssertEqual(deletion[67], UInt8(SMB2_FILE_DISPOSITION_INFORMATION))
        XCTAssertEqual(deletion[80..<96], fileID)
        XCTAssertEqual(deletion[Int(deletion.number(at: 72, UInt16.self))], 1)
        try reply(to: deletion, body: Data([2, 0]))
        let closeRequest = try receivePacket(peer)
        XCTAssertEqual(closeRequest.number(at: 12, UInt16.self), UInt16(SMB2_CLOSE.rawValue))
        XCTAssertEqual(closeRequest[72..<88], fileID)
        var closed = Data(repeating: 0, count: 60)
        closed.put(UInt16(60), at: 0)
        try reply(to: closeRequest, body: closed)
        do { try await link.value; XCTFail("The cancelled operation succeeded") }
        catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertTrue(client.isActive)
    }

    func testInlineCallbackAndSubmissionRejectionKeepTheContextUsable() throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        XCTAssertThrowsError(try client.async_await { context, pointer in
            SMB2Client.generic_handler(context, -EINVAL, nil, pointer)
            return -EINVAL
        }) { XCTAssertEqual(($0 as? POSIXError)?.code, .EINVAL) }
        XCTAssertThrowsError(try client.async_await { _, _ in -ENOMEM }) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .ENOMEM)
        }
        let result = try client.async_await { context, pointer in
            SMB2Client.generic_handler(context, 7, nil, pointer)
            return 0
        }
        XCTAssertEqual(result, 7)
        XCTAssertTrue(client.isActive)
    }

    func testDestroyWakesPendingEchoWithoutANetworkDeadline() throws {
        let (client, peer) = try makeClient()
        defer { _ = close(peer) }
        client.timeout = 0
        let finished = expectation(description: "interrupted echo")
        DispatchQueue.global().async {
            defer { finished.fulfill() }
            do { try client.echo(); XCTFail("Echo unexpectedly succeeded") }
            catch { XCTAssertEqual((error as? POSIXError)?.code, .ECANCELED) }
        }
        _ = try receivePacket(peer)
        let closed = expectation(description: "owner released the transport")
        DispatchQueue.global().async { client.destroyContext(); closed.fulfill() }
        wait(for: [closed, finished], timeout: 2)
    }

    func testTreeProbeChecksShareWithoutListingOrMetadataAccess() throws {
        let probes: [(share: String, path: String, status: UInt32, disconnects: Bool)] = [
            ("disk", "", UInt32(SMB2_STATUS_SUCCESS), false),
            ("disk", "", UInt32(SMB2_STATUS_ACCESS_DENIED), false),
            ("disk", "", UInt32(SMB2_STATUS_NETWORK_NAME_DELETED), false),
            ("ipc$", "srvsvc", UInt32(SMB2_STATUS_SUCCESS), false),
            ("disk", "", UInt32(SMB2_STATUS_ACCESS_DENIED), true),
            ("disk", "", UInt32(SMB2_STATUS_SUCCESS), true),
        ]
        for (share, path, status, disconnects) in probes {
            let (client, peer) = try makeClient()
            let finished = expectation(description: "tree probe replied")
            DispatchQueue.global().async {
                defer { finished.fulfill() }
                func send(_ packet: Data) throws {
                    var length = UInt32(packet.count).bigEndian
                    try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + packet)
                }
                func finalReply(_ packet: Data) throws {
                    try send(packet)
                    if disconnects { XCTAssertEqual(shutdown(peer, Int32(SHUT_WR)), 0) }
                }
                do {
                    let open = try receivePacket(peer)
                    XCTAssertEqual(open.number(at: 12, UInt16.self), UInt16(SMB2_CREATE.rawValue))
                    XCTAssertEqual(open.number(at: 88, UInt32.self), 0, "DesiredAccess")
                    XCTAssertEqual(open.number(at: 96, UInt32.self),
                                   UInt32(SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE | SMB2_FILE_SHARE_DELETE))
                    XCTAssertEqual(open.number(at: 100, UInt32.self), UInt32(SMB2_FILE_OPEN))
                    let nameLength = Int(open.number(at: 110, UInt16.self))
                    XCTAssertEqual(nameLength, path.utf16.count * 2)
                    if nameLength != 0 {
                        let nameOffset = Int(open.number(at: 108, UInt16.self))
                        let name = open.dropFirst(nameOffset).prefix(nameLength)
                        XCTAssertEqual(String(data: name, encoding: .utf16LittleEndian), path)
                    }
                    var header = response(for: open)
                    header.put(status, at: 8)
                    guard status == SMB2_STATUS_SUCCESS else {
                        try finalReply(header + Data([9, 0, 0, 0, 0, 0, 0, 0]))
                        return
                    }
                    let fileID = Data((1...16).map(UInt8.init))
                    var created = Data(repeating: 0, count: 88)
                    created.put(UInt16(89), at: 0)
                    created.replaceSubrange(64..<80, with: fileID)
                    try send(header + created)
                    let close = try receivePacket(peer)
                    XCTAssertEqual(close.number(at: 12, UInt16.self), UInt16(SMB2_CLOSE.rawValue))
                    XCTAssertEqual(close[72..<88], fileID)
                    var closed = Data(repeating: 0, count: 60)
                    closed.put(UInt16(60), at: 0)
                    try finalReply(response(for: close) + closed)
                } catch { XCTFail("Tree probe peer: \(error)") }
            }
            if status == SMB2_STATUS_NETWORK_NAME_DELETED {
                XCTAssertThrowsError(try client.verifyTree(share: share))
                XCTAssertFalse(client.isActive)
            } else if disconnects {
                // A probe can win the race with EOF. If the owner has already
                // consumed it, verification must fail even after a usable reply.
                do {
                    try client.verifyTree(share: share)
                    XCTAssertTrue(client.isActive)
                } catch {
                    XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN)
                    XCTAssertFalse(client.isActive)
                }
            } else {
                XCTAssertNoThrow(try client.verifyTree(share: share))
                XCTAssertTrue(client.isActive)
            }
            client.destroyContext()
            wait(for: [finished], timeout: 5)
            _ = close(peer)
        }
    }

    func testUploadProducerCanUseTheOnlyCallbackWorker() async throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let worker = DispatchQueue(label: "test.sole-callback-worker")
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: worker)
        let source = AsyncThrowingStream<Data, any Error>(unfolding: {
            await withCheckedContinuation { continuation in
                worker.async { continuation.resume() }
            }
            throw POSIXError(.EINTR)
        })
        let finished = expectation(description: "Producer can finish before creating a remote file")
        session.write(stream: source, toPath: "unused", progress: nil) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EINTR)
            finished.fulfill()
        }
        await fulfillment(of: [finished], timeout: 3)
    }

    func testConnectionLossWakesOnlyUploadsOnTheLostTransport() async throws {
        let generation = SMB2Client.Cancellation()
        let (lost, peer) = try makeClient(cancellation: generation)
        let (healthy, otherPeer) = try makeClient(cancellation: generation)
        defer { lost.destroyContext(); healthy.destroyContext(); _ = close(peer); _ = close(otherPeer) }
        let session = SMBSession(client: lost, share: "old", encrypted: false, queue: .global())
        let other = SMBSession(client: healthy, share: "new", encrypted: false, queue: .global())
        let waiting = expectation(description: "both uploads await input")
        waiting.expectedFulfillmentCount = 2
        func startUpload(on session: SMBSession, expecting code: POSIXErrorCode, ended: XCTestExpectation)
            -> AsyncThrowingStream<Data, any Error>.Continuation {
            let input = AsyncThrowingStream<Data, any Error>.makeStream()
            let source = AsyncThrowingStream<Data, any Error>(unfolding: {
                waiting.fulfill()
                var iterator = input.stream.makeAsyncIterator()
                return try await iterator.next()
            })
            session.write(stream: source, toPath: "test", progress: nil) { error in
                XCTAssertEqual((error as? POSIXError)?.code, code)
                ended.fulfill()
            }
            return input.continuation
        }

        let ended = expectation(description: "lost upload finished")
        let otherEnded = expectation(description: "healthy upload returned its own source error")
        let input = startUpload(on: session, expecting: .ENOTCONN, ended: ended)
        let otherInput = startUpload(on: other, expecting: .EINTR, ended: otherEnded)
        defer { input.finish(); otherInput.finish() }
        await fulfillment(of: [waiting], timeout: 2)
        let echo = Task { try await session.echo() }
        _ = try receivePacket(peer)
        _ = shutdown(peer, Int32(SHUT_RDWR))
        do { try await echo.value; XCTFail("The disconnected peer answered ECHO") }
        catch { XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN) }
        let drained = expectation(description: "graceful close drained the lost upload")
        Task {
            do { try await session.close(); XCTFail("The disconnected peer confirmed LOGOFF") }
            catch { XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN) }
            drained.fulfill()
        }
        await fulfillment(of: [ended, drained], timeout: 2)
        otherInput.finish(throwing: POSIXError(.EINTR))
        await fulfillment(of: [otherEnded], timeout: 2)
        XCTAssertTrue(healthy.isActive)
    }

    func testRetiredTransportWaitsForNativeDestructionAfterItsLastReferenceIsReleased() throws {
        let cancellation = SMB2Client.Cancellation()
        let resumeOwner = DispatchSemaphore(value: 0)
        let releaseClient = DispatchSemaphore(value: 0)
        var client: SMB2Client? = try SMB2Client(cancellation: cancellation)
        let isDeinitializing = { [weak client] in client == nil }
        client?.enqueueNative { resumeOwner.wait() }
        DispatchQueue.global().async { [client] in
            releaseClient.wait()
            withExtendedLifetime(client) {}
        }
        client = nil
        releaseClient.signal()

        // The weak reference clears at the start of deinit. Its native destruction
        // is still queued behind resumeOwner, even after all cancellation handlers run.
        let deadline = DispatchTime.now() + 2
        while !isDeinitializing(), DispatchTime.now() < deadline { Thread.sleep(forTimeInterval: 0.001) }
        guard isDeinitializing() else {
            resumeOwner.signal()
            return XCTFail("The client's last reference was not released")
        }
        let closed = cancellation.cancel()
        XCTAssertEqual(closed.wait(timeout: .now()), .timedOut)
        resumeOwner.signal()
        XCTAssertEqual(closed.wait(timeout: .now() + 2), .success)
    }

    func testCancellingAQueuedMutationPreservesTheSubmittedRequest() async throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let session = SMBSession(client: client, share: "test", encrypted: false,
                                 queue: DispatchQueue(label: "test.requests", attributes: .concurrent))
        let first = Task { try await session.echo() }
        let echo = try receivePacket(peer)
        let cancelled = expectation(description: "unsubmitted operation cancelled before ECHO reply")
        let queued = expectation(description: "mutation admitted")
        let mutation = Task {
            do {
                try await SMBTaskOperation.run { finish in
                    session.createDirectory(atPath: "cancelled", completionHandler: finish)
                    queued.fulfill()
                }
                XCTFail("Mutation succeeded")
            }
            catch { XCTAssertTrue(error is CancellationError) }
            cancelled.fulfill()
        }
        await fulfillment(of: [queued], timeout: 1)
        first.cancel()
        mutation.cancel()
        await fulfillment(of: [cancelled], timeout: 1)
        let reply = response(for: echo) + Data([4, 0, 0, 0])
        var length = UInt32(reply.count).bigEndian
        try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + reply)
        try await first.value
        XCTAssertTrue(client.isActive)
        var event = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(poll(&event, 1, 0), 0)
    }

    func testCancellingQueuedWriteReleasesDataBeforeOwnerResumes() async throws {
        let client = try SMB2Client()
        let resumeOwner = DispatchSemaphore(value: 0)
        client.enqueueNative { resumeOwner.wait() }
        let transfers = DispatchQueue(label: "test.queuedWrite")
        transfers.suspend()
        defer {
            transfers.resume()
            resumeOwner.signal()
        }
        let selected = SMBSession(client: client, share: "test", encrypted: false, queue: transfers)
        for streamed in [false, true] {
            let queued = expectation(description: "write reached session admission")
            let released = expectation(description: "cancelled write released its input")
            let session = AdmissionObserver(session: selected, admitted: queued)
            let upload = Task {
                let size = 64 * 1024
                let bytes = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
                bytes.initializeMemory(as: UInt8.self, repeating: 1, count: size)
                let data = Data(bytesNoCopy: bytes, count: size, deallocator: .custom { bytes, _ in
                    bytes.deallocate()
                    released.fulfill()
                })
                let progress: SMB2FileOperations.WriteProgressHandler = { $0 <= Int64(data.count) }
                if streamed {
                    let chunks = AsyncStream<Data> { continuation in
                        continuation.yield(data)
                        continuation.finish()
                    }
                    try await session.write(stream: chunks, toPath: "cancelled", progress: progress)
                } else {
                    try await session.write(data: data, toPath: "cancelled", progress: progress)
                }
            }
            await fulfillment(of: [queued], timeout: 2)
            upload.cancel()
            do { try await upload.value; XCTFail("Cancelled upload succeeded") }
            catch { XCTAssertTrue(error is CancellationError) }
            await fulfillment(of: [released], timeout: 2)
        }
    }

    func testGracefulCloseAfterForcedCloseCannotConfirmLogoff() async throws {
        let (client, peer) = try makeClient()
        defer { _ = close(peer) }
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: .global())
        try await session.close(gracefully: false)
        try await session.close(gracefully: false)
        do {
            try await session.close()
            XCTFail("A local close cannot confirm the server's logoff")
        } catch { XCTAssertEqual((error as? POSIXError)?.code, .ECANCELED) }
    }

    func testOpenAccessMatchesReadListAndTruncateOperations() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "checked requested access")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let opens = [(SMB2_FILE_READ_DATA, SMB2_FILE_NON_DIRECTORY_FILE),
                             (SMB2_FILE_LIST_DIRECTORY, SMB2_FILE_DIRECTORY_FILE),
                             (SMB2_FILE_WRITE_DATA, SMB2_FILE_NON_DIRECTORY_FILE)]
                for (access, options) in opens {
                    let request = try receivePacket(peer)
                    XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_CREATE.rawValue))
                    XCTAssertEqual(request.number(at: 88, UInt32.self), UInt32(access))
                    XCTAssertEqual(request.number(at: 104, UInt32.self), UInt32(options))
                    var reply = response(for: request)
                    reply.put(UInt32(SMB2_STATUS_ACCESS_DENIED), at: 8)
                    reply.append(contentsOf: [9, 0, 0, 0, 0, 0, 0, 0])
                    var size = UInt32(reply.count).bigEndian
                    try sendAll(peer, withUnsafeBytes(of: &size) { Data($0) } + reply)
                }
            } catch { XCTFail("Access check peer: \(error)") }
        }
        defer { client.destroyContext(); wait(for: [finished], timeout: 5) }
        XCTAssertThrowsError(try SMB2FileHandle(forReadingAtPath: "file", on: client)) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EACCES)
        }
        XCTAssertThrowsError(try SMB2Directory.read("folder", on: client)) { XCTAssertEqual(($0 as? POSIXError)?.code, .EACCES) }
        XCTAssertThrowsError(try client.resize("file", to: 5)) { XCTAssertEqual(($0 as? POSIXError)?.code, .EACCES) }
    }

    func testStreamReadsOneChunkAheadAndCancellationDoesNotWaitForItsReply() async throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: .global())
        let stream: AsyncThrowingStream<Data, any Error> = session.contents(atPath: "file", range: 0..<4)
        @Sendable func pull() async throws -> Data? {
            var iterator = stream.makeAsyncIterator()
            return try await iterator.next()
        }
        func replyByte(at offset: UInt64, _ value: UInt8) throws {
            let request = try receivePacket(peer)
            XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
            XCTAssertEqual(request.number(at: 72, UInt64.self), offset)
            var body = Data(repeating: 0, count: 16)
            body.put(UInt16(17), at: 0)
            body[2] = 80
            body.put(UInt32(1), at: 4)
            body.append(value)
            try sendReply(peer, to: request, body: body)
        }

        var socket = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(poll(&socket, 1, 50), 0, "Creating the stream must not open the file")
        let first = Task { try await pull() }
        let open = try receivePacket(peer)
        XCTAssertEqual(open.number(at: 12, UInt16.self), UInt16(SMB2_CREATE.rawValue))
        var opened = Data(repeating: 0, count: 88)
        opened.put(UInt16(89), at: 0)
        opened.put(UInt64(4), at: 48)
        opened.replaceSubrange(64..<80, with: Data(repeating: 1, count: 16))
        try sendReply(peer, to: open, body: opened)
        try replyByte(at: 0, 11)
        let firstByte = try await first.value
        XCTAssertEqual(firstByte, Data([11]))
        try replyByte(at: 1, 22) // No second pull yet.
        XCTAssertEqual(poll(&socket, 1, 50), 0, "The third read needs another pull")
        let secondByte = try await pull()
        XCTAssertEqual(secondByte, Data([22]))

        let third = try receivePacket(peer)
        XCTAssertEqual(third.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
        XCTAssertEqual(third.number(at: 72, UInt64.self), 2)
        let started = expectation(description: "Consumer waiting for prefetched data")
        let waiting = Task {
            started.fulfill()
            return try await pull()
        }
        await fulfillment(of: [started], timeout: 2)
        waiting.cancel()
        do {
            let cancelled = try await waiting.value
            XCTAssertNil(cancelled)
        } catch { XCTAssertTrue(error is CancellationError) }
        // The native READ still has no reply. Forced close interrupts it.
        try await session.close(gracefully: false)
    }

    func testDownloadUsesDataOnlyOpenAndItsReportedLength() async throws {
        let (client, peer) = try makeClient()
        let session = SMBSession(client: client, share: "test", encrypted: false, queue: .global())
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { client.destroyContext(); try? FileManager.default.removeItem(at: url) }
        let server = Task.detached {
            defer { _ = close(peer) }
            let open = try receivePacket(peer)
            XCTAssertEqual(open.number(at: 12, UInt16.self), UInt16(SMB2_CREATE.rawValue))
            guard open.number(at: 88, UInt32.self) == SMB2_FILE_READ_DATA else {
                try sendReply(peer, to: open, body: Data([9, 0, 0, 0, 0, 0, 0, 0]), status: UInt32(SMB2_STATUS_ACCESS_DENIED))
                return
            }
            var opened = Data(repeating: 0, count: 88)
            opened.put(UInt16(89), at: 0)
            opened.put(UInt32(1), at: 4)
            opened.put(UInt64(4), at: 48) // EndofFile at OPEN
            opened.replaceSubrange(64..<80, with: Data(repeating: 1, count: 16))
            try sendReply(peer, to: open, body: opened)

            // The underlying file has since grown. A short read must advance to the
            // remainder of the original four bytes without extending the transfer.
            for offset in [0, 2] {
                let read = try receivePacket(peer)
                XCTAssertEqual(read.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
                XCTAssertEqual(read.number(at: 68, UInt32.self), UInt32(4 - offset))
                XCTAssertEqual(read.number(at: 72, UInt64.self), UInt64(offset))
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(2), at: 4)
                body.append(contentsOf: "abcdef".utf8.dropFirst(offset).prefix(2))
                try sendReply(peer, to: read, body: body)
            }
            let closeRequest = try receivePacket(peer)
            XCTAssertEqual(closeRequest.number(at: 12, UInt16.self), UInt16(SMB2_CLOSE.rawValue))
            var closed = Data(repeating: 0, count: 60)
            closed.put(UInt16(60), at: 0)
            try sendReply(peer, to: closeRequest, body: closed)
        }
        try await session.downloadItem(atPath: "backup", to: url) { _, total in
            XCTAssertEqual(total, 4)
            return true
        }
        try await server.value
        XCTAssertEqual(try Data(contentsOf: url), Data("abcd".utf8))
    }

    func testExpiredDirectoryDeadlineLeavesUnsubmittedRequestAndSessionAlone() throws {
        let (client, peer) = try makeClient()
        defer { client.destroyContext(); _ = close(peer) }
        let expired = ProcessInfo.processInfo.systemUptime - 10
        XCTAssertThrowsError(try SMB2FileHandle(
            path: "folder", desiredAccess: .listDirectory, createDisposition: .open,
            createOptions: .directoryFile, since: expired, on: client
        )) { XCTAssertEqual(($0 as? POSIXError)?.code, .ETIMEDOUT) }
        XCTAssertTrue(client.isActive)
        var socket = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(poll(&socket, 1, 0), 0)
    }

    func testAppendUsesOneExistingFileHandleForTruncateAndWrite() throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "append commands completed")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            let fileID = Data((1...16).map(UInt8.init))
            do {
                for command in [SMB2_CREATE, SMB2_SET_INFO, SMB2_WRITE, SMB2_FLUSH, SMB2_CLOSE] {
                    let request = try receivePacket(peer)
                    let actual = request.number(at: 12, UInt16.self)
                    XCTAssertEqual(actual, UInt16(command.rawValue))
                    guard actual == UInt16(command.rawValue) else { return }
                    XCTAssertEqual(request.number(at: 20, UInt32.self), 0, "expected a standalone command")
                    var body: Data
                    switch command {
                    case SMB2_CREATE:
                        XCTAssertEqual(request.number(at: 88, UInt32.self), UInt32(SMB2_FILE_WRITE_DATA))
                        XCTAssertEqual(request.number(at: 100, UInt32.self), UInt32(SMB2_FILE_OPEN))
                        body = Data(repeating: 0, count: 88)
                        body.put(UInt16(89), at: 0)
                        body.replaceSubrange(64..<80, with: fileID)
                    case SMB2_SET_INFO:
                        XCTAssertEqual(request[67], UInt8(SMB2_FILE_END_OF_FILE_INFORMATION))
                        let dataOffset = Int(request.number(at: 72, UInt16.self))
                        XCTAssertEqual(request.number(at: dataOffset, UInt64.self), 3)
                        XCTAssertEqual(request[80..<96], fileID)
                        body = Data([2, 0])
                    case SMB2_WRITE:
                        XCTAssertEqual(request[80..<96], fileID)
                        XCTAssertEqual(request.number(at: 72, UInt64.self), 3)
                        body = Data(repeating: 0, count: 16)
                        body.put(UInt16(17), at: 0)
                        body.put(UInt32(1), at: 4)
                    default:
                        XCTAssertEqual(request[72..<88], fileID)
                        let size = command == SMB2_FLUSH ? 4 : 60
                        body = Data(repeating: 0, count: size)
                        body.put(UInt16(size), at: 0)
                    }
                    let reply = response(for: request) + body
                    var size = UInt32(reply.count).bigEndian
                    try sendAll(peer, withUnsafeBytes(of: &size) { Data($0) } + reply)
                }
            } catch {
                XCTFail("Append peer: \(error)")
            }
        }
        defer { client.destroyContext(); wait(for: [finished], timeout: 5) }
        try SMBFileTransfer.write(client: client, input: { (Data([7]), nil) }, toPath: "existing", offset: 3)
    }

    func testMutationPreservesItsErrorAndOtherwiseReportsCloseFailure() throws {
        for setInfoFails in [false, true] {
            let (client, peer) = try makeClient()
            let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
            let finished = expectation(description: "server rejected CLOSE")
            DispatchQueue.global().async {
                defer { _ = close(peer); finished.fulfill() }
                do {
                    for command in [SMB2_SET_INFO, SMB2_CLOSE] {
                        let request = try receivePacket(peer)
                        XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(command.rawValue))
                        var reply = response(for: request)
                        if command == SMB2_CLOSE || setInfoFails {
                            let status = command == SMB2_CLOSE ? SMB2_STATUS_ACCESS_DENIED : SMB2_STATUS_DISK_FULL
                            reply.put(UInt32(status), at: 8)
                            reply.append(contentsOf: [9, 0, 0, 0, 0, 0, 0, 0])
                        } else {
                            reply.append(contentsOf: [2, 0])
                        }
                        var length = UInt32(reply.count).bigEndian
                        try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + reply)
                    }
                } catch { XCTFail("Mutation peer: \(error)") }
            }
            XCTAssertThrowsError(try file.withAcknowledgedClose { try file.resize(to: 5) }) {
                XCTAssertEqual(($0 as? POSIXError)?.code, setInfoFails ? .ENOSPC : .EACCES)
            }
            XCTAssertFalse(client.isActive)
            wait(for: [finished], timeout: 5)
        }
    }

    func testLostSessionCannotConfirmAFileClose() throws {
        let (client, peer) = try makeClient()
        defer { _ = close(peer) }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        client.destroyContext()
        XCTAssertThrowsError(try file.close(requireAcknowledgement: true)) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN)
        }
        try file.close()
    }

    func testEnablingTimeoutWakesAnAlreadyPendingRequest() throws {
        let (client, peer) = try makeClient()
        client.timeout = 0
        let finished = expectation(description: "pending echo timed out")
        DispatchQueue.global().async {
            defer { finished.fulfill() }
            do {
                try client.echo()
                XCTFail("Silent peer returned success")
            } catch {
                XCTAssertEqual((error as? POSIXError)?.code, .ETIMEDOUT)
            }
        }
        defer { _ = close(peer) }
        _ = try receivePacket(peer)
        let updated = expectation(description: "setter returned while echo was pending")
        DispatchQueue.global().async {
            client.timeout = 1
            updated.fulfill()
        }
        wait(for: [updated], timeout: 1)
        wait(for: [finished], timeout: 6)
    }

    func testPartialReadTimeoutAbortsBeforeLateBodyAndClose() throws {
        try checkPartialReadTimeout(absoluteOffset: nil)
    }

    func testPartialPreadTimeoutAbortsBeforeLateBodyAndClose() throws {
        try checkPartialReadTimeout(absoluteOffset: 123)
    }

    private func checkPartialReadTimeout(absoluteOffset: UInt64?) throws {
        let (client, peer) = try makeClient()
        let resumeBody = DispatchSemaphore(value: 0)
        let finished = expectation(description: "Late READ peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_READ.rawValue))
                let count = Int(request.number(at: 68, UInt32.self))
                var body = Data(repeating: 0, count: 16)
                body.put(UInt16(17), at: 0)
                body[2] = 80
                body.put(UInt32(count), at: 4)
                let header = response(for: request) + body
                var length = UInt32(header.count + count).bigEndian
                try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + header)
                // The READ has left waitqueue and is now the active receive PDU.
                guard resumeBody.wait(timeout: .now() + 10) == .success else {
                    return XCTFail("Timed out waiting to send the late body")
                }
                // A closed connection may reject this write; either way it must
                // never reach the Swift buffer that has just left scope.
                try? sendAll(peer, Data(repeating: 0x41, count: count))
                var byte: UInt8 = 0
                XCTAssertEqual(recv(peer, &byte, 1, 0), 0, "Client must close the timed out connection")
            } catch {
                XCTFail("READ peer: \(error)")
            }
        }
        let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
        defer {
            resumeBody.signal()
            try? file.close()
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        XCTAssertThrowsError(try {
            if let absoluteOffset {
                return try file.read(toAbsoluteOffset: absoluteOffset, length: 8_192)
            }
            return try file.read(length: 8_192)
        }()) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ETIMEDOUT)
        }
        XCTAssertFalse(client.isActive)
        XCTAssertThrowsError(try client.withThreadSafeContext { _ in })
        resumeBody.signal()
        // This used to service the late body into freed Data storage under ASan.
        try file.close()
    }

    func testRawPDUTimeoutDetachesDecoderAndAbortsContext() throws {
        try checkRawPDUTimeout(partialReply: false)
    }

    func testPartialRawPDUTimeoutDetachesDecoderAndAbortsContext() throws {
        try checkRawPDUTimeout(partialReply: true)
    }

    private func checkRawPDUTimeout(partialReply: Bool) throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: "Silent query peer finished")
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(SMB2_QUERY_INFO.rawValue))
                if partialReply {
                    var body = Data(repeating: 0, count: 8)
                    body.put(UInt16(9), at: 0)
                    body.put(UInt16(72), at: 2)
                    body.put(UInt32(100), at: 4)
                    let header = response(for: request) + body
                    var length = UInt32(header.count + 100).bigEndian
                    try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + header)
                }
                var byte: UInt8 = 0
                XCTAssertEqual(recv(peer, &byte, 1, 0), 0)
            } catch {
                XCTFail("Query peer: \(error)")
            }
        }
        defer { client.destroyContext(); wait(for: [finished], timeout: 10) }
        XCTAssertThrowsError(try client.async_await_pdu(dataHandler: { _, _ in
            XCTFail("A timed out query must not invoke its decoder")
        }) { context, callback in
            var request = smb2_query_info_request()
            request.info_type = UInt8(SMB2_0_INFO_FILE)
            request.file_info_class = UInt8(SMB2_FILE_ALL_INFORMATION)
            request.output_buffer_length = 1_024
            return smb2_cmd_query_info_async(context, &request, SMB2Client.generic_handler, callback)
        }) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ETIMEDOUT)
        }
        XCTAssertFalse(client.isActive)
        XCTAssertThrowsError(try client.withThreadSafeContext { _ in })
    }

    func testStatCompoundPartialReplyTimeoutAbortsAllMembersCleanly() throws {
        try checkCompoundPartialReplyTimeout(
            description: "Partial stat peer finished",
            command: SMB2_CREATE
        ) { client in
            try client.stat("file")
        }
    }

    func testNativeRenameCompoundPartialReplyTimeoutAbortsAllMembersCleanly() throws {
        try checkCompoundPartialReplyTimeout(
            description: "Partial rename peer finished",
            command: SMB2_CREATE
        ) { client in
            try client.async_await { context, callback in
                smb2_rename_async(context, "old", "new", SMB2Client.generic_handler, callback)
            }
        }
    }

    func testTruncateCompoundPartialReplyTimeoutAbortsAllMembersCleanly() throws {
        try checkCompoundPartialReplyTimeout(
            description: "Partial truncate peer finished",
            command: SMB2_CREATE
        ) { client in
            try client.async_await { context, callback in
                smb2_truncate_async(context, "file", 1_024, SMB2Client.generic_handler, callback)
            }
        }
    }

    func testReadlinkCompoundPartialReplyTimeoutAbortsAllMembersCleanly() throws {
        try checkCompoundPartialReplyTimeout(
            description: "Partial readlink peer finished",
            command: SMB2_CREATE
        ) { client in
            try client.readlink("link")
        }
    }

    /// stat/rename/truncate/readlink are all CREATE-led compounds sharing one
    /// C-side callback state between their members. A half-received CREATE
    /// reply leaves the later members queued.
    ///
    /// Completion mechanism (measured): the user-visible ETIMEDOUT comes from
    /// the Swift `timeout + 2` backstop, which tears the context down; the
    /// C-side member accounting (pending refcounting, SHUTDOWN fan-out) runs
    /// during that teardown — so these cases lock the teardown path end to
    /// end, with the ASan run as the memory-safety gate. A pure C-side
    /// timeout completion (without the backstop) is not exercised here.
    private func checkCompoundPartialReplyTimeout(
        description: String,
        command: smb2_command,
        operation: @escaping (SMB2Client) throws -> Void
    ) throws {
        let (client, peer) = try makeClient()
        let finished = expectation(description: description)
        DispatchQueue.global().async {
            defer { _ = close(peer); finished.fulfill() }
            do {
                let request = try receivePacket(peer)
                XCTAssertEqual(request.number(at: 12, UInt16.self), UInt16(command.rawValue))
                var body = Data(repeating: 0, count: 8)
                body.put(UInt16(89), at: 0) // create reply structure size
                body[2] = 0 // oplock level
                body.put(UInt32(1), at: 4) // FILE_OPENED
                // None of the body fields are ever parsed: the fixed section
                // needs 88 bytes and only 8 arrive, so the reply stalls in
                // SMB2_RECV_FIXED and the CREATE PDU becomes smb2->pdu.
                let header = response(for: request) + body
                var length = UInt32(header.count + 100).bigEndian
                try sendAll(peer, withUnsafeBytes(of: &length) { Data($0) } + header)
                // Stall: the CREATE reply never completes. The remaining
                // compound members must be timed out and the context torn down
                // without firing any callback into freed compound state.
                var byte: UInt8 = 0
                XCTAssertEqual(recv(peer, &byte, 1, 0), 0, "Client must close the timed out connection")
            } catch {
                XCTFail("Compound peer: \(error)")
            }
        }
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 10)
        }
        XCTAssertThrowsError(try operation(client)) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ETIMEDOUT)
        }
        XCTAssertFalse(client.isActive)
        XCTAssertThrowsError(try client.withThreadSafeContext { _ in })
    }

    func testContextGettersAndSettersDuringConnectionFailure() throws {
        for _ in 0..<12 {
            let (client, peer) = try makeClient()
            try client.withThreadSafeContext { context in
                context.pointee.server = UnsafePointer(strdup("server"))
                context.pointee.share = UnsafePointer(strdup("share"))
            }
            let operations = DispatchGroup()
            operations.enter()
            DispatchQueue.global().async {
                defer { operations.leave() }
                try? client.echo()
            }
            operations.enter()
            DispatchQueue.global().async {
                defer { _ = close(peer); operations.leave() }
                _ = try? receivePacket(peer)
            }
            DispatchQueue.concurrentPerform(iterations: 6) { worker in
                for iteration in 0..<500 {
                    if worker.isMultiple(of: 2) {
                        try? client.configure(domain: "domain-\(iteration)", workstation: "host", user: "test",
                                              password: nil, encrypted: false)
                    } else {
                        _ = client.isActive
                        _ = client.timeout
                        _ = client.errorString
                    }
                }
            }
            XCTAssertEqual(operations.wait(timeout: .now() + 10), .success)
            XCTAssertThrowsError(try client.withThreadSafeContext { _ in })
        }
    }

    func testConcurrentPublicConnectDisconnectEchoAndDebugDescription() throws {
        // Accept then close locally so every connect fails without external services.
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
        XCTAssertEqual(listen(reserved, 128), 0)
        let stopPeer = DispatchSemaphore(value: 0)
        let peerFinished = expectation(description: "Failing connect peer finished")
        DispatchQueue.global().async {
            defer { peerFinished.fulfill() }
            // A disconnect can retire a queued connect before it opens a socket.
            while stopPeer.wait(timeout: .now()) != .success {
                var event = pollfd(fd: reserved, events: Int16(POLLIN), revents: 0)
                let result = poll(&event, 1, 100)
                if result < 0 && errno == EINTR { continue }
                guard result >= 0 else { return XCTFail("Could not poll the test listener") }
                if result == 0 { continue }
                let peer = accept(reserved, nil, nil)
                guard peer >= 0 else { return XCTFail("Could not accept test connection") }
                _ = close(peer)
            }
        }
        let port = UInt16(bigEndian: address.sin_port)
        let manager = try XCTUnwrap(SMB2Manager(url: URL(string: "smb://127.0.0.1:\(port)")!, credential: nil))
        manager.timeout = 1
        let done = DispatchGroup()
        for _ in 0..<100 {
            done.enter()
            manager.connectShare(name: "unavailable") { _ in done.leave() }
            done.enter()
            manager.disconnectShare(gracefully: false) { _ in done.leave() }
            done.enter()
            manager.echo { _ in done.leave() }
        }
        DispatchQueue.concurrentPerform(iterations: 6) { worker in
            for _ in 0..<1_000 {
                if worker == 0 { manager.timeout = 1 }
                _ = manager.timeout
                _ = manager.debugDescription
            }
        }
        done.enter()
        manager.connectShare(name: "unavailable") { error in
            XCTAssertNotNil(error)
            done.leave()
        }
        XCTAssertEqual(done.wait(timeout: .now() + 30), .success)
        stopPeer.signal()
        wait(for: [peerFinished], timeout: 15)
    }
}

private final class AdmissionObserver: SMB2FileOperations, @unchecked Sendable {
    private let session: SMBSession
    private let admitted: XCTestExpectation

    init(session: SMBSession, admitted: XCTestExpectation) {
        self.session = session
        self.admitted = admitted
        super.init(queue: session.q)
    }

    override func selectedSession() -> SMBSession? {
        admitted.fulfill()
        return session
    }
}

private var streamSocket: Int32 {
#if canImport(Darwin)
    SOCK_STREAM
#else
    Int32(SOCK_STREAM.rawValue)
#endif
}

private func makeClient(cancellation: SMB2Client.Cancellation = .init()) throws -> (SMB2Client, Int32) {
    var sockets: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, streamSocket, 0, &sockets) == 0 else { throw POSIXError(.EIO) }
    let client = try SMB2Client(cancellation: cancellation)
    try client.withThreadSafeContext { context in
        context.pointee.fd = sockets[0]
        context.pointee.credits = 32
        context.pointee.dialect = UInt16(SMB2_VERSION_0302.rawValue)
        context.pointee.max_read_size = 65_536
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

private func sendReply(_ fd: Int32, to request: Data, body: Data, status: UInt32 = 0) throws {
    var header = response(for: request)
    header.put(status, at: 8)
    var length = UInt32(header.count + body.count).bigEndian
    try sendAll(fd, withUnsafeBytes(of: &length) { Data($0) } + header + body)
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
