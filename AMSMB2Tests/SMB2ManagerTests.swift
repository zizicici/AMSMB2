//
//  SMB2ManagerTests.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import XCTest

import Atomics
import SMB2
#if canImport(Darwin)
@preconcurrency import Darwin
#else
import FoundationNetworking
#endif
@testable import AMSMB2

private func folderName(postfix: String = "", name: String = #function) -> String {
    "\(name.trimmingCharacters(in: .init(charactersIn: "()")))\(postfix)"
}

private func fileName(postfix: String = "", name: String = #function) -> String {
    "\(name.trimmingCharacters(in: .init(charactersIn: "()")))\(postfix).dat"
}

class SMB2ManagerTests: XCTestCase, @unchecked Sendable {
    /// These tests need a live SMB server. Skip them when the environment is
    /// not configured instead of trapping on `ProcessInfo...["SMB_SERVER"]!`,
    /// which would abort the whole test run.
    override func setUpWithError() throws {
        try super.setUpWithError()
        try XCTSkipUnless(
            ProcessInfo.processInfo.environment["SMB_SERVER"] != nil
                && ProcessInfo.processInfo.environment["SMB_SHARE"] != nil,
            "Set SMB_SERVER and SMB_SHARE (plus SMB_USER/SMB_PASSWORD as needed) to run these tests."
        )
    }

    override func setUp() {
        super.setUp()
        // Put setup code here. This method will be called before the invocation of each test method in the class.
    }

    override func tearDown() {
        // Put teardown code here. This method is called after the invocation of each test method in the class.
        super.tearDown()
    }
    // Change server address and testing share
    lazy var server: URL = .init(string: ProcessInfo.processInfo.environment["SMB_SERVER"]!)!

    lazy var share: String = ProcessInfo.processInfo.environment["SMB_SHARE"]!

    lazy var credential: URLCredential? = {
        if let user = ProcessInfo.processInfo.environment["SMB_USER"],
           let pass = ProcessInfo.processInfo.environment["SMB_PASSWORD"]
        {
            return URLCredential(user: user, password: pass, persistence: .forSession)
        } else {
            return nil
        }
    }()

    lazy var encrypted: Bool = ProcessInfo.processInfo.environment["SMB_ENCRYPTED"] == "1"

    func testForcedDisconnectStopsIdleUploadBeforeManagerQueueResumes() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await manager.connectShare(name: share, encrypted: encrypted)
        let started = expectation(description: "upload waiting for its producer")
        let terminated = expectation(description: "producer cancelled independently of the manager queue")
        let uploaded = expectation(description: "upload completed")
        let disconnected = expectation(description: "disconnect completed")
        let feed = AsyncStream<Data>.makeStream()
        feed.continuation.onTermination = { _ in terminated.fulfill() }
        defer { feed.continuation.finish() }
        let source = AsyncStream<Data>(unfolding: {
            var iterator = feed.stream.makeAsyncIterator()
            started.fulfill()
            return await iterator.next()
        })
        manager.write(stream: source, toPath: UUID().uuidString, progress: nil) { error in
            XCTAssertTrue(error is CancellationError)
            uploaded.fulfill()
        }
        await fulfillment(of: [started], timeout: 5)
        do {
            manager.q.suspend()
            defer { manager.q.resume() }
            manager.disconnectShare { error in
                XCTAssertNil(error)
                disconnected.fulfill()
            }
            await fulfillment(of: [terminated], timeout: 5)
        }
        await fulfillment(of: [uploaded, disconnected], timeout: 5)
    }

    func testIndependentSessionsReleaseHandlesAndNeverFollowManagerShareSwitches() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        let writer = try await manager.openSession(name: share, encrypted: encrypted)
        let observer = try await manager.openSession(name: share, encrypted: encrypted)
        let path = UUID().uuidString
        let moved = path + "-moved"
        addTeardownBlock {
            try? await observer.removeFile(atPath: path)
            try? await observer.removeFile(atPath: moved)
            try? await observer.close()
        }
        let data = Data(repeating: 17, count: 256)
        try await writer.write(data: data, toPath: path, progress: nil)
        let stream: AsyncThrowingStream<Data, any Error> = writer.contents(atPath: path)
        var iterator = stream.makeAsyncIterator()
        let first = try await iterator.next()
        XCTAssertEqual(first, data)

        try await manager.connectShare(name: ProcessInfo.processInfo.environment["SMB_OTHER_SHARE"] ?? share)
        try await manager.disconnectShare()
        try await writer.echo()
        async let a: Void = writer.close()
        async let b: Void = writer.close()
        _ = try await (a, b)
        do {
            _ = try await iterator.next()
            XCTFail("Old stream used a closed session")
        } catch { XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN) }
        try await observer.moveItem(atPath: path, toPath: moved)
        let observed = try await observer.contents(atPath: moved, progress: nil)
        XCTAssertEqual(observed, data)
    }

    func testRetainedRangeStreamsReleaseTheirSessionAfterTheLastByte() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await manager.connectShare(name: share, encrypted: encrypted)
        let path = UUID().uuidString
        try await manager.write(data: Data([0x51]), toPath: path, progress: nil)
        addTeardownBlock { try? await manager.removeFile(atPath: path) }

        var reader: SMBSession? = try await manager.openSession(name: share, encrypted: encrypted)
        weak var owner = reader
        let empty: AsyncThrowingStream<Data, any Error> = try XCTUnwrap(reader).contents(atPath: path, range: 0..<0)
        let one: AsyncThrowingStream<Data, any Error> = try XCTUnwrap(reader).contents(atPath: path, range: 0..<1)
        reader = nil
        XCTAssertNotNil(owner)
        var iterator = one.makeAsyncIterator()
        let byte = try await iterator.next()
        XCTAssertEqual(byte, Data([0x51]))
        withExtendedLifetime((empty, one)) { XCTAssertNil(owner) }
        let end = try await iterator.next()
        XCTAssertNil(end)
    }

    func testClosingSessionReleasesBufferedReadsWhileTheStreamIsRetained() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await manager.connectShare(name: share, encrypted: encrypted)
        let path = UUID().uuidString
        let size = 9 << 20
        try await manager.write(data: Data(repeating: 7, count: size), toPath: path, progress: nil)
        addTeardownBlock { try? await manager.removeFile(atPath: path) }

        for graceful in [true, false] {
            let session = try await manager.openSession(name: share, encrypted: encrypted)
            let stream: AsyncThrowingStream<Data, any Error> = session.contents(atPath: path)
            var iterator = stream.makeAsyncIterator()
            let first = try await iterator.next()
            XCTAssertLessThan(try XCTUnwrap(first?.count), size)
            try await session.echo() // The queued read-ahead has finished.
            XCTAssertEqual(session.client.withLockedContext { _ in session.client.prefetchedReads?.count }, 1)
            try await session.close(gracefully: graceful)
            withExtendedLifetime(stream) {
                XCTAssertNil(session.client.withLockedContext { _ in session.client.prefetchedReads })
            }
        }
    }

    func testDrainingSessionRejectsStreamPullWhileNativeQueueIsBusy() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await manager.connectShare(name: share, encrypted: encrypted)
        let path = UUID().uuidString
        let payload = randomData(size: 9 * 1_048_576 + 1)
        try await manager.write(data: payload, toPath: path, progress: nil)
        addTeardownBlock { try? await manager.removeFile(atPath: path) }
        let session = try await manager.openSession(name: share, encrypted: encrypted)
        let stream: AsyncThrowingStream<Data, any Error> = session.contents(atPath: path, range: 0..<payload.count)
        var first = stream.makeAsyncIterator()
        let chunk = try await first.next()
        let count = try XCTUnwrap(chunk?.count)
        XCTAssertLessThan(count, payload.count)
        XCTAssertEqual(chunk, payload.prefix(count))

        let gate = DispatchSemaphore(value: 0)
        session.client.enqueueNative { _ = gate.wait(timeout: .now() + 15) }
        defer { gate.signal() }
        let collected = expectation(description: "Admitted read delivers all chunks while closing")
        session.contents(atPath: path, progress: nil) { result in
            XCTAssertEqual(try? result.get(), payload)
            collected.fulfill()
        }
        let closing = Task { try await session.close() }
        let deadline = ProcessInfo.processInfo.systemUptime + 5
        while (try? session.begin()) != nil {
            session.operations.leave()
            guard ProcessInfo.processInfo.systemUptime < deadline else { return XCTFail("Session did not start draining") }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        let rejected = expectation(description: "Pull completes while the native queue is held")
        Task {
            var next = stream.makeAsyncIterator()
            do { _ = try await next.next(); XCTFail("Draining session accepted a new pull") }
            catch { XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN) }
            rejected.fulfill()
        }
        await fulfillment(of: [rejected], timeout: 3)
        gate.signal()
        try await closing.value
        await fulfillment(of: [collected], timeout: 5)
    }

    func testConnectUsingURLCredentials() async throws {
        guard let credential else { throw XCTSkip("Requires a configured server account") }
        var parts = try XCTUnwrap(URLComponents(url: server, resolvingAgainstBaseURL: false))
        parts.user = credential.user
        parts.password = credential.password
        let smb = try XCTUnwrap(SMB2Manager(url: XCTUnwrap(parts.url), credential: nil))
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.echo()
        try await smb.disconnectShare()
    }

    func testQueuedRequestStaysBoundToItsOriginalConnection() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let disconnected = expectation(description: "original session closed")
        let reconnected = expectation(description: "new session connected")
        let finished = expectation(description: "original request finished")
        smb.q.suspend()
        smb.disconnectShare { error in
            XCTAssertNil(error)
            disconnected.fulfill()
        }
        smb.q.async(flags: .barrier) {}
        smb.connectShare(name: share, encrypted: encrypted) { error in
            XCTAssertNil(error)
            reconnected.fulfill()
        }
        smb.q.async(flags: .barrier) {}
        smb.echo { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ENOTCONN)
            finished.fulfill()
        }
        smb.q.resume()
        await fulfillment(of: [disconnected, reconnected, finished], timeout: 30)
    }

    func testGracefulDisconnectWaitsForOldWorkAndPreservesTheNewSession() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let old = AsyncThrowingStream<Data, any Error>.makeStream()
        let new = AsyncThrowingStream<Data, any Error>.makeStream()
        defer {
            old.continuation.finish(throwing: CancellationError())
            new.continuation.finish(throwing: CancellationError())
        }
        let oldWork = expectation(description: "old upload completed")
        let closed = expectation(description: "old session closed")
        let newWork = expectation(description: "new upload completed")
        // Both uploads wait for their first element before opening a remote file.
        smb.write(stream: old.stream, toPath: UUID().uuidString, progress: nil) { error in
            XCTAssertTrue(error is CancellationError)
            oldWork.fulfill()
        }
        smb.disconnectShare(gracefully: true) { error in
            XCTAssertNil(error)
            closed.fulfill()
        }
        try await smb.connectShare(name: share, encrypted: encrypted)
        smb.write(stream: new.stream, toPath: UUID().uuidString, progress: nil) { error in
            XCTAssertTrue(error is CancellationError)
            newWork.fulfill()
        }
        old.continuation.finish(throwing: CancellationError())
        await fulfillment(of: [oldWork, closed], timeout: 5)
        try await smb.echo()
        new.continuation.finish(throwing: CancellationError())
        await fulfillment(of: [newWork], timeout: 5)
    }

    func testFailedShareSwitchPreservesConnectedShare() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        do {
            try await smb.connectShare(name: UUID().uuidString)
            XCTFail("Unexpectedly connected to a nonexistent share")
        } catch {
            _ = try await smb.contentsOfDirectory(atPath: "/")
        }
    }

    func testGracefulDisconnectAfterReconnectingWithAnOldStream() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let oldStream: AsyncThrowingStream<Data, any Error> = smb.contents(atPath: fileName())
        defer { withExtendedLifetime(oldStream) {} }
        try XCTUnwrap(smb.client).destroyContext()
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.disconnectShare(gracefully: true)
    }

    func testConnectDisconnect() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.disconnectShare(gracefully: false)
        try await smb.connectShare(name: share, encrypted: encrypted)
    }

    func testCompletionCanWaitForGracefulDisconnectAndReconnect() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let name = share
        try await smb.connectShare(name: name)
        let done = expectation(description: "reentrant completions")
        smb.echo { error in
            XCTAssertNil(error)
            let disconnected = DispatchSemaphore(value: 0)
            smb.disconnectShare(gracefully: true) { error in
                XCTAssertNil(error)
                let connected = DispatchSemaphore(value: 0)
                smb.connectShare(name: name) { error in
                    XCTAssertNil(error)
                    connected.signal()
                }
                XCTAssertEqual(connected.wait(timeout: .now() + 5), .success)
                disconnected.signal()
            }
            XCTAssertEqual(disconnected.wait(timeout: .now() + 10), .success)
            done.fulfill()
        }
        await fulfillment(of: [done], timeout: 15)
    }

    func testAutomaticEncryptionWhenRequired() async throws {
        guard let requiredShare = ProcessInfo.processInfo.environment["SMB_ENCRYPTION_REQUIRED_SHARE"] else {
            throw XCTSkip("Set SMB_ENCRYPTION_REQUIRED_SHARE to a share that requires encryption.")
        }
        let smb = SMB2Manager(url: server, credential: credential)!
        let path = fileName()
        addTeardownBlock {
            try? await smb.removeFile(atPath: path)
            try? await smb.disconnectShare(gracefully: true)
        }

        // The default must allow the server to require encryption.
        try await smb.connectShare(name: requiredShare)
        let data = Data("automatic encryption".utf8)
        try await smb.write(data: data, toPath: path, progress: nil)
        let contents = try await smb.contents(atPath: path)
        XCTAssertEqual(contents, data)
        try await smb.echo()
    }

    func testShareEnum() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!

        let shares = try await smb.listShares()
        XCTAssertFalse(shares.isEmpty)
        XCTAssert(shares.contains(where: { $0.name == self.share }))

        let hiddenShares = try await smb.listShares(enumerateHidden: true)
        XCTAssertFalse(hiddenShares.isEmpty)
        XCTAssert(hiddenShares.contains(where: { $0.name == self.share }))
        XCTAssertGreaterThanOrEqual(hiddenShares.count, shares.count)

    }

    func testFileSystemAttributes() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let fsAttributes = try await smb.attributesOfFileSystem(forPath: "/")
        let capacity = try XCTUnwrap(fsAttributes[.systemSize] as? UInt64)
        let available = try XCTUnwrap(fsAttributes[.systemFreeSize] as? UInt64)
        XCTAssertGreaterThanOrEqual(capacity, available)
        XCTAssertNil(fsAttributes[.systemNumber])
        XCTAssertNil(fsAttributes[.systemNodes])
        XCTAssertNil(fsAttributes[.systemFreeNodes])
    }
    
    func testFileAttributes() async throws {
        let file = fileName(postfix: UUID().uuidString)
        let size: Int = random(max: 0x000800)
        let smb = SMB2Manager(url: server, credential: credential)!
        let data = randomData(size: size)

        addTeardownBlock {
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: file, progress: nil)
        
        let initialAttribs = try await smb.attributesOfItem(atPath: file)
        XCTAssertEqual(initialAttribs.name, file)
        XCTAssertEqual(initialAttribs.fileResourceType, .regular)
        XCTAssertEqual(initialAttribs.fileSize, Int64(data.count))
        XCTAssertEqual(initialAttribs[.isHiddenKey] as? Bool, nil)
        
        try await smb.setAttributes(attributes: [
            .creationDateKey: Date(timeIntervalSinceReferenceDate: 0),
            .isHiddenKey: true,
        ], ofItemAtPath: file)
        
        let newAttribs = try await smb.attributesOfItem(atPath: file)
        XCTAssertEqual(initialAttribs.contentModificationDate, newAttribs.contentModificationDate)
        if initialAttribs.creationDate != nil || newAttribs.creationDate != nil {
            XCTAssertEqual(newAttribs.creationDate, Date(timeIntervalSinceReferenceDate: 0))
        }

        let epoch = Date(timeIntervalSince1970: 0)
        try await smb.setAttributes(attributes: [.contentModificationDateKey: epoch], ofItemAtPath: file)
        let updated = try await smb.attributesOfItem(atPath: file)
        XCTAssertEqual(updated.contentModificationDate, epoch)
        XCTAssertEqual(updated.creationDate, newAttribs.creationDate)
    }
    
    func testFileRename() async throws {
        let file = fileName()
        let renamedFile = fileName(postfix: "Renamed")
        let size: Int = random(max: 0x000800)
        let smb = SMB2Manager(url: server, credential: credential)!
        let data = randomData(size: size)

        addTeardownBlock {
            try? await smb.removeFile(atPath: file)
            try? await smb.removeFile(atPath: renamedFile)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: file, progress: nil)
        
        try await smb.moveItem(atPath: file, toPath: renamedFile)
        let renamedData = try await smb.contents(atPath: renamedFile)
        XCTAssertEqual(data, renamedData)
    }

    /// Guards the setAttributes read-modify-write: attribute flags the
    /// dictionary does not mention must survive, `false` must clear a flag
    /// (which used to be impossible: the old read/write open was denied on a
    /// readonly file), and mistyped values must surface as errors.
    func testSetAttributesMergeAndClearImmutable() async throws {
        let file = fileName()
        let smb = SMB2Manager(url: server, credential: credential)!
        let data = randomData(size: 16)

        addTeardownBlock {
            // Clear the immutable flag first or the removal is denied.
            try? await smb.setAttributes(attributes: [.isUserImmutableKey: false], ofItemAtPath: file)
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: file, progress: nil)

        func flags() async throws -> (hidden: Bool, immutable: Bool) {
            let values = try await smb.attributesOfItem(atPath: file)
            return (values[.isHiddenKey] as? Bool ?? false, values[.isUserImmutableKey] as? Bool ?? false)
        }

        let initial = try await flags()
        XCTAssertEqual(initial.hidden, false)

        try await smb.setAttributes(attributes: [.isHiddenKey: true], ofItemAtPath: file)
        let hidden = try await flags()
        XCTAssertEqual(hidden.hidden, true)

        try await smb.setAttributes(attributes: [.isUserImmutableKey: true], ofItemAtPath: file)
        let immutable = try await flags()
        XCTAssertEqual(immutable.immutable, true)
        XCTAssertEqual(immutable.hidden, true, "unmentioned flags must survive")

        try await smb.setAttributes(attributes: [.isUserImmutableKey: false], ofItemAtPath: file)
        let cleared = try await flags()
        XCTAssertEqual(cleared.immutable, false)
        XCTAssertEqual(cleared.hidden, true, "clearing one flag must keep the others")

        try await smb.setAttributes(attributes: [.isHiddenKey: false, .isUserImmutableKey: true], ofItemAtPath: file)
        let mixed = try await flags()
        XCTAssertFalse(mixed.hidden)
        XCTAssertTrue(mixed.immutable)

        do {
            try await smb.setAttributes(attributes: [.isHiddenKey: "yes"], ofItemAtPath: file)
            XCTFail("Expected an invalid-argument error for a mistyped value")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .EINVAL)
        }
    }

    /// A slow consumer still receives the complete file across multiple chunks.
    func testStreamReadCompleteForSlowConsumer() async throws {
        let file = fileName(postfix: UUID().uuidString)
        let smb = SMB2Manager(url: server, credential: credential)!
        // Larger than one negotiated chunk so several pulls are exercised.
        let data = randomData(size: 9 * 1_048_576 + 1234)

        addTeardownBlock {
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        let missing: AsyncThrowingStream<Data, any Error> = smb.contents(atPath: file)
        var missingIterator = missing.makeAsyncIterator()
        do {
            _ = try await missingIterator.next()
            XCTFail("The first pull should report the missing file")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .ENOENT)
        }
        try await smb.write(data: data, toPath: file, progress: nil)
        let afterError = try await missingIterator.next()
        XCTAssertNil(afterError)

        var collected = Data()
        var chunks = 0
        for try await chunk in smb.contents(atPath: file) {
            collected.append(chunk)
            chunks += 1
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        XCTAssertEqual(collected, data)
        XCTAssertGreaterThan(chunks, 1)

        let shared: AsyncThrowingStream<Data, any Error> = smb.contents(atPath: file, range: 0..<1)
        @Sendable func pull() async throws -> Data? {
            var iterator = shared.makeAsyncIterator()
            return try await iterator.next()
        }
        async let first = pull()
        async let second = pull()
        let received = try await [first, second].compactMap { $0 }
        XCTAssertEqual(received, [Data(data.prefix(1))])
    }
    
    func testAppendTruncatesExtendsAndRequiresAnExistingFile() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName()
        addTeardownBlock { try? await smb.removeFile(atPath: path) }
        do {
            try await smb.append(data: Data(), toPath: path, offset: 0, progress: nil)
            XCTFail("append created a missing file")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .ENOENT)
        }
        try await smb.write(data: Data([1, 2, 3, 4]), toPath: path, progress: nil)
        try await smb.append(data: Data([5]), toPath: path, offset: 2, progress: nil)
        try await smb.append(data: Data(), toPath: path, offset: 5, progress: nil)
        let result = try await smb.contents(atPath: path)
        XCTAssertEqual(result, Data([1, 2, 5, 0, 0]))
    }

    func testRangeFarBeyondEOFReturnsEmptyData() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName()
        try await smb.write(data: Data([7]), toPath: path, progress: nil)
        addTeardownBlock { try? await smb.removeFile(atPath: path) }
        let result: Data = try await smb.contents(atPath: path, range: (Int64.max - 1)..<Int64.max)
        XCTAssertTrue(result.isEmpty)
    }

    func testFileTruncate() async throws {
        let file = fileName()
        let size: Int = random(min: 0x000401, max: 0x002000)
        let smb = SMB2Manager(url: server, credential: credential)!
        let data = randomData(size: size)

        addTeardownBlock {
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: file, progress: nil)
        
        try await smb.truncateFile(atPath: file, atOffset: UInt64(min(0x000200, size / 2)))
        let truncData = try await smb.contents(atPath: file)
        XCTAssertEqual(truncData.count, 0x000200)
        XCTAssertEqual(data.prefix(truncData.count), truncData)
    }
    
    func testDirectoryBudgetStopsBetweenPagesAndLeavesSessionUsable() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let client = try XCTUnwrap(smb.client)
        let root = folderName()
        try client.mkdir(root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        let prefix = String(repeating: "a", count: 120)
        let names = (0..<64).map { prefix + String($0) }
        for name in names { try client.mkdir(root + "/" + name) }

        XCTAssertThrowsError(try SMB2Directory.read(root, on: client, maxEntries: 60)) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EFBIG)
        }
        let directory = try SMB2Directory.read(root, on: client, maxEntries: names.count)
        XCTAssertEqual(Set(directory.map(\.name)).subtracting([".", ".."]), Set(names))
    }

    func testListing() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let seed = fileName(postfix: UUID().uuidString)
        addTeardownBlock {
            try? await smb.removeFile(atPath: seed)
        }
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: Data([0x01]), toPath: seed, progress: nil)
        let modified = Date(timeIntervalSince1970: 1_700_000_000)
        try await smb.setAttributes(attributes: [.contentModificationDateKey: modified], ofItemAtPath: seed)
        let contents = try await smb.contentsOfDirectory(atPath: "/")
        let file = try XCTUnwrap(contents.first { $0.name == seed })
        XCTAssertEqual(file.fileResourceType, .regular)
        XCTAssertEqual(file.fileSize, 1)
        // A directory listing may omit timestamps. Verify the value when the server supplies it.
        if let listedModification = file.contentModificationDate {
            XCTAssertEqual(listedModification, modified)
        }
    }

    func testSymlink() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let contents = try await smb.contentsOfDirectory(atPath: "/")
        if let symlink = contents.first(where: { $0.isSymbolicLink }) {
            let destination = try await smb.destinationOfSymbolicLink(atPath: symlink.path!)
            XCTAssert(
                !destination.trimmingCharacters(
                    in: CharacterSet.alphanumerics.inverted
                ).isEmpty
            )
        }
    }
    
    func testAbsoluteSymlinkRoundTripsItsPrintName() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName(postfix: UUID().uuidString)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        for (index, target) in ["C:/folder/🍉.txt", "//server/share/folder/🍉.txt"].enumerated() {
            let link = root + "/link-\(index)"
            try await smb.createSymbolicLink(atPath: link, withDestinationPath: target)
            let destination = try await smb.destinationOfSymbolicLink(atPath: link)
            XCTAssertEqual(destination, target.replacingOccurrences(of: "/", with: "\\"))
        }
    }

    func testCreateSymlinkFailureLeavesNoFile() async throws {
        // createSymbolicLink creates the file first and then sets the
        // reparse data. On a server without reparse-point support the
        // second step fails, and the library used to leave the empty
        // placeholder behind. No teardown removal here on purpose: the
        // library itself must have cleaned up.
        let smb = SMB2Manager(url: server, credential: credential)!
        let link = fileName(postfix: "Residue")
        try await smb.connectShare(name: share, encrypted: encrypted)
        do {
            try await smb.createSymbolicLink(atPath: link, withDestinationPath: "nowhere")
        } catch {
            do {
                _ = try await smb.attributesOfItem(atPath: link)
                try? await smb.removeFile(atPath: link)
                XCTFail("a failed createSymbolicLink left a file behind")
            } catch {
                // Expected: nothing exists at the path.
            }
            return
        }
        try? await smb.removeFile(atPath: link)
        throw XCTSkip("This server supports reparse points; the failure path is not reachable here.")
    }

    func testCreateSymlink() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let target = fileName(postfix: "Target")
        let link = fileName()
        let data = randomData(size: 0x000800)
        
        addTeardownBlock {
            try? await smb.removeFile(atPath: target)
            try? await smb.removeFile(atPath: link)
        }
        
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: target, progress: nil)
        try await smb.createSymbolicLink(atPath: link, withDestinationPath: target)
        
        let attribs = try await smb.attributesOfItem(atPath: link)
        XCTAssertNotNil(attribs.contentModificationDate)
        XCTAssertNotNil(attribs.creationDate)
        XCTAssert(attribs.isSymbolicLink)
        XCTAssertEqual(attribs.fileResourceType, URLFileResourceType.symbolicLink)
        
        let destination = try await smb.destinationOfSymbolicLink(atPath: link)
        XCTAssertEqual(destination, target)
    }
    
    func testRemoveSymlink() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let target = fileName(postfix: "Target")
        let link = fileName()
        let data = randomData(size: 0x000800)
        
        addTeardownBlock {
            try? await smb.removeFile(atPath: target)
            try? await smb.removeFile(atPath: link)
        }
        
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: target, progress: nil)
        try await smb.createSymbolicLink(atPath: link, withDestinationPath: target)
        try await smb.removeFile(atPath: link)
        
        do {
            _ = try await smb.destinationOfSymbolicLink(atPath: link)
            XCTAssert(false, "Destination should not exist")
        } catch {}
    }

    func testEmptyDownloadReportsDestinationOpenFailure() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share)
        let path = fileName(postfix: UUID().uuidString)
        try await smb.write(data: Data(), toPath: path, progress: nil)
        addTeardownBlock { try? await smb.removeFile(atPath: path) }
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do {
            try await smb.downloadItem(atPath: path, to: missing.appendingPathComponent("empty"), progress: nil)
            XCTFail("Expected the local output stream to fail to open")
        } catch {
            XCTAssertFalse(FileManager.default.fileExists(atPath: missing.path))
        }
    }

    func testRemovalPreservesReplacementAndPreflightsChildren() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let peer = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share)
        try await peer.connectShare(name: share)
        let root = folderName(postfix: UUID().uuidString)
        let directory = root + "/child"
        let file = root + "/payload"
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        try await smb.createDirectory(atPath: directory)
        try await smb.write(data: Data([1]), toPath: file, progress: nil)
        let client = try XCTUnwrap(smb.client)
        let guardHandle = try SMB2FileHandle(
            path: directory, desiredAccess: .delete, shareAccess: [.read, .write, .delete],
            createDisposition: .open, createOptions: .directoryFile, on: try XCTUnwrap(peer.client)
        )
        defer { try? guardHandle.close() }
        do {
            try await smb.removeItem(atPath: root)
            XCTFail("Expected the open child to prevent traversal")
        } catch {
            let data = try await smb.contents(atPath: file, progress: nil)
            XCTAssertEqual(data, Data([1]))
        }
        try guardHandle.close()

        try await smb.setAttributes(
            attributes: [.creationDateKey: Date(timeIntervalSince1970: 1_700_000_000)], ofItemAtPath: file
        )
        let writer = try SMB2FileHandle(
            path: file, desiredAccess: [.write, .delete], shareAccess: [.read, .write, .delete],
            createDisposition: .open, on: try XCTUnwrap(peer.client)
        )
        defer { try? writer.close() }
        _ = try SMB2RemovalPlan(root, on: client)
        try await smb.removeItem(atPath: file)
        try writer.close()

        try await smb.setAttributes(
            attributes: [.creationDateKey: Date(timeIntervalSince1970: 1_700_000_000.125)], ofItemAtPath: directory
        )
        let plan = try SMB2RemovalPlan(root, on: client)
        let renamedRoot = root + "-moved"
        addTeardownBlock { try? await smb.removeItem(atPath: renamedRoot) }
        do {
            try await peer.moveItem(atPath: root, toPath: renamedRoot)
            XCTFail("The plan must keep its root directory in place")
        } catch {}
        do {
            try await peer.moveItem(atPath: directory, toPath: root + "/moved")
        } catch POSIXError.ETXTBSY {
            // Some servers also protect descendants while the root is open.
            XCTAssertEqual(try client.statWithoutFollowingLink(directory).resourceType, .directory)
            try plan.remove()
            XCTAssertThrowsError(try client.statWithoutFollowingLink(root)) {
                XCTAssertEqual(($0 as NSError).code, Int(ENOENT))
            }
            return
        }
        try await peer.createDirectory(atPath: directory)
        XCTAssertThrowsError(try plan.remove()) { XCTAssertEqual(($0 as NSError).code, Int(ESTALE)) }
        _ = try await peer.contentsOfDirectory(atPath: directory)
    }

    func testRecursiveRemovalPreservesHardLinkOutsideTheTree() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let client = try XCTUnwrap(smb.client)
        let root = folderName(postfix: UUID().uuidString)
        let tree = root + "/tree"
        let outside = root + "/keep"
        let payload = Data("keep this data".utf8)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        try await smb.createDirectory(atPath: tree)
        try await smb.write(data: payload, toPath: outside, progress: nil)
        for name in ["first", "second"] {
            do {
                try client.async_await { context, callback in
                    smb2_link_async(context, outside, tree + "/" + name, SMB2Client.generic_handler, callback)
                }
            } catch let error as POSIXError where [ENOTSUP, EOPNOTSUPP].contains(error.code.rawValue) {
                throw XCTSkip("This share does not support hard links.")
            }
        }
        try await smb.setAttributes(attributes: [.creationDateKey: Date(timeIntervalSince1970: 1_700_000_000)],
                                    ofItemAtPath: outside)
        let children = try SMB2Directory.read(tree, on: client).filter { $0.name != "." && $0.name != ".." }
        XCTAssertEqual(Set(children.map(\.name)), ["first", "second"])
        // Whole-second birth times force removal to pin the inode across both names.
        try XCTSkipUnless(children.allSatisfy { $0.st.smb2_ino != 0 && $0.st.smb2_btime_nsec == 0 },
                          "This share did not return file numbers with whole-second creation times.")
        let originalID = try client.stat(outside).smb2_ino
        XCTAssertEqual(Set(children.map { $0.st.smb2_ino }), [originalID])
        try await smb.removeItem(atPath: tree)
        let remaining = try await smb.contentsOfDirectory(atPath: root)
        XCTAssertEqual(remaining.compactMap(\.name), ["keep"])
        let data = try await smb.contents(atPath: outside, progress: nil)
        XCTAssertEqual(data, payload)
    }

    func testRecursiveRemovalPreservesLinkTargets() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let root = folderName(postfix: UUID().uuidString)
        let target = root + "/target"
        let payload = Data([0x12, 0x34])
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeDirectory(atPath: root, recursive: true) }
        try await smb.createDirectory(atPath: root + "/parent")

        try await smb.createDirectory(atPath: target)
        try await smb.write(data: payload, toPath: target + "/keep", progress: nil)
        for (name, destination) in [("item", "target"), ("directory", "target"), ("file", "target/keep"),
                                    ("parent/child", "../target")] {
            try await smb.createSymbolicLink(atPath: root + "/" + name, withDestinationPath: destination)
        }

        try await smb.removeItem(atPath: root + "/item")
        try await smb.removeDirectory(atPath: root + "/directory", recursive: true)
        try await smb.removeDirectory(atPath: root + "/file", recursive: true)
        try await smb.removeItem(atPath: root + "/parent")
        let contents = try await smb.contents(atPath: target + "/keep")
        XCTAssertEqual(contents, payload)
        let remaining = try await smb.contentsOfDirectory(atPath: root)
        XCTAssertEqual(remaining.compactMap(\.name), ["target"])
    }

    func testDirectoryOperation() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: "testEmpty")
        try await smb.removeDirectory(atPath: "testEmpty", recursive: false)

        try await smb.createDirectory(atPath: "testFull")
        try await smb.createDirectory(atPath: "testFull/test")
        try await smb.removeDirectory(atPath: "testFull", recursive: true)
    }

    func testZeroWriteRead() async throws {
        let size = 0
        try await readWrite(size: size, function: #function)
    }

    func testSmallWriteRead() async throws {
        let size: Int = random(max: 14)
        try await readWrite(size: size, function: #function)
    }

    private var optimizedSize = 1024 * 1024 // 1MB
    private var maxSize = 4 * 1024 * 1024 // 4MB

    func testMediumWriteRead() async throws {
        let size = 15 + random(max: optimizedSize - 15)
        try await readWrite(size: size, function: #function)
    }

    func testLargeWriteRead() async throws {
        let size: Int = maxSize * 3 + random(max: optimizedSize)
        try await readWrite(size: size, checkLeak: false, function: #function)
    }

    private func readWrite(size: Int, checkLeak: Bool = false, function: String) async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        print(#function, "test size:", size)
        let data = randomData(size: size)
        let baseMemUsage = report_memory()

        addTeardownBlock {
            try? await smb.removeFile(atPath: fileName(name: function))
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(
            data: data, toPath: fileName(name: function),
            progress: { progress -> Bool in
                XCTAssertGreaterThan(progress, 0)
                print(function, "uploaded:", progress, "of", size)
                return true
            }
        )
        if checkLeak {
            XCTAssertLessThan(report_memory() - baseMemUsage, 2 * size)
        }

        let rdata = try await smb.contents(
            atPath: fileName(name: function),
            progress: { progress, total -> Bool in
                XCTAssertGreaterThan(progress, 0)
                XCTAssertEqual(total, Int64(data.count))
                print(function, "downloaded:", progress, "of", total)
                return true
            }
        )
        if checkLeak {
            XCTAssertLessThan(report_memory() - baseMemUsage, 3 * size)
        }
        XCTAssertEqual(data, rdata)

        let trdata = try await smb.contents(
            atPath: fileName(name: function), range: ..<UInt64(10), progress: nil
        )
        XCTAssertEqual(data.prefix(10), trdata)

        if checkLeak {
            print("\(function) after free memory usage:", report_memory() - baseMemUsage)
            XCTAssertLessThan(report_memory() - baseMemUsage, 3 * size)
        }
    }

    func testChunkedLoad() async throws {
        let file = fileName()
        let size: Int = random(max: 0xf00000)
        let smb = SMB2Manager(url: server, credential: credential)!
        print(#function, "test size:", size)
        let data = randomData(size: size)

        addTeardownBlock {
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: file, progress: nil)

        return try await withCheckedThrowingContinuation { continuation in
            let cachedOffset: ManagedAtomic<Int64> = .init(0)
            smb.contents(atPath: file) { offset, _, chunk in
                XCTAssertEqual(offset, cachedOffset.load(ordering: .relaxed))
                _ = cachedOffset.loadThenWrappingIncrement(by: Int64(chunk.count), ordering: .relaxed)
                XCTAssertEqual(data[Int(offset)..<Int(cachedOffset.load(ordering: .relaxed))], chunk)
                return true
            } completionHandler: { error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    func testUploadDownload() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let size: Int = max(random(max: 0xf00000), 4096)
        print(#function, "test size:", size)
        let url = dummyFile(size: size)
        let replacementURL = dummyFile(size: 1, name: "testUploadDownloadReplacement")
        let dlURL = url.appendingPathExtension("downloaded")

        addTeardownBlock {
            try? FileManager.default.removeItem(at: url)
            try? FileManager.default.removeItem(at: replacementURL)
            try? FileManager.default.removeItem(at: dlURL)
            try? await smb.removeFile(atPath: fileName())
            try await smb.disconnectShare(gracefully: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.uploadItem(
            at: url, toPath: fileName(),
            progress: { progress -> Bool in
                XCTAssertGreaterThan(progress, 0)
                print(#function, "uploaded:", progress, "of", size)
                return true
            }
        )
        do {
            try await smb.uploadItem(at: url, toPath: fileName(), progress: nil)
            XCTAssert(false, "Upload must fail.")
        } catch {
            let error = error as? POSIXError
            XCTAssertNotNil(error)
            XCTAssertEqual(error?.code, POSIXErrorCode.EEXIST)
        }
        try await smb.uploadItem(at: replacementURL, toPath: fileName(), overwrite: true, progress: nil)
        let attributes = try await smb.attributesOfItem(atPath: fileName())
        XCTAssertEqual((attributes[.fileSizeKey] as? NSNumber)?.intValue, 1)

        try await smb.downloadItem(
            atPath: fileName(), to: dlURL,
            progress: { progress, total -> Bool in
                XCTAssertGreaterThan(progress, 0)
                XCTAssertGreaterThan(total, 0)
                print(#function, "downloaded:", progress, "of", total)
                return true
            }
        )
        XCTAssert(FileManager.default.contentsEqual(atPath: replacementURL.path, andPath: dlURL.path))

        try await smb.echo()
    }

    func testTransfersRequireLocalFileURLs() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = UUID().uuidString
        let local = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + "%00")
        let localContents = Data([1, 2, 3])
        let remoteContents = Data([4, 5, 6])
        try localContents.write(to: local)
        defer { try? FileManager.default.removeItem(at: local) }
        try await smb.write(data: remoteContents, toPath: path, progress: nil)
        addTeardownBlock { try? await smb.removeFile(atPath: path) }

        var parts = try XCTUnwrap(URLComponents(url: local, resolvingAgainstBaseURL: true))
        for host in ["localhost", "LOCALHOST.", "127.0.0.2", "[::1]", "[::ffff:127.0.0.1]", ProcessInfo.processInfo.hostName] {
            parts.host = host
            let accepted = try XCTUnwrap(parts.url).localFileURLForTransfer()
            XCTAssertEqual(accepted.path, local.path)
        }
        parts.host = "example.invalid"
        let nonlocal = try XCTUnwrap(parts.url)
        parts.host = ""
        parts.percentEncodedPath += "%00extra"
        let nul = try XCTUnwrap(parts.url)
        for url in [nonlocal, nul] {
            do {
                try await smb.uploadItem(at: url, toPath: path, overwrite: true, progress: nil)
                XCTFail("Expected the upload to reject the file URL")
            } catch { XCTAssertEqual((error as? POSIXError)?.code, .EINVAL) }
            do {
                try await smb.downloadItem(atPath: path, to: url, progress: nil)
                XCTFail("Expected the download to reject the file URL")
            } catch { XCTAssertEqual((error as? POSIXError)?.code, .EINVAL) }
        }
        XCTAssertEqual(try Data(contentsOf: local), localContents)
        let preserved = try await smb.contents(atPath: path, progress: nil)
        XCTAssertEqual(preserved, remoteContents)
    }

    func testShrinkingUploadSourceDoesNotTruncateExistingDestination() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data().write(to: url)
        let source = try FileHandle(forWritingTo: url)
        defer { try? source.close() }
        try source.truncate(atOffset: 20 << 20)
        try await smb.write(data: Data([1]), toPath: path, progress: nil)
        addTeardownBlock { try? await smb.removeFile(atPath: path) }
        try await smb.truncateFile(atPath: path, atOffset: 24 << 20)

        do {
            try await smb.uploadItem(at: url, toPath: path, overwrite: true) { written in
                do { try source.truncate(atOffset: UInt64(written)) }
                catch { XCTFail("Could not truncate the test source: \(error)") }
                return true
            }
            XCTFail("Expected the upload to report that its source shrank")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .EIO)
        }
        let attributes = try await smb.attributesOfItem(atPath: path)
        XCTAssertEqual(attributes.fileSize, 24 << 20)
    }

    func testUnreadableSourcePreservesUploadDestination() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName(postfix: UUID().uuidString)
        let payload = Data([0x61, 0x62])
        try await smb.write(data: payload, toPath: path, progress: nil)
        addTeardownBlock { try? await smb.removeFile(atPath: path) }

        let directory = FileManager.default.temporaryDirectory
        do {
            try await smb.uploadItem(at: directory, toPath: path, overwrite: true, progress: nil)
            XCTFail("Expected the directory input stream to fail")
        } catch {
            let preserved = try await smb.contents(atPath: path, progress: nil)
            XCTAssertEqual(preserved, payload)
        }
        let empty = directory.appendingPathComponent(UUID().uuidString)
        try Data().write(to: empty)
        defer { try? FileManager.default.removeItem(at: empty) }
        try await smb.uploadItem(at: empty, toPath: path, overwrite: true, progress: nil)
        let replaced = try await smb.contents(atPath: path, progress: nil)
        XCTAssertTrue(replaced.isEmpty)
    }

    func testStreamUploadDownload() async throws {
        let file = fileName()
        let smb = SMB2Manager(url: server, credential: credential)!
        let size: Int = random(max: 0xf00000)
        print(#function, "test size:", size)
        let url = dummyFile(size: size)
        let dlURL = url.appendingPathExtension("downloaded")

        addTeardownBlock {
            try? FileManager.default.removeItem(at: url)
            try? FileManager.default.removeItem(at: dlURL)
            try? await smb.removeFile(atPath: file)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let inputStream = AsyncThrowingStream<Data, any Error>(unfolding: {
                guard let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty else { return nil }
                return chunk
            })
            try await smb.write(
                stream: inputStream, toPath: file,
                progress: { progress -> Bool in
                    XCTAssertGreaterThan(progress, 0)
                    print(#function, "uploaded:", progress, "of", size)
                    return true
                }
            )
        }
        
        try await smb.downloadItem(
            atPath: file, to: dlURL,
            progress: { progress, total -> Bool in
                XCTAssertGreaterThan(progress, 0)
                XCTAssertGreaterThan(total, 0)
                print(#function, "downloaded:", progress, "of", total)
                return true
            }
        )
        XCTAssert(FileManager.default.contentsEqual(atPath: url.path, andPath: dlURL.path))
    }
    
    func testForcedDisconnectWakesAnUploadWaitingForMoreInput() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName()
        let input = AsyncStream<Data>.makeStream()
        defer { input.continuation.finish() }
        let wrote = expectation(description: "first chunk written")
        let ended = expectation(description: "upload completed with an error")
        smb.write(stream: input.stream, toPath: path, progress: { _ in
            wrote.fulfill()
            return true
        }) { error in
            XCTAssertNotNil(error)
            ended.fulfill()
        }
        input.continuation.yield(Data([1]))
        await fulfillment(of: [wrote], timeout: 10)
        try await smb.disconnectShare()
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.removeFile(atPath: path)
        let closed = expectation(description: "next session disconnected gracefully")
        smb.disconnectShare(gracefully: true) { error in
            XCTAssertNil(error)
            closed.fulfill()
        }
        await fulfillment(of: [ended, closed], timeout: 10)
    }

    func testForcedDisconnectCanFinishWhileOldProgressIsBlocked() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let path = fileName()
        let inProgress = expectation(description: "local progress handler entered")
        let resume = DispatchSemaphore(value: 0)
        defer { resume.signal() }
        let upload = expectation(description: "retired upload completed")
        smb.write(data: Data([1]), toPath: path, progress: { _ in
            inProgress.fulfill()
            _ = resume.wait(timeout: .now() + 30)
            return true
        }) { _ in upload.fulfill() }
        await fulfillment(of: [inProgress], timeout: 10)
        if let otherShare = ProcessInfo.processInfo.environment["SMB_OTHER_SHARE"] {
            try await smb.connectShare(name: otherShare, encrypted: encrypted)
        }
        let waiting = (0..<2).map { index in
            let done = expectation(description: "cancelled graceful disconnect \(index)")
            smb.disconnectShare(gracefully: true) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECANCELED)
                done.fulfill()
            }
            return done
        }
        let forced = expectation(description: "local close finished")
        smb.disconnectShare { error in
            XCTAssertNil(error)
            forced.fulfill()
        }
        await fulfillment(of: waiting + [forced], timeout: 5)
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.removeFile(atPath: path)
        try await smb.disconnectShare(gracefully: true)
        resume.signal()
        await fulfillment(of: [upload], timeout: 5)
    }

    func testCallbackRequestStartedFromCancelledUploadProgressRunsIndependently() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        let session = try await manager.openSession(name: share, encrypted: encrypted)
        let path = fileName()
        addTeardownBlock {
            try? await session.removeFile(atPath: path)
            try? await session.close()
        }
        let wrote = expectation(description: "upload entered its progress handler")
        let echoed = expectation(description: "callback request completed")
        let resume = DispatchSemaphore(value: 0)
        let upload = Task {
            try await session.write(data: Data([1]), toPath: path) { _ in
                wrote.fulfill()
                guard resume.wait(timeout: .now() + 10) == .success else { return false }
                session.echo { error in
                    XCTAssertNil(error)
                    echoed.fulfill()
                }
                return true
            }
        }
        await fulfillment(of: [wrote], timeout: 5)
        upload.cancel()
        resume.signal()
        do {
            try await upload.value
            XCTFail("The cancelled upload reached its final flush")
        } catch { XCTAssertTrue(error is CancellationError) }
        await fulfillment(of: [echoed], timeout: 5)
    }

    func testCancelledUploadWakesReaderAndAllowsGracefulDisconnect() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let path = fileName()
        let share = self.share
        let encrypted = self.encrypted
        try await smb.connectShare(name: share, encrypted: encrypted)
        addTeardownBlock {
            try? await smb.connectShare(name: share, encrypted: encrypted)
            try? await smb.removeFile(atPath: path)
        }

        let firstWrite = expectation(description: "first chunk written")
        let producerCancelled = expectation(description: "upstream iterator cancelled")
        let uploadEnded = expectation(description: "upload returned CancellationError")
        let disconnected = expectation(description: "graceful disconnect completed")
        let (source, continuation) = AsyncStream<Data>.makeStream()
        continuation.onTermination = { termination in
            if case .cancelled = termination { producerCancelled.fulfill() }
        }
        continuation.yield(Data([1]))
        defer { continuation.finish() } // Unblock the upload even if an assertion fails.

        let upload = Task {
            defer { uploadEnded.fulfill() }
            do {
                try await smb.write(stream: source, toPath: path) { _ in
                    firstWrite.fulfill()
                    return true
                }
                XCTFail("Cancelled upload returned success")
            } catch {
                XCTAssertTrue(error is CancellationError, "Unexpected upload error: \(error)")
            }
        }
        await fulfillment(of: [firstWrite], timeout: 10)
        smb.disconnectShare(gracefully: true) { error in
            XCTAssertNil(error)
            disconnected.fulfill()
        }
        upload.cancel()
        await fulfillment(of: [producerCancelled, uploadEnded, disconnected], timeout: 10)
    }

    func testSimultaneousUpload() async throws {
        let redownload = false
        let fileNums = 5
        let files = (1...fileNums).map { fileName(postfix: "\($0)") }
        let urls = (1...fileNums).map {
            let size: Int = random(max: 0xf00000)
            print(#function, "test size \($0):", size)
            return self.dummyFile(size: size)
        }
        
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        
        addTeardownBlock {
            try? urls.forEach(FileManager.default.removeItem(at:))
            try? urls
                .map { $0.appendingPathExtension("download") }
                .forEach(FileManager.default.removeItem(at:))
            await withTaskGroup(of: Void.self) { group in
                for file in files {
                    group.addTask {
                        try? await smb.removeFile(atPath: file)
                    }
                }
                await group.waitForAll()
            }
            for file in files {
                try? await smb.removeFile(atPath: file)
            }
        }
        
        try await withThrowingTaskGroup(of: Void.self) { group in
            for (file, url) in zip(files, urls) {
                group.addTask {
                    try await smb.uploadItem(at: url, toPath: file, progress: nil)
                }
            }
            
            try await group.waitForAll()
        }
        
        guard redownload else { return }
        try await withThrowingTaskGroup(of: Void.self) { group in
            for (file, url) in zip(files, urls) {
                group.addTask {
                    try await smb.downloadItem(atPath: file, to: url.appendingPathExtension("download"), progress: nil)
                }
            }
            
            try await group.waitForAll()
        }
    }

    func testTruncate() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let size: Int = random(max: 0xf00000)
        let url = dummyFile(size: size)
        let file = fileName()

        addTeardownBlock {
            try? FileManager.default.removeItem(at: url)
            try? await smb.removeFile(atPath: file)
            try await smb.disconnectShare(gracefully: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.uploadItem(at: url, toPath: file, progress: nil)
        try await smb.truncateFile(atPath: file, atOffset: 0x10000)
        let attribs = try await smb.attributesOfItem(atPath: file)
        XCTAssertEqual(attribs.fileSize, 0x10000)

        try await smb.echo()
    }

    func testCopy() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let size: Int = random(max: 0x400000)
        print(#function, "test size:", size)
        let data = randomData(size: size)

        addTeardownBlock {
            try? await smb.removeFile(atPath: fileName())
            try? await smb.removeFile(atPath: fileName(postfix: "Dest"))
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.write(data: data, toPath: fileName(), progress: nil)
        try await smb.copyItem(
            atPath: fileName(), toPath: fileName(postfix: "Dest"), recursive: false,
            progress: { progress, total -> Bool in
                XCTAssertGreaterThan(progress, 0)
                XCTAssertEqual(total, Int64(data.count))
                print(#function, "copied:", progress, "of", total)
                return true
            }
        )
        let attribs = try await smb.attributesOfItem(atPath: fileName(postfix: "Dest"))
        XCTAssertEqual(attribs.fileSize, Int64(data.count))
    }

    func testDirectoryCopyKeepsBothRootsOpenUntilItFinishes() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        let peer = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await peer.connectShare(name: share, encrypted: encrypted)
        let peerClient = try XCTUnwrap(peer.client)
        let root = folderName(postfix: UUID().uuidString)
        let source = root + "/source"
        let destination = root + "/copy"
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        try await smb.createDirectory(atPath: source)
        try await smb.write(data: Data([7]), toPath: source + "/child", progress: nil)

        @Sendable func openForRename(_ path: String) throws {
            let handle = try SMB2FileHandle(path: path, desiredAccess: .delete, shareAccess: [.read, .write, .delete],
                                            createDisposition: .open, createOptions: .directoryFile, on: peerClient)
            try handle.close()
        }
        try openForRename(source)
        let checkedRoots = expectation(description: "Both roots reject delete access while copying")
        try await smb.copyItem(atPath: source, toPath: destination, recursive: true) { _, _ in
            for path in [source, destination] {
                do {
                    try openForRename(path)
                    XCTFail("The copy must keep the root open: \(path)")
                } catch {
                    XCTAssertEqual((error as? POSIXError)?.code, .ETXTBSY)
                }
            }
            checkedRoots.fulfill()
            return true
        }
        await fulfillment(of: [checkedRoots], timeout: 1)
        try openForRename(source)
        try openForRename(destination)
        let actual = try await smb.contents(atPath: destination + "/child")
        XCTAssertEqual(actual, Data([7]))
    }

    func testCopyStopsBetweenFilesWhenProgressStopsOnTheLastChunk() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName(postfix: UUID().uuidString)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        let source = root + "/source"
        try await smb.createDirectory(atPath: source)
        for name in ["first", "second"] {
            try await smb.write(data: Data([7]), toPath: source + "/" + name, progress: nil)
        }
        let copies = [smb.copyItem(atPath:toPath:recursive:progress:completionHandler:),
                      smb.copyContentsOfItem(atPath:toPath:recursive:progress:completionHandler:)]
        for (index, copy) in copies.enumerated() {
            let destination = root + "/copy\(index)"
            try await withCheckedThrowingContinuation { continuation in
                copy(source, destination, true, { bytes, total in
                    XCTAssertEqual(bytes, 1)
                    XCTAssertEqual(total, 2)
                    return false
                }, asyncHandler(continuation))
            }
            let entries = try await smb.contentsOfDirectory(atPath: destination)
            XCTAssertEqual(entries.count, 1)
            XCTAssertEqual(entries.first?.fileSize, 1)
        }
    }

    func testMove() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        let source = folderName()
        let destination = folderName(postfix: "Dest")
        addTeardownBlock {
            try? await smb.removeDirectory(atPath: source, recursive: false)
            try? await smb.removeDirectory(atPath: destination, recursive: false)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: source)
        try await smb.moveItem(atPath: source, toPath: destination)
    }

    func testRecursiveCopyRemove() async throws {
        let root = folderName()
        let rootCopy = folderName(postfix: " Copy")
        let smb = SMB2Manager(url: server, credential: credential)!

        addTeardownBlock {
            try? await smb.removeDirectory(atPath: root, recursive: true)
            try? await smb.removeDirectory(atPath: rootCopy, recursive: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: root)
        try await smb.createDirectory(atPath: "\(root)/subdir")
        try await smb.write(data: [0x01, 0x02, 0x03], toPath: "\(root)/file", progress: nil)
        try await smb.write(data: [0x04], toPath: "\(root)/subdir/nested", progress: nil)
        try await smb.write(data: [0x05], toPath: "\(root)/second", progress: nil)
        try await smb.copyItem(atPath: root, toPath: rootCopy, recursive: true, progress: nil)
        // Assert every file, not just the first: a copy that silently stops
        // after the first entry used to pass this test.
        let attribs = try await smb.attributesOfItem(atPath: "\(rootCopy)/file")
        XCTAssertEqual(attribs.fileSize, 3)
        let nested = try await smb.contents(atPath: "\(rootCopy)/subdir/nested")
        let second = try await smb.contents(atPath: "\(rootCopy)/second")
        XCTAssertEqual(nested, Data([0x04]))
        XCTAssertEqual(second, Data([0x05]))
    }

    func testCopyFileLinkDirectlyAndInDirectoryProgress() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName(postfix: UUID().uuidString)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }

        let source = root + "/source"
        let link = source + "/alias"
        let payload = Data(repeating: 0x41, count: 4096)
        try await smb.createDirectory(atPath: source)
        try await smb.write(data: payload, toPath: source + "/ordinary", progress: nil)
        try await smb.createSymbolicLink(atPath: link, withDestinationPath: "ordinary")

        let direct = root + "/direct"
        try await smb.copyItem(atPath: link, toPath: direct, recursive: false, progress: nil)
        let directCopy = try await smb.contents(atPath: direct)
        XCTAssertEqual(directCopy, payload)

        let expected = Int64(payload.count * 2)
        let last = ManagedAtomic<Int64>(0)
        let destination = root + "/directory"
        try await smb.copyItem(atPath: source, toPath: destination, recursive: true) { copied, total in
            XCTAssertEqual(total, expected)
            XCTAssertLessThanOrEqual(copied, total)
            last.store(copied, ordering: .relaxed)
            return true
        }
        XCTAssertEqual(last.load(ordering: .relaxed), expected)
        for name in ["alias", "ordinary"] {
            let file = try await smb.contents(atPath: destination + "/" + name)
            XCTAssertEqual(file, payload)
        }
    }

    func testCopyItemTrailingSlashLandsChildrenInsideDestination() async throws {
        // A trailing slash on the source directory used to concatenate the
        // destination with each child name ("dest" + "file") and scatter the
        // children across the share root instead of inside the destination.
        let root = folderName()
        let rootCopy = folderName(postfix: "SlashDest")
        let smb = SMB2Manager(url: server, credential: credential)!

        addTeardownBlock {
            try? await smb.removeDirectory(atPath: root, recursive: true)
            try? await smb.removeDirectory(atPath: rootCopy, recursive: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: root)
        try await smb.write(data: Data([0x01]), toPath: "\(root)/a", progress: nil)
        try await smb.write(data: Data([0x02, 0x03]), toPath: "\(root)/b", progress: nil)
        try await smb.copyItem(atPath: "\(root)/", toPath: rootCopy, recursive: true, progress: nil)
        let copiedA = try await smb.contents(atPath: "\(rootCopy)/a")
        let copiedB = try await smb.contents(atPath: "\(rootCopy)/b")
        XCTAssertEqual(copiedA, Data([0x01]))
        XCTAssertEqual(copiedB, Data([0x02, 0x03]))
    }

    func testCopyIntoDescendantLeavesSourceUntouched() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share)
        let root = folderName(postfix: UUID().uuidString)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        do {
            try await smb.copyItem(atPath: "/" + root, toPath: root + "/new", recursive: true, progress: nil)
            XCTFail("Unexpectedly copied a directory into itself")
        } catch {
            XCTAssertEqual((error as NSError).code, Int(EINVAL))
        }
        let contents = try await smb.contentsOfDirectory(atPath: root)
        XCTAssertTrue(contents.isEmpty)
    }

    func testRecursiveCopyWithAbsoluteAndMixedSeparators() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName()
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        try await smb.createDirectory(atPath: root + "/source")
        try await smb.createDirectory(atPath: root + "/source/sub")
        let payload = Data([1, 2, 3])
        try await smb.write(data: payload, toPath: root + "/source/sub/file", progress: nil)

        for (index, source) in ["/\(root)/source/", "\\\(root)\\source\\"].enumerated() {
            let destination = "/\(root)/copy\(index)"
            try await smb.copyItem(atPath: source, toPath: destination, recursive: true, progress: nil)
            let copy = try await smb.contents(atPath: destination + "/sub/file")
            XCTAssertEqual(copy, payload)
        }
        let contents = try await smb.contentsOfDirectory(atPath: root)
        XCTAssertEqual(Set(contents.compactMap(\.name)), ["source", "copy0", "copy1"])
    }

    func testNestedDirectoryCopyKeepsFileProgressOrderAndClosesOnStop() async throws {
        let smb = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName(postfix: UUID().uuidString)
        let source = root + "/source"
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        for directory in [source, source + "/nested", source + "/nested/deep", source + "/empty"] {
            try await smb.createDirectory(atPath: directory)
        }
        let files: [(String, Data)] = [
            ("file", Data([1])), ("nested/file", Data([2, 2])), ("nested/deep/file", Data([3, 3, 3])),
        ]
        for (path, data) in files {
            try await smb.write(data: data, toPath: source + "/" + path, progress: nil)
        }

        for stop in [false, true] {
            let destination = root + (stop ? "/partial" : "/complete")
            let expected: [Int64] = stop ? [1, 3] : [1, 3, 6]
            let progressCount = ManagedAtomic(0)
            try await smb.copyItem(atPath: source, toPath: destination, recursive: true) { copied, total in
                let index = progressCount.loadThenWrappingIncrement(ordering: .relaxed)
                XCTAssertEqual(total, 6)
                if index < expected.count { XCTAssertEqual(copied, expected[index]) }
                return index + 1 < expected.count || !stop
            }
            XCTAssertEqual(progressCount.load(ordering: .relaxed), expected.count)
            let contents = try await smb.contentsOfDirectory(atPath: destination, recursive: true)
            XCTAssertEqual(contents.filter(\.isRegularFile).count, expected.count)
            for (path, data) in files.prefix(expected.count) {
                let actual = try await smb.contents(atPath: destination + "/" + path)
                XCTAssertEqual(actual, data)
            }
            try await smb.removeItem(atPath: destination)
        }
    }

    func testCopyDirectoryWithVerifiedAncestors() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        let root = folderName(postfix: UUID().uuidString)
        try await smb.createDirectory(atPath: root)
        addTeardownBlock { try? await smb.removeItem(atPath: root) }
        let source = root + "/source"
        let parent = root + "/other/deep"
        for directory in [source, root + "/other", parent] { try await smb.createDirectory(atPath: directory) }
        let client = try XCTUnwrap(smb.client)
        let sourceID = try client.stat(source).smb2_ino
        let parentID = try client.stat(parent).smb2_ino
        let destination = parent + "/copy"
        do {
            try SMB2CopyDirectory.createWithVerifiedAncestors(destination, parentPath: parent, parentID: parentID,
                                                             sourceID: sourceID, on: client)
        } catch let error as POSIXError where error.code.rawValue == ENOTSUP {
            XCTAssertThrowsError(try client.stat(destination))
            throw XCTSkip("The server does not expose parent directory IDs.")
        }
        XCTAssertTrue(try client.stat(destination).isDirectory)
        let ancestorID = try client.stat(root + "/other").smb2_ino
        XCTAssertThrowsError(try SMB2CopyDirectory.createWithVerifiedAncestors(
            parent + "/nested", parentPath: parent, parentID: parentID, sourceID: ancestorID, on: client
        )) { XCTAssertEqual(($0 as NSError).code, Int(EINVAL)) }
        XCTAssertThrowsError(try client.stat(parent + "/nested"))
    }

    func testDeprecatedCopyContentsOfItemCopiesEveryFile() async throws {
        // The deprecated read/write copy path used to stop silently after
        // the first file of a recursive copy: EOF of one file was reported
        // through the cancellation path and read as "user aborted".
        let root = folderName(postfix: "RW")
        let rootCopy = folderName(postfix: "RWCopy")
        let smb = SMB2Manager(url: server, credential: credential)!

        addTeardownBlock {
            try? await smb.removeDirectory(atPath: root, recursive: true)
            try? await smb.removeDirectory(atPath: rootCopy, recursive: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: root)
        let payloads = ["a": Data([0x0A]), "b": Data([0x0B, 0x0C]), "c": Data([0x0D])]
        for (name, data) in payloads {
            try await smb.write(data: data, toPath: "\(root)/\(name)", progress: nil)
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            smb.copyContentsOfItem(
                atPath: root, toPath: rootCopy, recursive: true, progress: { _, _ in true }
            ) { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            }
        }
        for (name, data) in payloads {
            let copied = try await smb.contents(atPath: "\(rootCopy)/\(name)")
            XCTAssertEqual(copied, data, "every file must be copied, not just the first")
        }
    }

    func testConnectIgnoresNTLMUserFileEnv() async throws {
        // Credentials come from the manager, never from NTLM_USER_FILE:
        // connect passes a NULL user to libsmb2, so the env var is never
        // consulted at connect time. Passing any non-NULL user (including
        // "") makes libsmb2 re-read the file and clear the configured
        // password, failing this test.
        guard credential != nil else {
            throw XCTSkip("Set SMB_USER and SMB_PASSWORD to verify credential authentication.")
        }
        // setenv is process-global: preserve and restore any pre-existing
        // value instead of unconditionally unsetting it.
        let previous = ProcessInfo.processInfo.environment["NTLM_USER_FILE"]
        setenv("NTLM_USER_FILE", "/dev/null", 1)
        defer {
            if let previous {
                setenv("NTLM_USER_FILE", previous, 1)
            } else {
                unsetenv("NTLM_USER_FILE")
            }
        }
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.echo()
        try await smb.disconnectShare(gracefully: true)
    }

    func testDeepRecursiveListingAndRemoval() async throws {
        // listDirectory used to recurse per subdirectory on 512 KiB GCD
        // worker stacks and crashed around 340 levels deep in debug builds
        // (~1500 in release) — with the depth driven entirely by the
        // server's replies. 600 levels is comfortably past the debug
        // boundary while staying under the server's PATH_MAX.
        let root = folderName(postfix: "Deep")
        let smb = SMB2Manager(url: server, credential: credential)!
        addTeardownBlock {
            try? await smb.removeDirectory(atPath: root, recursive: true)
            try? await smb.disconnectShare(gracefully: true)
        }
        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: root)
        var current = root
        for level in 0..<600 {
            current += "/d"
            try await smb.createDirectory(atPath: current)
            if level % 100 == 0 {
                try await smb.write(data: Data([UInt8(level % 251)]), toPath: current + "/f", progress: nil)
            }
        }
        let entries = try await smb.contentsOfDirectory(atPath: root, recursive: true)
        XCTAssertEqual(entries.count, 600 + 6, "600 directories and 6 marker files")
        try await smb.removeDirectory(atPath: root, recursive: true)
    }

    func testRecursiveListingOrderMatchesReferencePreOrder() async throws {
        // Locks the "iterative DFS preserves the recursive pre-order exactly"
        // promise: a directory's entries, then each subtree fully before the
        // next sibling. Reference implemented with the old shape (per-level
        // non-recursive enumeration + recursion in listing order).
        let smb = SMB2Manager(url: server, credential: credential)!
        try await smb.connectShare(name: share, encrypted: encrypted)
        defer { addTeardownBlock { try? await smb.removeDirectory(atPath: "ord-lock", recursive: true) } }

        try? await smb.removeDirectory(atPath: "ord-lock", recursive: true)
        try await smb.createDirectory(atPath: "ord-lock")

        // Mirrors the old recursive shape: list one level (pathKey carries
        // the library's own formatting — trailing slash on directories),
        // then recurse into each subdirectory in listing order.
        func referenceList(_ path: String) async throws -> [String] {
            let entries = try await smb.contentsOfDirectory(atPath: path, recursive: false)
            var out = entries.compactMap { $0[.pathKey] as? String }
            for entry in entries where (entry[.isDirectoryKey] as? Bool) == true {
                if let subPath = entry[.pathKey] as? String {
                    out.append(contentsOf: try await referenceList(subPath))
                }
            }
            return out
        }

        for tree in 0..<6 {
            let root = tree == 0 ? "ord-lock/chain" : "ord-lock/t\(tree)"
            try await smb.createDirectory(atPath: root)
            // chain of 8
            var current = root
            for _ in 0..<8 { current += "/d"; try await smb.createDirectory(atPath: current) }
            // wide fan of 5 under root with one file each
            for i in 0..<5 {
                try await smb.write(data: Data([UInt8(i)]), toPath: "\(root)/f\(i)", progress: nil)
            }
            // one nested wide level under the first dir
            try await smb.createDirectory(atPath: "\(root)/d/sub")
            for i in 0..<3 { try await smb.write(data: Data([UInt8(i)]), toPath: "\(root)/d/sub/g\(i)", progress: nil) }

            let produced = try await smb.contentsOfDirectory(atPath: root, recursive: true)
                .compactMap { $0[.pathKey] as? String }
            let reference = try await referenceList(root)
            XCTAssertEqual(produced, reference, "tree \(root): iterative DFS must equal the recursive pre-order")
        }
    }

    func testCreateSymlinkAbsolutePathReachesReparseStage() async throws {
        // The full-parameter open used to skip trimming, so an absolute path
        // went on the wire as "\dir\link" and Samba's CREATE rejected it
        // with STATUS_INVALID_PARAMETER before the reparse step was ever
        // reached. After the fix the failure (on servers without reparse
        // support) must be the FSCTL one, not the CREATE one.
        let smb = SMB2Manager(url: server, credential: credential)!
        let link = "/\(fileName(postfix: "Abs"))"
        try await smb.connectShare(name: share, encrypted: encrypted)
        do {
            try await smb.createSymbolicLink(atPath: link, withDestinationPath: "target")
            try? await smb.removeFile(atPath: link)
            throw XCTSkip("Server supports reparse points; the CREATE-stage failure path is not reachable here.")
        } catch let skip as XCTSkip { throw skip }
        catch {
            let description = (error as? LocalizedError)?.errorDescription ?? ""
            XCTAssertFalse(
                description.contains("0xC000000D"),
                "absolute path must not fail CREATE with STATUS_INVALID_PARAMETER; got: \(description)"
            )
        }
    }

    func testRemove() async throws {
        let smb = SMB2Manager(url: server, credential: credential)!

        addTeardownBlock {
            try? await smb.removeDirectory(atPath: folderName(), recursive: true)
        }

        try await smb.connectShare(name: share, encrypted: encrypted)
        try await smb.createDirectory(atPath: "\(folderName())")
        try await smb.createDirectory(atPath: "\(folderName())/subdir")
        try await smb.write(data: Data(), toPath: "\(folderName())/file", progress: nil)
        try await smb.removeDirectory(atPath: "\(folderName())", recursive: true)
    }
    
}

extension SMB2ManagerTests {
    private func random<T: FixedWidthInteger>(min: T = 0, max: T) -> T {
        T.random(in: min...max)
    }

    private func randomData(size: Int = 262_144) -> Data {
        Data((0..<size).map { _ in UInt8.random(in: 0...UInt8.max) })
    }
    
    private func dummyFile(size: Int = 262_144, name: String = #function) -> URL {
        let name = fileName(name: name)
        let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)

        if FileManager.default.fileExists(atPath: url.path) {
            try! FileManager.default.removeItem(at: url)
        }

        let data = randomData(size: size)
        try! data.write(to: url)
        return url
    }
    
    private func report_memory() -> Int {
#if canImport(Darwin)
        var taskInfo = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let kerr: kern_return_t = withUnsafeMutablePointer(to: &taskInfo) {
            $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }

        if kerr == KERN_SUCCESS {
            return Int(taskInfo.resident_size)
        } else {
            return -1
        }
#else
        return 0
#endif
    }
}

/// NSCoding / Codable / NSCopy coverage that does not need a live SMB server,
/// kept out of SMB2ManagerTests so its server-skip guard does not hide it.
final class SMB2ManagerCodingTests: XCTestCase {
    func testURLCredentialsExplicitEmptyAndLegacyAnonymousRoundTrip() throws {
        let url = try XCTUnwrap(URL(string: "smb://u%40name:p%2Fword@server"))
        func fields(_ manager: SMB2Manager) throws -> [String: Any] {
            try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(manager)) as? [String: Any])
        }
        let inferred = try XCTUnwrap(SMB2Manager(url: url, credential: nil))
        let fromURL = try fields(inferred)
        XCTAssertEqual(fromURL["user"] as? String, "u@name")
        XCTAssertEqual(fromURL["password"] as? String, "p/word")
        let empty = URLCredential(user: "other", password: "", persistence: .forSession)
        let explicit = try fields(XCTUnwrap(SMB2Manager(url: url, credential: empty)))
        XCTAssertEqual(explicit["user"] as? String, "other")
        XCTAssertEqual(explicit["password"] as? String, "")
        XCTAssertEqual(explicit["explicitEmptyPassword"] as? Bool, true)
        try fidelityRoundTrip { SMB2Manager(url: url, credential: empty) }
        let old = try JSONSerialization.data(withJSONObject: ["url": url.absoluteString, "user": "old", "password": ""])
        let decoded = try JSONDecoder().decode(SMB2Manager.self, from: old)
        XCTAssertNil(try fields(decoded)["explicitEmptyPassword"])
        let archive = NSKeyedArchiver(requiringSecureCoding: true)
        archive.encode(url, forKey: "url")
        archive.encode("old", forKey: "user")
        archive.encode("", forKey: "password")
        archive.finishEncoding()
        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: archive.encodedData)
        let oldSecure = try XCTUnwrap(SMB2Manager(coder: unarchiver))
        XCTAssertNil(try fields(oldSecure)["explicitEmptyPassword"])
        let client = try SMB2Client()
        for password in [String?(""), nil] {
            try client.configure(domain: "", workstation: "", user: "test", password: password, encrypted: false)
            let native = try client.withThreadSafeContext { $0.pointee.password.map(String.init(cString:)) }
            XCTAssertEqual(native, password)
        }
    }

    func testInvalidCredentialStringsAreRejected() throws {
        let url = try XCTUnwrap(URL(string: "smb://server"))
        for credential in [URLCredential(user: "a\\b\\c", password: "", persistence: .forSession),
                           URLCredential(user: "user", password: "before\0after", persistence: .forSession)] {
            XCTAssertNil(SMB2Manager(url: url, credential: credential))
        }
        let invalid = try XCTUnwrap(URL(string: "smb://before%00after@server"))
        XCTAssertNil(SMB2Manager(url: invalid, credential: nil))
        let json = try JSONSerialization.data(withJSONObject: ["url": url.absoluteString, "user": "before\0after"])
        XCTAssertThrowsError(try JSONDecoder().decode(SMB2Manager.self, from: json))
    }

    func testServerPortIsValidatedAtConstructionAndDecoding() throws {
        XCTAssertEqual(SMB2Manager.serverAddress(host: "::1", port: 1445), "[::1]:1445")
        XCTAssertEqual(SMB2Manager.serverAddress(host: "[fe80::1%en0]", port: nil), "[fe80::1%en0]")
        for port in ["1", "445", "65535", "0", "65981", "99999999999999999999"] {
            let url = try XCTUnwrap(URL(string: "smb://server:\(port)/share"))
            let valid = ["1", "445", "65535"].contains(port)
            XCTAssertEqual(SMB2Manager(url: url, credential: nil) != nil, valid)
            let json = try JSONSerialization.data(withJSONObject: ["url": url.absoluteString])
            XCTAssertEqual((try? JSONDecoder().decode(SMB2Manager.self, from: json)) != nil, valid)
            let archive = NSKeyedArchiver(requiringSecureCoding: true)
            archive.encode(url, forKey: "url")
            archive.finishEncoding()
            let decoder = try NSKeyedUnarchiver(forReadingFrom: archive.encodedData)
            decoder.decodingFailurePolicy = .setErrorAndReturn
            XCTAssertEqual(SMB2Manager(coder: decoder) != nil, valid)
        }
    }

    @available(iOS 11.0, macOS 10.13, tvOS 11.0, *)
    func testNSCodable() {
        let url = URL(string: "smb://192.168.1.1/share")!
        let credential = URLCredential(user: "user", password: "password", persistence: .forSession)
        let smb = SMB2Manager(url: url, credential: credential)
        XCTAssertNotNil(smb)
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.encode(smb, forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()
        let data = archiver.encodedData
        XCTAssertNil(archiver.error)
        XCTAssertFalse(data.isEmpty)
        let unarchiver = try! NSKeyedUnarchiver(forReadingFrom: data)
        unarchiver.decodingFailurePolicy = .setErrorAndReturn
        unarchiver.requiresSecureCoding = true
        let decodedSMB = unarchiver.decodeObject(
            of: SMB2Manager.self, forKey: NSKeyedArchiveRootObjectKey
        )
        XCTAssertNotNil(decodedSMB)
        XCTAssertEqual(smb?.url, decodedSMB?.url)
        XCTAssertEqual(smb?.timeout, decodedSMB?.timeout)
        XCTAssertNil(unarchiver.error)
    }

    func testCoding() {
        let url = URL(string: "smb://192.168.1.1/share")!
        let credential = URLCredential(user: "user", password: "password", persistence: .forSession)
        let smb = SMB2Manager(url: url, domain: "", credential: credential)
        XCTAssertNotNil(smb)
        do {
            let encoder = JSONEncoder()
            let json = try encoder.encode(smb!)
            XCTAssertFalse(json.isEmpty)
            let decoder = JSONDecoder()
            let decodedSMB = try decoder.decode(SMB2Manager.self, from: json)
            XCTAssertEqual(smb!.url, decodedSMB.url)
            XCTAssertEqual(smb!.timeout, decodedSMB.timeout)

            let errorJson = String(data: json, encoding: .utf8)!.replacingOccurrences(
                of: "smb:", with: "smb2:"
            ).data(using: .utf8)!
            XCTAssertThrowsError(try decoder.decode(SMB2Manager.self, from: errorJson))
        } catch {
            XCTAssert(false, error.localizedDescription)
        }
    }

    func testNSCopy() {
        let url = URL(string: "smb://192.168.1.1/share")!
        let credential = URLCredential(user: "user", password: "password", persistence: .forSession)
        let smb = SMB2Manager(url: url, domain: "", credential: credential)!
        let smbCopy = smb.copy() as! SMB2Manager
        XCTAssertEqual(smb.url, smbCopy.url)
    }

    /// Codable/NSCoding/copy must preserve every credential field and a
    /// non-default timeout — historically these were only checked for url.
    private func fidelityRoundTrip(_ make: () -> SMB2Manager?) throws {
        let original = try XCTUnwrap(make())
        original.timeout = 77

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys] // key order is otherwise nondeterministic
        let json = try encoder.encode(original)
        let decoded = try JSONDecoder().decode(SMB2Manager.self, from: json)
        XCTAssertEqual(try encoder.encode(decoded), json, "Codable round-trip lost a field")

        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.encode(original, forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()
        let unarchived = try XCTUnwrap(
            try NSKeyedUnarchiver(forReadingFrom: archiver.encodedData)
                .decodeObject(of: SMB2Manager.self, forKey: NSKeyedArchiveRootObjectKey)
        )
        XCTAssertEqual(try encoder.encode(unarchived), json, "NSCoding round-trip lost a field")

        let copied = original.copy() as! SMB2Manager
        XCTAssertEqual(try encoder.encode(copied), json, "copy() lost a field")
        XCTAssertEqual(original.timeout, 77)
    }

    /// The round-trip comparison above is self-referential on the encoder:
    /// an encode-side field drop is invisible. Assert decoded fields
    /// directly against known values.
    func testCodingFidelityDirectFieldAssertions() throws {
        let original = SMB2Manager(
            url: URL(string: "smb://192.168.1.1/share")!,
            credential: URLCredential(user: "DOM;WS\\secret", password: "p@ss", persistence: .forSession)
        )!
        original.timeout = 42

        let json = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(SMB2Manager.self, from: json)
        XCTAssertEqual(decoded.timeout, 42)
        // domain/workstation/user/password round-trip through JSON
        let dict = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: json) as? [String: Any]
        )
        XCTAssertEqual(dict["domain"] as? String, "DOM")
        XCTAssertEqual(dict["workstation"] as? String, "WS")
        XCTAssertEqual(dict["user"] as? String, "secret")
        XCTAssertEqual(dict["password"] as? String, "p@ss")
    }

    func testCodingFidelityPlainUser() throws {
        try fidelityRoundTrip {
            SMB2Manager(
                url: URL(string: "smb://192.168.1.1/share")!,
                credential: URLCredential(user: "user", password: "password", persistence: .forSession)
            )
        }
    }

    func testCodingFidelityDomainAndWorkstation() throws {
        try fidelityRoundTrip {
            SMB2Manager(
                url: URL(string: "smb://192.168.1.1/share")!,
                credential: URLCredential(user: "DOM;WS\\alice", password: "secret", persistence: .forSession)
            )
        }
    }

    func testNSCodingMissingTimeoutDefaultsTo60() throws {
        // An archive stripped of the timeout key used to decode as 0 —
        // "timeouts disabled" — hanging every subsequent operation.
        let original = SMB2Manager(url: URL(string: "smb://192.168.1.1/share")!, credential: nil)!
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.encode(original, forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()
        var plist = try PropertyListSerialization.propertyList(
            from: archiver.encodedData, options: [], format: nil
        ) as! [String: Any]
        let objects = plist["$objects"] as! [Any]
        var root = objects[1] as! [String: Any]
        root.removeValue(forKey: "timeout")
        plist["$objects"] = [objects[0], root] + objects[2...]
        let stripped = try PropertyListSerialization.data(
            fromPropertyList: plist, format: .binary, options: 0
        )
        let decoded = try XCTUnwrap(
            try NSKeyedUnarchiver(forReadingFrom: stripped)
                .decodeObject(of: SMB2Manager.self, forKey: NSKeyedArchiveRootObjectKey)
        )
        XCTAssertEqual(decoded.timeout, 60)
    }

    func testTimeoutNegativeNormalizesToDisabled() {
        let manager = SMB2Manager(url: URL(string: "smb://127.0.0.1")!, credential: nil)!
        manager.timeout = -5
        XCTAssertEqual(manager.timeout, 0, "negative timeout means 'disabled', not 'immediate timeout'")
    }
}
