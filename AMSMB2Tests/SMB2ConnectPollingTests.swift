import SMB2
import XCTest
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
@testable import AMSMB2

final class SMB2ConnectPollingTests: XCTestCase {
    #if canImport(Darwin)
    private let streamSocket = SOCK_STREAM
    #else
    private let streamSocket = Int32(SOCK_STREAM.rawValue)
    #endif

    private func listenOnLoopback(_ listener: Int32) throws -> String {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout.size(ofValue: address))
        try withUnsafeMutablePointer(to: &address) {
            try $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                #if canImport(Darwin)
                let bound = Darwin.bind(listener, $0, size)
                #else
                let bound = Glibc.bind(listener, $0, size)
                #endif
                guard bound == 0, listen(listener, 1) == 0,
                      getsockname(listener, $0, &size) == 0 else { throw POSIXError(.EIO) }
            }
        }
        return String(UInt16(bigEndian: address.sin_port))
    }

    func testCancellingIndependentSessionDuringSilentHandshake() async throws {
        try await checkCancellingPrivateHandshake { _ = try await $0.openSession(name: "test") }
    }

    func testCancellingManagerConnectDuringSilentHandshake() async throws {
        try await checkCancellingPrivateHandshake { try await $0.connectShare(name: "test") }
    }

    func testCancellingShareEnumerationDuringSilentHandshake() async throws {
        try await checkCancellingPrivateHandshake { _ = try await $0.listShares() }
    }

    private func checkCancellingPrivateHandshake(
        _ connect: @escaping @Sendable (SMB2Manager) async throws -> Void
    ) async throws {
        let listener = socket(AF_INET, streamSocket, 0)
        defer { _ = close(listener) }
        let port = try listenOnLoopback(listener)
        let manager = try XCTUnwrap(SMB2Manager(url: XCTUnwrap(URL(string: "smb://127.0.0.1:\(port)")), credential: nil))
        manager.timeout = 0
        let finished = expectation(description: "session creation cancelled")
        let task = Task {
            do { try await connect(manager); XCTFail("Silent share connected") }
            catch { XCTAssertTrue(error is CancellationError) }
            finished.fulfill()
        }
        var event = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 5000) == 1 else { task.cancel(); return XCTFail("No handshake") }
        let peer = accept(listener, nil, nil)
        defer { _ = close(peer) }
        event = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 5000) == 1 else { task.cancel(); return XCTFail("No negotiation") }
        task.cancel()
        await fulfillment(of: [finished], timeout: 2)
        XCTAssertNil(manager.client)
    }

    func testImmediateDisconnectInterruptsPendingHandshakeWithTimeoutDisabled() throws {
        try checkPendingHandshakeCancellation(afterGracefulDisconnect: false)
    }

    func testImmediateDisconnectInterruptsAnEarlierGracefulDisconnect() throws {
        try checkPendingHandshakeCancellation(afterGracefulDisconnect: true)
    }

    private func checkPendingHandshakeCancellation(afterGracefulDisconnect: Bool) throws {
        let listener = socket(AF_INET, streamSocket, 0)
        defer { _ = close(listener) }
        let port = try listenOnLoopback(listener)
        let url = try XCTUnwrap(URL(string: "smb://127.0.0.1:\(port)"))
        let manager = try XCTUnwrap(SMB2Manager(url: url, credential: nil))
        manager.timeout = 0
        let connected = expectation(description: "pending connection cancelled")
        manager.connectShare(name: "test") { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ECANCELED)
            connected.fulfill()
        }
        var event = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 5000) == 1 else { return XCTFail("No connection reached the listener") }
        let peer = accept(listener, nil, nil)
        defer { _ = close(peer) }
        event = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 5000) == 1 else { return XCTFail("No negotiation request arrived") }

        var completions = [connected]
        if afterGracefulDisconnect {
            let drained = expectation(description: "earlier graceful disconnect completed")
            manager.disconnectShare(gracefully: true) { _ in drained.fulfill() }
            completions.append(drained)
        }
        let disconnected = expectation(description: "disconnected without a server reply")
        manager.disconnectShare { error in
            XCTAssertNil(error)
            disconnected.fulfill()
        }
        wait(for: completions + [disconnected], timeout: 4)
    }

    func testStalledCandidateStartsNextResolvedAddress() throws {
        // A pipe's read end never becomes writable. It stands in for a pending
        // connection without relying on the routing or firewall of the test host.
        let listener = socket(AF_INET, streamSocket, 0)
        XCTAssertGreaterThanOrEqual(listener, 0)
        defer { _ = close(listener) }
        let port = try listenOnLoopback(listener)
        let client = try SMB2Client()
        client.timeout = 1
        var stalled: [Int32] = [-1, -1]
        guard pipe(&stalled) == 0 else { throw POSIXError(.EIO) }
        defer { _ = close(stalled[1]); client.destroyContext() }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = streamSocket
        var next: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo("127.0.0.1", port, &hints, &next) == 0, let next else {
            _ = close(stalled[0])
            throw POSIXError(.EIO)
        }
        try waitForConnect(client, candidates: [stalled[0]], nextAddress: next)
        XCTAssertTrue(client.isActive)
        XCTAssertNotEqual(client.fileDescriptor.rawValue, stalled[0])
    }

    func testReadyCandidateWinsOverAnEarlierFailure() throws {
        let client = try SMB2Client()
        client.timeout = 1
        var ready: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, streamSocket, 0, &ready) == 0 else { throw POSIXError(.EIO) }
        defer { _ = close(ready[1]); client.destroyContext() }
        var failed: [Int32] = [-1, -1]
        guard pipe(&failed) == 0 else {
            _ = close(ready[0])
            throw POSIXError(.EIO)
        }
        _ = close(failed[1]) // POLLHUP for the first candidate; the second is writable.
        try waitForConnect(client, candidates: [failed[0], ready[0]])
        XCTAssertEqual(client.fileDescriptor.rawValue, ready[0])
    }

    func testImmediateFailureOfRemainingAddressesPreservesPendingConnection() throws {
        let client = try SMB2Client()
        client.timeout = 1
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, streamSocket, 0, &pair) == 0 else { throw POSIXError(.EIO) }
        let candidate = pair[0], peer = pair[1]
        defer { _ = close(peer); client.destroyContext() }
        guard fcntl(candidate, F_SETFL, O_NONBLOCK) == 0, fcntl(peer, F_SETFL, O_NONBLOCK) == 0 else {
            _ = close(candidate)
            throw POSIXError(.EIO)
        }
        // Hold the first socket below its writable threshold while the address timer runs.
        let data = [UInt8](repeating: 0, count: 16_384)
        var queued = 0
        while true {
            let n = data.withUnsafeBytes { write(candidate, $0.baseAddress, $0.count) }
            if n <= 0 { break }
            queued += n
        }
        XCTAssertGreaterThan(queued, 0)
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = streamSocket
        var next: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo("127.0.0.1", "445", &hints, &next) == 0, let next else {
            _ = close(candidate)
            throw POSIXError(.EIO)
        }
        // Like an unreachable address family, an unsupported family fails synchronously.
        next.pointee.ai_family = AF_UNSPEC
        let drain = DispatchWorkItem {
            var buffer = [UInt8](repeating: 0, count: 16_384)
            while buffer.withUnsafeMutableBytes({
                read(peer, $0.baseAddress, $0.count)
            }) > 0 {}
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(350), execute: drain)
        defer { drain.wait() }
        try waitForConnect(client, candidates: [candidate], nextAddress: next)
        XCTAssertEqual(client.fileDescriptor.rawValue, candidate)
    }

    // Transfer the same ownership of the socket array and address list as the native resolver.
    private func waitForConnect(_ client: SMB2Client, candidates: [Int32],
                                nextAddress: UnsafeMutablePointer<addrinfo>? = nil) throws {
        try client.async_await { context, callback in
            guard let storage = calloc(candidates.count + (nextAddress == nil ? 0 : 1), MemoryLayout<Int32>.size) else {
                for fd in candidates { _ = close(fd) }
                if let nextAddress { freeaddrinfo(nextAddress) }
                throw POSIXError(.ENOMEM)
            }
            let fds = storage.assumingMemoryBound(to: Int32.self)
            for (i, fd) in candidates.enumerated() { fds[i] = fd }
            context.pointee.connecting_fds = fds
            context.pointee.connecting_fds_count = candidates.count
            context.pointee.addrinfos = nextAddress
            context.pointee.next_addrinfo = UnsafePointer(nextAddress)
            // connect_data belongs to native share negotiation. This callback
            // only tests TCP completion, so use the client userdata slot.
            smb2_set_opaque(context, callback)
            context.pointee.connect_cb = { smb, status, data, _ in
                let callback = smb2_get_opaque(smb)
                smb2_set_opaque(smb, nil)
                SMB2Client.generic_handler(smb, status, data, callback)
            }
            return 0
        }
    }
}
