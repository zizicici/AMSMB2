//
//  Context.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
#if canImport(System)
import System
#else
import SystemPackage
#endif

extension FileDescriptor {
    static var invalid: FileDescriptor { .init(rawValue: -1) }
    var isValidSocket: Bool { rawValue >= 0 }
}

/// Provides synchronous operation on SMB2
final class SMB2Client: @unchecked Sendable {
    private var context: UnsafeMutablePointer<smb2_context>?
    // Native-queue owned. A successful final reply can outlive its transport;
    // clearing the store also prevents that reply from buffering new bytes.
    var prefetchedReads: [ObjectIdentifier: Data]? = [:]
    private let owner = DispatchQueue(label: "AMSMB2.context")
    private let ownerKey = DispatchSpecificKey<Void>()
    private let interrupt: SMBPollInterrupt

    final class Timeout: @unchecked Sendable {
        private let lock = NSLock()
        private var seconds: Int32

        init(_ value: TimeInterval = 0) { seconds = SMB2Client.clampedTimeout(value) }

        var value: TimeInterval {
            get {
                lock.lock()
                defer { lock.unlock() }
                return TimeInterval(seconds)
            }
            set {
                lock.lock()
                seconds = SMB2Client.clampedTimeout(newValue)
                lock.unlock()
            }
        }
    }

    final class Cancellation: @unchecked Sendable {
        private struct Transport {
            let stop: @Sendable () -> Void
            // Cleared as soon as destruction starts, even if the owner is still busy.
            var uploads: [ObjectIdentifier: @Sendable (any Error) -> Void]? = [:]
        }

        private let lock = NSLock()
        private var retired = false
        private var transports: [ObjectIdentifier: Transport] = [:]

        // A forced manager disconnect also owns clients still negotiating or serving IPC$.
        private let transportsClosed = DispatchGroup()

        @discardableResult
        func cancel() -> DispatchGroup {
            let pending = lock.withLock { () -> [@Sendable () -> Void] in
                guard !retired else { return [] }
                retired = true
                return transports.values.map(\.stop)
            }
            for stop in pending { stop() }
            return transportsClosed
        }

        func check() throws {
            if lock.withLock({ retired }) { throw POSIXError(.ECANCELED) }
        }

        func registerTransport(_ client: SMB2Client) throws {
            try lock.withLock {
                guard !retired else { throw POSIXError(.ECANCELED) }
                let id = ObjectIdentifier(client)
                transportsClosed.enter()
                transports[id] = Transport { [weak client] in client?.scheduleDestruction() }
            }
        }

        func stopUploads(on client: SMB2Client) {
            let (uploads, retired) = lock.withLock {
                (transports[ObjectIdentifier(client)]?.uploads.take(), self.retired)
            }
            guard let uploads, !uploads.isEmpty else { return }
            let error: any Error = retired ? CancellationError() : POSIXError(.ENOTCONN)
            // Wake the consumers even when they occupy the manager's worker queue.
            // The handlers defer producer cancellation and user deallocation.
            for stop in uploads.values { stop(error) }
        }

        func unregisterTransport(_ client: SMB2Client) {
            lock.withLock {
                let id = ObjectIdentifier(client)
                // A weak cancellation handler can run after deinit starts, while
                // teardown is still queued. Only the native owner confirms closure.
                if transports.removeValue(forKey: id) != nil { transportsClosed.leave() }
            }
        }

        func withUpload(on client: SMB2Client, id: ObjectIdentifier, onClose: @escaping @Sendable (any Error) -> Void,
                        perform: () async throws -> Void) async throws {
            let transport = ObjectIdentifier(client)
            try lock.withLock {
                guard !retired else { throw POSIXError(.ECANCELED) }
                guard transports[transport]?.uploads != nil else { throw POSIXError(.ENOTCONN) }
                transports[transport]?.uploads?[id] = onClose
            }
            defer { _ = lock.withLock { transports[transport]?.uploads?.removeValue(forKey: id) } }
            try await perform()
        }
    }

    private let configuredTimeout: Timeout
    let cancellation: Cancellation

    init(timeout: Timeout = Timeout(), cancellation: Cancellation = Cancellation()) throws {
        self.configuredTimeout = timeout
        self.cancellation = cancellation
        interrupt = try SMBPollInterrupt()
        owner.setSpecific(key: ownerKey, value: ())
        self.context = try smb2_init_context().unwrap()
        do { try cancellation.registerTransport(self) }
        catch {
            destroyContext()
            throw error
        }
    }

    deinit {
        // No network I/O here: a graceful disconnect can block up to the
        // full timeout on whatever thread drops the last reference. Any
        // open handles are freed by the destroy sweep.
        destroyContext()
    }

    func destroyContext() {
        prepareDestruction()
        onOwner { destroyOnOwner() }
    }

    private func scheduleDestruction() {
        prepareDestruction()
        enqueueNative { [self] in destroyOnOwner() }
    }

    private func prepareDestruction() {
        interrupt.signal()
        cancellation.stopUploads(on: self)
    }

    private func destroyOnOwner() {
        interrupt.finish()
        prefetchedReads = nil
        guard let context else { return }
        self.context = nil
        smb2_destroy_context(context)
        cancellation.unregisterTransport(self)
    }

    /// Wake an exchange on a private client without waiting for its native owner.
    func interruptWait() {
        interrupt.signal()
    }

    func withThreadSafeContext<R>(_ handler: (UnsafeMutablePointer<smb2_context>) throws -> R)
        throws -> R
    {
        try withLockedContext { context in
            guard let context else {
                throw POSIXError(.socketNotConnected, description: "SMB2 context is already destroyed.")
            }
            return try handler(context)
        }
    }

    func withLockedContext<R>(_ handler: (UnsafeMutablePointer<smb2_context>?) throws -> R) rethrows -> R {
        try onOwner { try handler(context) }
    }

    private func onOwner<R>(_ body: () throws -> R) rethrows -> R {
        if DispatchQueue.getSpecific(key: ownerKey) != nil { return try body() }
        let task = SMBTaskOperation.current
        return try owner.sync { try SMBTaskOperation.$current.withValue(task, operation: body) }
    }

    func enqueueNative(_ operation: @escaping @Sendable () -> Void) {
        owner.async(execute: operation)
    }

    func performNative<T: Sendable>(_ operation: @escaping @Sendable () throws -> T) async throws -> T {
        let task = SMBTaskOperation.current
        return try await withCheckedThrowingContinuation { continuation in
            enqueueNative {
                continuation.resume(with: Result { try SMBTaskOperation.$current.withValue(task, operation: operation) })
            }
        }
    }
}

extension SMB2Client {
    var isActive: Bool {
        // Client contexts no longer join libsmb2's server-only active-contexts list,
        // so liveness is just "context allocated and socket valid".
        return fileDescriptor.isValidSocket
    }
    
    var timeout: TimeInterval {
        get { configuredTimeout.value }
        set { configuredTimeout.value = newValue }
    }

    /// Seconds clamped into libsmb2's Int32: non-finite values disable the
    /// timeout (matching the documented "0 disables"), sub-second values
    /// round up to one second rather than down to disabled.
    static func clampedTimeout(_ value: TimeInterval) -> Int32 {
        guard value.isFinite, value > 0 else { return 0 }
        return Int32(min(value.rounded(.up), TimeInterval(Int32.max)))
    }
    
    func configure(domain: String, workstation: String, user: String, password: String?, encrypted: Bool) throws {
        try withThreadSafeContext { context in
            smb2_set_security_mode(context, UInt16(SMB2_NEGOTIATE_SIGNING_ENABLED))
            smb2_set_authentication(context, Int32(bitPattern: SMB2_SEC_NTLMSSP.rawValue))
            // New contexts negotiate encryption automatically, including shares requiring it.
            if encrypted { smb2_set_seal(context, 1) }
            // Domain and user can reload NTLM_USER_FILE. Set even an empty domain
            // to prevent a challenge from replacing it, then install the password last.
            smb2_set_domain(context, domain)
            smb2_set_workstation(context, workstation)
            smb2_set_user(context, user)
            smb2_set_password(context, password)
        }
    }

    var fileDescriptor: FileDescriptor {
        (try? withThreadSafeContext { .init(rawValue: smb2_get_fd($0)) }) ?? .invalid
    }

    var errorString: String? {
        try? withThreadSafeContext { smb2_get_error($0).map(String.init(cString:)) }
    }
    
    private func service(_ event: pollfd) throws {
        try withThreadSafeContext { context in
            let result = smb2_service_fd(context, event.fd, Int32(event.revents))
            if result < 0 {
                if event.fd == -1, context.pointee.fd < 0, context.pointee.connect_cb != nil,
                   context.pointee.connecting_fds_count > 0 {
                    // The address timer exhausted the remaining resolver entries
                    // synchronously. Already-started sockets can still complete.
                    // Clear only the retry cursor; C retains and frees addrinfos.
                    context.pointee.next_addrinfo = nil
                    return
                }
                let description = errorString
                if result == -1 {
                    // smb2_service() signals "connection failed" with a bare
                    // -1; the reason is in the error string, not an errno.
                    // Mapping -1 through errno would misreport EPERM.
                    throw POSIXError(.socketNotConnected, description: description)
                }
                try POSIXError.throwIfError(result, description: description)
            }
        }
    }
}

// MARK: Async operation handler

extension SMB2Client {
    private final class Reply {
        var status: (code: Int32, description: String?, lostSession: Bool)?
        var dataHandler: ((UnsafeMutablePointer<smb2_context>, UnsafeMutableRawPointer?) -> Void)?

        func finish(context: UnsafeMutablePointer<smb2_context>?, status: Int32, commandData: UnsafeMutableRawPointer?) {
            // The same service call can deliver a reply, then replace the
            // context's diagnostic while handling a socket hangup.
            let reported = NTStatus(rawValue: status)
            var lostSession = reported.lostSession
            var description: String?
            if status < 0, let context {
                description = smb2_get_error(context).map(String.init(cString:))
                // The high-level API translates many unrelated failures to the same errno.
                let native = NTStatus(rawValue: smb2_get_nterror(context))
                if native.lostSession, status == -native.errno.rawValue { lostSession = true }
            }
            self.status = (status, description, lostSession)
            defer { dataHandler = nil }
            guard !reported.deliversErrorReply else {
                // Failed commands deliver a small smb2_error_reply where the caller expects
                // its own reply struct; decoding it would read out of bounds. The payload
                // is freed by smb2_free_pdu(). Typed APIs handle any separately owned output.
                return
            }
            if let context, context.pointee.fd >= 0 { dataHandler?(context, commandData) }
        }

        func detachHandler() {
            dataHandler = nil
        }
    }

    func checkDeadline(since start: TimeInterval) throws {
        let interval = timeout
        if interval > 0, ProcessInfo.processInfo.systemUptime - start >= interval + 2 {
            throw POSIXError(.ETIMEDOUT)
        }
    }

    /// Native descriptor storage may be freed by any service callback. Copy it
    /// before polling, service one event, and take a fresh snapshot for the next poll.
    private struct ReplyPoll {
        private var sockets: [pollfd] = []
        private var failed: [Int32: Int16] = [:]
        private var nextAttempt: TimeInterval?

        mutating func next(context: UnsafeMutablePointer<smb2_context>, milliseconds: Int32, interrupt: Int32) throws -> pollfd? {
            var count = 0
            var delay: Int32 = -1
            guard let fds = smb2_get_fds(context, &count, &delay), count > 0 else {
                throw POSIXError(.socketNotConnected, description: smb2_get_error(context).map(String.init(cString:)))
            }
            let firstFD = fds.pointee
            let events = Int16(truncatingIfNeeded: smb2_which_events(context))
            sockets.removeAll(keepingCapacity: true)
            for fd in UnsafeBufferPointer(start: fds, count: count) {
                sockets.append(pollfd(fd: failed[fd] == nil ? fd : -1, events: events, revents: 0))
            }

            let now = ProcessInfo.processInfo.systemUptime
            var wait = milliseconds
            if delay >= 0 {
                let deadline = nextAttempt ?? now + TimeInterval(delay) / 1000
                nextAttempt = deadline
                wait = Int32(min(Double(wait), max(0, ((deadline - now) * 1000).rounded(.up))))
            } else {
                nextAttempt = nil
            }
            sockets.append(pollfd(fd: interrupt, events: Int16(POLLIN), revents: 0))
            let result = sockets.withUnsafeMutableBufferPointer {
                poll($0.baseAddress, .init($0.count), wait)
            }
            let interrupted = sockets.removeLast()
            if result > 0, interrupted.revents != 0 { throw POSIXError(.ECANCELED) }
            if result < 0 {
                #if canImport(Darwin)
                let error = Errno(rawValue: Darwin.errno)
                #elseif canImport(Glibc)
                let error = Errno(rawValue: Glibc.errno)
                #else
                let error = Errno(rawValue: errno)
                #endif
                if error == .interrupted || error == .resourceTemporarilyUnavailable { return nil }
                throw POSIXError(error, description: smb2_get_error(context).map(String.init(cString:)))
            }

            // A failure on the last scheduled address can make libsmb2 finish the
            // whole connect. Give other still-pending sockets a chance to connect.
            let errors = Int16(POLLERR | POLLHUP | POLLNVAL)
            var event: pollfd?
            for socket in sockets where socket.revents != 0 {
                if count == 1 || socket.revents & errors == 0 {
                    event = socket
                    break
                }
                failed[socket.fd] = socket.revents
            }
            if event == nil, failed.count == count, let revents = failed[firstFD] {
                event = pollfd(fd: firstFD, events: events, revents: revents)
            }
            if event == nil, let nextAttempt, ProcessInfo.processInfo.systemUptime >= nextAttempt {
                // fd -1 asks libsmb2 to start the next resolved address.
                event = pollfd(fd: -1, events: 0, revents: 0)
            }
            if let event {
                failed.removeAll(keepingCapacity: true)
                nextAttempt = nil
                if event.revents & Int16(POLLNVAL) != 0 { throw POSIXError(.EBADF) }
            }
            return event
        }
    }

    private func waitForReply(_ cb: Reply, since start: TimeInterval?, nativeTimeout: Int32) throws {
        let startTime = start ?? ProcessInfo.processInfo.systemUptime
        var sockets = ReplyPoll()
        var armedTimeout = nativeTimeout
        while cb.status == nil {
            try cancellation.check()
            let context = try self.context.unwrap()
            let seconds = timeout
            var pollMilliseconds: Int32 = 1000
            if seconds > 0 {
                let remaining = seconds + 2 - (ProcessInfo.processInfo.systemUptime - startTime)
                guard remaining > 0 else { throw POSIXError(.ETIMEDOUT) }
                pollMilliseconds = Int32(min(1000, (remaining * 1000).rounded(.up)))
            }
            let event = try sockets.next(context: context, milliseconds: pollMilliseconds, interrupt: interrupt.readFD)

            // Complete queued PDUs while caller-owned buffers are still alive.
            // A PDU already receiving a partial reply is no longer in these queues;
            // the backstop below must abort its context before unwinding.
            let interval = timeout
            // Native PDU deadlines are fixed at submission. After a live change,
            // use the Swift deadline for this exchange and rearm C on the next one.
            if armedTimeout != 0, armedTimeout != Int32(interval) {
                armedTimeout = 0
                smb2_set_timeout(context, 0)
            }
            if armedTimeout > 0 {
                smb2_timeout_pdus(context)
            }
            if cb.status != nil {
                destroyContext()
                break
            }

            try checkDeadline(since: startTime)
            guard let event else { continue }

            do {
                try service(event)
            } catch {
                // The owner has not started teardown yet. A callback already
                // delivered by smb2_service_fd carries this request's real status.
                // Without one, propagate the connection error before cleanup
                // can deliver a placeholder for the pending request.
                if cb.status != nil {
                    destroyContext()
                    break
                }
                throw error
            }
        }
    }

    static let generic_handler: smb2_command_cb = { smb2, status, command_data, cbdata in
        guard let cbdata else { return }
        let callbackData = Unmanaged<Reply>.fromOpaque(cbdata).takeUnretainedValue()
        callbackData.finish(context: smb2, status: status, commandData: command_data)
    }

    typealias UnsafeContextHandler<R> = (
        _ context: UnsafeMutablePointer<smb2_context>, _ dataPtr: UnsafeMutableRawPointer?
    ) throws -> R

    /// A submission either fails synchronously or completes exactly once, possibly inline.
    /// C borrows the reply from this scope. Destruction also runs on the owner and
    /// finishes before returning any caller-owned input or output buffer.
    private func exchange<Value>(
        since start: TimeInterval?, checkBeforeSubmit: Bool,
        decode: @escaping UnsafeContextHandler<Value>,
        validate: (Int32, String?) throws -> Void,
        submit: UnsafeContextHandler<Int32>
    ) throws -> (Int32, Value) {
        try withThreadSafeContext { context in
            try cancellation.check()
            if checkBeforeSubmit, let start { try checkDeadline(since: start) }
            let nativeTimeout = Int32(timeout)
            smb2_set_timeout(context, nativeTimeout)
            let reply = Reply()
            var decoded: Result<Value, any Error>?
            reply.dataHandler = { context, data in decoded = Result { try decode(context, data) } }
            defer { withExtendedLifetime(reply) {} }
            try SMBTaskOperation.current?.submitting()
            // Only a diagnostic recorded by this exchange can retire its connection.
            context.pointee.nterror = 0
            let submission = try submit(context, Unmanaged.passUnretained(reply).toOpaque())
            try POSIXError.throwIfError(submission, description: errorString)
            do {
                try waitForReply(reply, since: start, nativeTimeout: nativeTimeout)
            } catch {
                reply.detachHandler()
                destroyContext()
                throw error
            }
            let status = try reply.status.unwrap()
            // Transport-level ECHO can still succeed after the server drops this tree.
            if status.lostSession { destroyContext() }
            try validate(status.code, status.description)
            return try (status.code, decoded.unwrap().get())
        }
    }

    @discardableResult
    func async_await(since start: TimeInterval? = nil, execute handler: UnsafeContextHandler<Int32>) throws -> Int32 {
        try async_await(since: start, dataHandler: { _, _ in }, execute: handler).result
    }

    @discardableResult
    func async_await<DataType>(
        since start: TimeInterval? = nil,
        dataHandler: @escaping UnsafeContextHandler<DataType>,
        execute handler: UnsafeContextHandler<Int32>
    )
        throws -> (result: Int32, data: DataType)
    {
        try exchange(since: start, checkBeforeSubmit: false, decode: dataHandler, validate: { result, description in
            // High-level callbacks return byte counts or -errno. Native teardown
            // and PDU timeouts can pass through an untranslated NT status.
            if result < 0, UInt32(bitPattern: result) < 0xFFFF_0000 {
                let status = NTStatus(rawValue: result)
                if status.severity != .success {
                    throw POSIXError(status.errno, description: status.description)
                }
            }
            try POSIXError.throwIfError(result, description: description)
        }, submit: handler)
    }

    @discardableResult
    func async_await_pdu(execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>)
        throws -> UInt32
    {
        try async_await_pdu(dataHandler: { _, _ in }, execute: handler).status
    }

    @discardableResult
    func async_await_pdu<DataType>(
        since start: TimeInterval? = nil,
        dataHandler: @escaping UnsafeContextHandler<DataType>,
        execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>
    )
        throws -> (status: UInt32, data: DataType)
    {
        let (status, data) = try exchange(since: start, checkBeforeSubmit: true, decode: dataHandler,
                                          validate: { status, _ in try NTStatus(rawValue: status).throwIfError() }) { context, pointer in
            let pdu = try handler(context, pointer).unwrap()
            return smb2_queue_pdu_checked(context, pdu)
        }
        return (UInt32(bitPattern: status), data)
    }
}

extension SMB2.smb2_negotiate_version: Swift.Hashable, Swift.CustomStringConvertible {
    static let any = SMB2_VERSION_ANY
    static let v2 = SMB2_VERSION_ANY2
    static let v3 = SMB2_VERSION_ANY3
    static let v2_02 = SMB2_VERSION_0202
    static let v2_10 = SMB2_VERSION_0210
    static let v3_00 = SMB2_VERSION_0300
    static let v3_02 = SMB2_VERSION_0302
    static let v3_11 = SMB2_VERSION_0311
    
    public var description: String {
        switch self {
        case .any: return "Any"
        case .v2: return "2.0"
        case .v3: return "3.0"
        case .v2_02: return "2.02"
        case .v2_10: return "2.10"
        case .v3_00: return "3.00"
        case .v3_02: return "3.02"
        case .v3_11: return "3.11"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_negotiate_version, rhs: smb2_negotiate_version) -> Bool {
        lhs.rawValue == rhs.rawValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawValue)
    }
}

extension SMB2.smb2_sec: Swift.Hashable, Swift.CustomStringConvertible {
    static let undefined = SMB2_SEC_UNDEFINED
    static let ntlmSsp = SMB2_SEC_NTLMSSP
    static let kerberos5 = SMB2_SEC_KRB5
    
    public var description: String {
        switch self {
        case .undefined: return "Undefined"
        case .ntlmSsp: return "NTLM SSP"
        case .kerberos5: return "Kerberos5"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_sec, rhs: smb2_sec) -> Bool {
        lhs.rawValue == rhs.rawValue
    }
}

struct SMB2Share {
    let name: String
    let props: ShareProperties
    let comment: String
}

struct ShareProperties: RawRepresentable {
    enum ShareType: UInt32 {
        case diskTree
        case printQueue
        case device
        case ipc
    }

    let rawValue: UInt32

    var type: ShareType {
        // Non-conformant servers can set undefined low bits; default to disk share.
        ShareType(rawValue: rawValue & 0x0fff_ffff) ?? .diskTree
    }

    var isTemporary: Bool {
        rawValue & UInt32(bitPattern: SMB2_SHARE_TYPE_TEMPORARY) != 0
    }

    var isHidden: Bool {
        rawValue & SMB2_SHARE_TYPE_HIDDEN != 0
    }
}

struct NTStatus: LocalizedError, Hashable, CustomStringConvertible, Sendable {
    enum Severity: UInt32, Hashable, CustomStringConvertible, Sendable {
        case success
        case info
        case warning
        case error
        
        var description: String {
            switch self {
            case .success: return "Success"
            case .info: return "Info"
            case .warning: return "Warning"
            case .error: return "Error"
            }
        }
        
        init(status: NTStatus) {
            self = switch status.rawValue & SMB2_STATUS_SEVERITY_MASK {
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_SUCCESS):
                .success
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_INFO):
                .info
            case SMB2_STATUS_SEVERITY_WARNING:
                .warning
            case SMB2_STATUS_SEVERITY_ERROR:
                .error
            default:
                .success
            }
        }
    }
    
    let rawValue: UInt32
    
    init(rawValue: UInt32) {
        self.rawValue = rawValue
    }
    
    init(rawValue: Int32) {
        self.rawValue = .init(bitPattern: rawValue)
    }
    
    var description: String {
        "Error 0x\(String(rawValue, radix: 16, uppercase: true)): \(localizedDescription)"
    }
    
    var errorDescription: String? {
        nterror_to_str(rawValue).map(String.init(cString:))
    }
    
    var errno: Errno {
        .init(rawValue: nterror_to_errno(rawValue))
    }
    
    var severity: Severity {
        .init(status: self)
    }

    // [MS-ERREF] STATUS_NETWORK_SESSION_EXPIRED is absent from the pinned C headers.
    private static let networkSessionExpired: UInt32 = 0xC000_035C

    var lostSession: Bool {
        rawValue == SMB2_STATUS_NETWORK_NAME_DELETED || rawValue == SMB2_STATUS_USER_SESSION_DELETED ||
            rawValue == Self.networkSessionExpired
    }
    
    func throwIfError() throws {
        if severity == .error || deliversErrorReply {
            throw POSIXError(errno.rawValue == 0 ? .ioError : errno, description: description)
        }
    }

    // Mirrors the severity half of libsmb2's smb2_is_error_response(): which
    // statuses deliver an smb2_error_reply payload instead of the command's own
    // reply struct. (The IOCTL-reply-format exception for copychunk errors is
    // not mirrored; skipping their decode is the safe direction.)
    var deliversErrorReply: Bool {
        switch severity {
        case .error:
            return rawValue != SMB2_STATUS_MORE_PROCESSING_REQUIRED
        case .warning:
            return rawValue == SMB2_STATUS_STOPPED_ON_SYMLINK
        default:
            return false
        }
    }
    
    static let success = Self(rawValue: SMB2_STATUS_SUCCESS)
}
