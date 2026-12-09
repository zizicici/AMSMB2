//
//  AMSMB2.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
#if !canImport(Darwin)
import FoundationNetworking
#endif
import SMB2
#if canImport(System)
import System
#else
import SystemPackage
#endif

/// Implements SMB2 File operations.
///
/// Completion handlers and progress closures run on an internal concurrent
/// dispatch queue; dispatch to your own queue (e.g. the main queue) before
/// touching UI state.
///
/// Local upload and download URLs accept an empty host, `localhost`, the
/// configured system hostname, or a numeric loopback address.
/// Uploads and downloads replace existing files in place. If the progress closure stops
/// a transfer before completion, an existing destination keeps its unwritten tail.
/// After a transfer error, a partially written destination can also retain its original tail.
///
/// - Warning: The `Codable` and `NSSecureCoding` conformances serialize the
///   password in plaintext. Do not persist encoded managers to disk or logs;
///   use the keychain for credential storage.
#if canImport(Darwin)
@objc(AMSMB2Manager)
#endif
public class SMB2Manager: SMB2FileOperations, NSSecureCoding, Codable, NSCopying, CustomReflectable, @unchecked Sendable {
    private final class Selection: @unchecked Sendable {
        let lock = NSLock()
        var session: SMBSessionLifetime?
    }

    /// A disconnect retires these requests. Later operations have a separate group and connect lock.
    private final class Requests: Sendable {
        let operations = DispatchGroup()
        let previousDisconnect = DispatchGroup()
        let connectLock = NSLock()
        let cancellation = SMB2Client.Cancellation()
    }

    private struct GracefulDisconnect: Sendable {
        let sessions: [SMBSessionLifetime]
        let cancellation: SMB2Client.Cancellation
        let finish: @Sendable ((any Error)?) -> Void
    }

    private struct WeakSession {
        weak var session: SMBSessionLifetime?
    }

    private let selection: Selection
    private var clientLock: NSLock { selection.lock }
    private var session: SMBSessionLifetime? {
        get { selection.session }
        set { selection.session = newValue }
    }
    private var replacedSessions: [WeakSession] = []
    private var requests = Requests()
    private var draining: [ObjectIdentifier: GracefulDisconnect] = [:]

    var client: SMB2Client? {
        get { clientState.client }
    }

    private func currentSession(for submitted: Requests) throws -> SMBSessionLifetime? {
        clientLock.lock()
        defer { clientLock.unlock() }
        guard requests === submitted else { throw POSIXError(.ECANCELED) }
        return session
    }

    /// Connects must record the connection's encryption alongside it:
    /// `connectShare(name:encrypted:)` must not hand back a live
    /// connection negotiated with a different encryption mode.
    private func setClient(_ client: SMB2Client, encrypted: Bool, for submitted: Requests) throws {
        clientLock.lock()
        guard requests === submitted else {
            clientLock.unlock()
            throw POSIXError(.ECANCELED)
        }
        let previous = session
        if previous?.client === client {
            clientLock.unlock()
            return
        }
        if let previous {
            // A transfer or a pull stream may still own the previous share.
            replacedSessions.removeAll { $0.session == nil }
            replacedSessions.append(WeakSession(session: previous))
        }
        session = SMBSessionLifetime(client: client, encrypted: encrypted)
        clientLock.unlock()
        // Client destruction may acquire the context lock and perform I/O.
        withExtendedLifetime(previous) {}
    }

    private var clientState: (client: SMB2Client?, timeout: TimeInterval) {
        clientLock.lock()
        defer { clientLock.unlock() }
        return (session?.client, configuredTimeout.value)
    }

    /// SMB2 Share URL.
    public let url: URL

    private struct Credentials {
        let domain: String
        let workstation: String
        let user: String
        let password: String?

        init?(domain: String, workstation: String = "", user: String?, password: String?, parseUser: Bool) {
            var domain = domain
            var workstation = workstation
            var user = user ?? "guest"
            if parseUser {
                let fields = user.components(separatedBy: ";")
                if domain.isEmpty, fields.count == 2 {
                    domain = fields[0]
                    user = fields[1]
                }
                let names = user.components(separatedBy: "\\")
                guard names.count <= 2 else { return nil }
                if names.count == 2 {
                    workstation = names[0]
                    user = names[1]
                }
            }
            guard ![domain, workstation, user, password ?? ""].contains(where: { $0.utf8.contains(0) }) else {
                return nil
            }
            self.domain = domain
            self.workstation = workstation
            self.user = user
            self.password = password
        }

        static func archived(url: URL, domain: String?, workstation: String?, user: String?,
                             password: String?, explicitEmpty: Bool) -> Self? {
            let parts = URLComponents(url: url, resolvingAgainstBaseURL: true)
            // Older archives used an empty string for anonymous sessions. New archives
            // mark a deliberately empty password so NTLM can authenticate that account.
            let secret = password == "" && !explicitEmpty ? nil : password
            return Self(domain: domain ?? "", workstation: workstation ?? "", user: user ?? parts?.user,
                        password: password == nil && user == nil ? parts?.password : secret, parseUser: user == nil)
        }
    }

    private let credentials: Credentials
    private let configuredTimeout: SMB2Client.Timeout


    /// The timeout interval to use when doing an operation until getting response. Default value is 60 seconds.
    /// Set this to 0, a negative value, or any non-finite value in order to disable it.
    /// Positive values are rounded up to whole seconds and clamped to `Int32.max`.
    open var timeout: TimeInterval {
        get { configuredTimeout.value }
        set { configuredTimeout.value = newValue }
    }

    static func normalizedTimeout(_ value: TimeInterval) -> TimeInterval {
        TimeInterval(SMB2Client.clampedTimeout(value))
    }

    override public var debugDescription: String {
        var result = ""
        for (label, value) in customMirror.children {
            result.append("\(label ?? ""): \(value) ")
        }
        return result
    }

    public var customMirror: Mirror {
        let state = clientState
        var c: [(label: String?, value: Any)] = []

        var displayURL = URLComponents(url: url, resolvingAgainstBaseURL: true)
        displayURL?.password = nil
        c.append((label: "url", value: displayURL?.url?.absoluteString ?? url.host ?? ""))
        c.append((label: "isConnected", value: (state.client?.isActive ?? false)))
        c.append((label: "timeout", value: state.timeout))
        if !credentials.domain.isEmpty { c.append((label: "domain", value: credentials.domain)) }
        if !credentials.workstation.isEmpty { c.append((label: "workstation", value: credentials.workstation)) }
        c.append((label: "user", value: credentials.user))
        if let connectedShare = state.client?.share { c.append((label: "share", value: connectedShare)) }

        let m = Mirror(self, children: c, displayStyle: .class)
        return m
    }

    /**
     Initializes a SMB2 class with given url and credential.

     - Note: For now, only user/password credential on NTLM servers are supported.

     - Important: A connection to a share must be established by `connectShare(name:completionHandler:)` before any operation.

     - Parameters:
       - url: SMB server's URL.
       - domain: User's domain, if applicable
       - credential: Username and password. When omitted, the manager uses the URL's user information.
         An explicit empty password authenticates the named user with an empty password.
     */
    public convenience init?(url: URL, domain: String = "", credential: URLCredential?) {
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: true)
        guard Self.validServerURL(url),
              let credentials = Credentials(domain: domain, user: credential == nil ? parts?.user : credential?.user,
                                            password: credential == nil ? parts?.password : credential?.password,
                                            parseUser: true) else { return nil }
        self.init(url: url, credentials: credentials, timeout: 60)
    }

    private init(url: URL, credentials: Credentials, timeout: TimeInterval) {
        self.url = url
        self.credentials = credentials
        configuredTimeout = .init(timeout)
        let selection = Selection()
        self.selection = selection
        let q = DispatchQueue(label: "smb2_queue_" + (url.host ?? ""), qos: .default, attributes: .concurrent)
        super.init(queue: q) { selection.lock.withLock { selection.session } }
    }

    public required convenience init?(coder aDecoder: NSCoder) {
        guard let url = aDecoder.decodeObject(of: NSURL.self, forKey: CodingKeys.url.rawValue) as URL? else {
            aDecoder.failWithError(CocoaError(.coderValueNotFound))
            return nil
        }
        func string(_ key: CodingKeys) -> String? {
            guard aDecoder.containsValue(forKey: key.rawValue) else { return nil }
            return aDecoder.decodeObject(of: NSString.self, forKey: key.rawValue) as String?
        }
        let explicitEmpty = aDecoder.containsValue(forKey: CodingKeys.explicitEmptyPassword.rawValue)
            && aDecoder.decodeBool(forKey: CodingKeys.explicitEmptyPassword.rawValue)
        guard Self.validServerURL(url),
              let credentials = Credentials.archived(url: url, domain: string(.domain), workstation: string(.workstation),
                                                     user: string(.user), password: string(.password),
                                                     explicitEmpty: explicitEmpty) else {
            aDecoder.failWithError(CocoaError(.coderReadCorrupt))
            return nil
        }
        let timeout = aDecoder.containsValue(forKey: CodingKeys.timeout.rawValue)
            ? aDecoder.decodeDouble(forKey: CodingKeys.timeout.rawValue) : 60
        self.init(url: url, credentials: credentials, timeout: timeout)
    }

    open func encode(with aCoder: NSCoder) {
        aCoder.encode(url, forKey: CodingKeys.url.stringValue)
        aCoder.encode(credentials.domain, forKey: CodingKeys.domain.stringValue)
        aCoder.encode(credentials.workstation, forKey: CodingKeys.workstation.stringValue)
        aCoder.encode(credentials.user, forKey: CodingKeys.user.stringValue)
        aCoder.encode(credentials.password ?? "", forKey: CodingKeys.password.stringValue)
        if credentials.password == "" { aCoder.encode(true, forKey: CodingKeys.explicitEmptyPassword.rawValue) }
        aCoder.encode(timeout, forKey: CodingKeys.timeout.stringValue)
    }

    public static var supportsSecureCoding: Bool {
        true
    }

    enum CodingKeys: String, CodingKey {
        case url, domain, workstation
        case user, password, timeout, explicitEmptyPassword
    }

    public required convenience init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let url = try container.decode(URL.self, forKey: .url)
        guard Self.validServerURL(url) else {
            throw DecodingError.dataCorruptedError(forKey: .url, in: container, debugDescription: "Invalid SMB URL.")
        }
        guard let credentials = try Credentials.archived(
            url: url, domain: container.decodeIfPresent(String.self, forKey: .domain),
            workstation: container.decodeIfPresent(String.self, forKey: .workstation),
            user: container.decodeIfPresent(String.self, forKey: .user),
            password: container.decodeIfPresent(String.self, forKey: .password),
            explicitEmpty: container.decodeIfPresent(Bool.self, forKey: .explicitEmptyPassword) ?? false
        ) else {
            throw DecodingError.dataCorruptedError(forKey: .user, in: container, debugDescription: "Invalid SMB credentials.")
        }
        self.init(url: url, credentials: credentials,
                  timeout: try container.decodeIfPresent(TimeInterval.self, forKey: .timeout) ?? 60)
    }

    open func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(url, forKey: .url)
        try container.encode(credentials.domain, forKey: .domain)
        try container.encode(credentials.workstation, forKey: .workstation)
        try container.encode(credentials.user, forKey: .user)
        try container.encode(credentials.password ?? "", forKey: .password)
        if credentials.password == "" { try container.encode(true, forKey: .explicitEmptyPassword) }
        try container.encode(timeout, forKey: .timeout)
    }

    open func copy(with _: NSZone? = nil) -> Any {
        SMB2Manager(url: url, credentials: credentials, timeout: timeout)
    }

    private static func validServerURL(_ url: URL) -> Bool {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: true),
              parts.scheme?.lowercased() == "smb", let host = parts.host,
              !host.isEmpty, !host.utf8.contains(0) else { return false }
        guard let range = parts.rangeOfPort else { return true }
        // Foundation can produce nil for an overflowing explicit port. Read the
        // original digits so it cannot fall back to 445 or wrap in getaddrinfo.
        guard let string = parts.string, let port = UInt16(string[range]) else { return false }
        return port != 0
    }

    /// Opens an independent session using this manager's credentials and current timeout.
    /// Manager share switches and disconnects only affect connections made with connectShare.
    public func openSession(name: String, encrypted: Bool = false) async throws -> SMBSession {
        let cancellation = SMB2Client.Cancellation()
        let interval = SMB2Client.Timeout(timeout)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                q.async { [self] in
                    let result = Result {
                        let client = try connect(shareName: name, encrypted: encrypted, timeout: interval,
                                                 cancellation: cancellation)
                        try cancellation.check()
                        return SMBSession(share: name, lifetime: SMBSessionLifetime(client: client, encrypted: encrypted), queue: q)
                    }
                    continuation.resume(with: result)
                }
            }
        } onCancel: {
            cancellation.cancel(on: .global())
        }
    }

    /**
     Connects to a share.

     - Note: Credentials always come from this manager's `url`/`credential`;
       the `NTLM_USER_FILE` environment variable is never consulted at
       connect time.

     - Parameters:
       - name: Share name to connect.
       - encrypted: Enables SMB3 encryption if `true`, it fails with error in case server does not support encryption.
       - completionHandler: closure will be run after enumerating is completed.
     */
    open func connectShare(
        name: String, encrypted: Bool = false, completionHandler: SimpleCompletionHandler
    ) {
        perform({ requests in
            requests.connectLock.lock()
            defer { requests.connectLock.unlock() }
            let state = try self.currentSession(for: requests)
            var client: SMB2Client
            if let current = state?.client, current.isActive, current.share?.utf8.elementsEqual(name.utf8) == true,
                state?.encrypted == encrypted
            {
                client = current
            } else {
                client = try self.connect(shareName: name, encrypted: encrypted, for: requests)
            }

            // Workaround disgraceful disconnect issue (e.g. server timeout)
            do {
                try client.echo()
            } catch {
                client = try self.connect(shareName: name, encrypted: encrypted, for: requests)
                try client.echo()
            }
            try self.setClient(client, encrypted: encrypted, for: requests)
        }, completion: Self.simpleResult(completionHandler))
    }

    /**
     Connects to a share.

     - Note: Credentials always come from this manager's `url`/`credential`;
       the `NTLM_USER_FILE` environment variable is never consulted at
       connect time.

     - Parameters:
       - name: Share name to connect.
       - encrypted: Enables SMB3 encryption if `true`, it fails with error in case server does not support encryption.
     */
    open func connectShare(name: String, encrypted: Bool = false) async throws {
        try await withCheckedThrowingContinuation { continuation in
            connectShare(
                name: name, encrypted: encrypted, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Disconnects from a share.

     - Parameters:
       - gracefully: When true, wait for earlier operations and the server's disconnect reply.
         The default closes locally and interrupts waits for SMB replies.
       - completionHandler: Called when the session has disconnected.

     The manager releases the current session when this method is called. A subsequent connection
     may proceed during cleanup. Earlier pending connects cannot publish a session after this call.
     A graceful disconnect waits for preceding disconnects to finish. A non-graceful disconnect
     closes sessions still draining and cancels their pending graceful completions. Local file I/O
     and progress handlers can finish independently after their SMB session closes.
     */
    open func disconnectShare(
        gracefully: Bool = false, completionHandler: SimpleCompletionHandler = nil
    ) {
        clientLock.lock()
        let replaced = replacedSessions.compactMap(\.session)
        let current = session
        let sessions = replaced + [current].compactMap { $0 }
        replacedSessions.removeAll()
        let submitted = requests
        let cancellation = submitted.cancellation
        let next = Requests()
        let closed = next.previousDisconnect
        closed.enter()
        requests = next
        session = nil
        if gracefully {
            draining[ObjectIdentifier(cancellation)] = GracefulDisconnect(sessions: sessions, cancellation: cancellation) { [q] error in
                closed.leave()
                if let completionHandler { q.async { completionHandler(error) } }
            }
            clientLock.unlock()
            submitted.previousDisconnect.notify(queue: q) { [self] in
                submitted.operations.notify(queue: q) { [self] in
                    let id = ObjectIdentifier(cancellation)
                    Task {
                        var failure: (any Error)?
                        for session in sessions {
                            do { try await session.close(gracefully: true, allowAlreadyClosed: session !== current) }
                            catch { if failure == nil { failure = error } }
                        }
                        let pending = clientLock.withLock { draining.removeValue(forKey: id) }
                        pending?.finish(failure)
                    }
                }
            }
        } else {
            let pending = Array(draining.values)
            draining.removeAll()
            clientLock.unlock()
            let transportGroups = ([cancellation] + pending.map(\.cancellation)).map { $0.cancel(on: q) }
            Task {
                for group in transportGroups {
                    await withCheckedContinuation { continuation in group.notify(queue: q) { continuation.resume() } }
                }
                for session in sessions { try? await session.close(gracefully: false) }
                for old in pending {
                    for session in old.sessions { try? await session.close(gracefully: false) }
                    old.finish(POSIXError(.ECANCELED))
                }
                // Wait for preceding teardowns, independently of retired local I/O.
                submitted.previousDisconnect.notify(queue: self.q) {
                    closed.leave()
                    completionHandler?(nil)
                }
            }
        }
    }

    /**
     Disconnects from a share.

     - Parameters:
       - gracefully: When true, wait for earlier operations and the server's disconnect reply.
         The default closes locally and interrupts waits for SMB replies.

     The manager releases the current session when this method is called. A subsequent connection
     may proceed during cleanup. Earlier pending connects cannot publish a session after this call.
     A graceful disconnect waits for preceding disconnects to finish. A non-graceful disconnect
     closes sessions still draining and cancels their pending graceful completions. Local file I/O
     and progress handlers can finish independently after their SMB session closes.
     */
    open func disconnectShare(gracefully: Bool = false) async throws {
        try await withCheckedThrowingContinuation { continuation in
            disconnectShare(gracefully: gracefully, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Enumerates shares' list on server.

     - Parameters:
       - enumerateHidden: enumerating special/administrative e.g. user directory in macOS or
           shares usually ends with `$`, e.g. `C$` or `admin$`.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An array of shares' name and remark name. `name` element can be passed to `connectShare()` function.
           remark name is suitable for displaying shares to user, but it is sometimes empty.
     */
    open func listShares(
        enumerateHidden: Bool = false,
        completionHandler: @Sendable @escaping (_ result: Result<[(name: String, comment: String)], any Error>) -> Void
    ) {
        // Connecting to Interprocess Communication share
        with(shareName: "IPC$", encrypted: false, completionHandler: completionHandler) { client in
            try client.shareEnum().map(enumerateHidden: enumerateHidden)
        }
    }

    /**
     Enumerates shares' list on server.

     - Parameters:
       - enumerateHidden: enumerating special/administrative e.g. user directory in macOS or
           shares usually ends with `$`, e.g. `C$` or `admin$`.
       - completionHandler: closure will be run after enumerating is completed.
     - Returns: An array of shares' name and remark name. `name` element can be passed to `connectShare()` function.
           remark name is suitable for displaying shares to user, but it is sometimes empty.
     */
    open func listShares(enumerateHidden: Bool = false) async throws -> [(
        name: String, comment: String
    )] {
        try await withCheckedThrowingContinuation { continuation in
            listShares(
                enumerateHidden: enumerateHidden, completionHandler: asyncHandler(continuation)
            )
        }
    }


}

extension SMB2Manager {
    private func perform<T>(
        _ operation: @Sendable @escaping (Requests) throws -> T,
        completion: @Sendable @escaping (Result<T, any Error>) -> Void
    ) {
        clientLock.lock()
        let submitted = requests
        submitted.operations.enter()
        clientLock.unlock()
        q.async {
            let result = Result { try operation(submitted) }
            submitted.operations.leave()
            completion(result)
        }
    }

    private func initClient(_ client: SMB2Client, encrypted: Bool) {
        client.securityMode = [.enabled]
        client.authentication = .ntlmSsp
        // New contexts default to optional encryption. Setting seal to false now
        // disables negotiation entirely, including shares that require encryption.
        if encrypted {
            client.seal = true
        }

        // Ordering contract with libsmb2, do not reshuffle:
        // - smb2_set_domain()/smb2_set_user() re-read NTLM_USER_FILE for any
        //   non-NULL argument — including empty strings — and clear the
        //   password when no entry matches. The password is therefore set
        //   LAST so it always survives.
        // - The domain must be set even when empty: an unset (NULL) domain
        //   makes the NTLM challenge handler adopt the server's target name
        //   and re-read NTLM_USER_FILE mid-handshake (ntlmssp.c), which can
        //   clear the password during authentication.
        client.domain = credentials.domain
        client.workstation = credentials.workstation
        client.user = credentials.user
        client.password = credentials.password
    }

    static func serverAddress(host: String, port: Int?) -> String {
        // Foundation versions differ on whether the host contains IPv6 brackets.
        // libsmb2 requires exactly one pair before an optional port.
        let needsBrackets = host.contains(":") && !(host.hasPrefix("[") && host.hasSuffix("]"))
        return (needsBrackets ? "[\(host)]" : host) + (port.map { ":\($0)" } ?? "")
    }

    private func connect(shareName: String, encrypted: Bool, for requests: Requests) throws -> SMB2Client {
        try connect(shareName: shareName, encrypted: encrypted, timeout: configuredTimeout, cancellation: requests.cancellation)
    }

    private func connect(shareName: String, encrypted: Bool, timeout: SMB2Client.Timeout,
                         cancellation: SMB2Client.Cancellation) throws -> SMB2Client {
        let client = try SMB2Client(timeout: timeout, cancellation: cancellation)
        initClient(client, encrypted: encrypted)
        let server = Self.serverAddress(host: url.host!, port: url.port)
        // Pass nil so libsmb2's connect path leaves the credentials set by
        // initClient() untouched. smb2_set_user() — which connect calls for
        // any non-NULL user, including "" — would overwrite the configured
        // username and re-read NTLM_USER_FILE, clearing the password when no
        // entry matches. Credentials always come from this manager.
        try client.connect(server: server, share: shareName, user: nil)
        return client
    }

    private func with<T>(
        shareName: String, encrypted: Bool, completionHandler: @Sendable @escaping (Result<T, any Error>) -> Void,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> T
    ) {
        perform({ requests in
            // The private IPC$ session has no other users. Release its transport
            // locally so a completed RPC never waits for extra teardown replies.
            let client = try self.connect(shareName: shareName, encrypted: encrypted, for: requests)
            defer { client.destroyContext() }
            return try handler(client)
        }, completion: completionHandler)
    }
}
