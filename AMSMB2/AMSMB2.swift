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
public class SMB2Manager: NSObject, NSSecureCoding, Codable, NSCopying, CustomReflectable, @unchecked Sendable {
    public typealias SimpleCompletionHandler = (@Sendable (_ error: (any Error)?) -> Void)?
    public typealias ReadProgressHandler = (@Sendable (_ bytes: Int64, _ total: Int64) -> Bool)?
    public typealias WriteProgressHandler = (@Sendable (_ bytes: Int64) -> Bool)?

    private struct Session: Sendable {
        let client: SMB2Client
        let encrypted: Bool
    }

    /// A disconnect retires these requests. Later operations have a separate group and connect lock.
    private final class Requests: Sendable {
        let operations = DispatchGroup()
        let previousDisconnect = DispatchGroup()
        let connectLock = NSLock()
        let cancellation = SMB2Client.Cancellation()
    }

    private struct GracefulDisconnect: Sendable {
        let clients: [SMB2Client]
        let cancellation: SMB2Client.Cancellation
        let finish: @Sendable ((any Error)?) -> Void
    }

    private struct WeakClient {
        weak var client: SMB2Client?
    }

    private let clientLock = NSLock()
    private var session: Session?
    private var replacedClients: [WeakClient] = []
    private var requests = Requests()
    private var draining: [ObjectIdentifier: GracefulDisconnect] = [:]

    var client: SMB2Client? {
        get { clientState.client }
    }

    private func currentSession(for submitted: Requests) throws -> Session? {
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
        if let previous, previous.client !== client {
            // A transfer or a pull stream may still own the previous share.
            replacedClients.removeAll { $0.client == nil }
            replacedClients.append(WeakClient(client: previous.client))
        }
        session = Session(client: client, encrypted: encrypted)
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
    let q: DispatchQueue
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
        q = DispatchQueue(label: "smb2_queue_" + (url.host ?? ""), qos: .default, attributes: .concurrent)
        super.init()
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
        perform({ requests, _ in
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
        var clients = replacedClients.compactMap(\.client)
        if let session { clients.append(session.client) }
        replacedClients.removeAll()
        let submitted = requests
        let cancellation = submitted.cancellation
        let next = Requests()
        let closed = next.previousDisconnect
        closed.enter()
        requests = next
        session = nil
        if gracefully {
            draining[ObjectIdentifier(cancellation)] = GracefulDisconnect(clients: clients, cancellation: cancellation) { [q] error in
                closed.leave()
                if let completionHandler { q.async { completionHandler(error) } }
            }
            clientLock.unlock()
            submitted.previousDisconnect.notify(queue: q) { [self] in
                submitted.operations.notify(queue: q) { [self] in
                    let id = ObjectIdentifier(cancellation)
                    let clients = clientLock.withLock { draining[id]?.clients ?? [] }
                    var failure: (any Error)?
                    for client in clients {
                        // The current share is last. A retained stream can outlive an older transport.
                        do { try client.disconnect(allowAlreadyClosed: client !== clients.last) }
                        catch { if failure == nil { failure = error } }
                    }
                    // A force-disconnect that took this record owns its completion.
                    let pending = clientLock.withLock { draining.removeValue(forKey: id) }
                    pending?.finish(failure)
                }
            }
        } else {
            let pending = Array(draining.values)
            draining.removeAll()
            clientLock.unlock()
            cancellation.cancel(on: q)
            for old in pending { old.cancellation.cancel(on: q) }
            q.async { [clients] in
                for client in clients { client.destroyContext() }
                for old in pending {
                    for client in old.clients { client.destroyContext() }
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
     Sends echo to server. Use it to prevent timeout or check connectivity.

     - Parameter completionHandler: closure will be run after echoing server is completed.
     */
    open func echo(completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            try client.echo()
        }
    }

    /// Sends echo to server. Use it to prevent timeout or check connectivity.
    open func echo() async throws {
        try await withCheckedThrowingContinuation { continuation in
            echo(completionHandler: asyncHandler(continuation))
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

    /**
     Enumerates directory contents in the give path.

     - Parameters:
       - atPath: path of directory to be enumerated.
       - recursive: subdirectories will enumerated if `true`.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An array of `[URLResourceKey: Any]` which holds files' attributes. file name is stored in `.nameKey`.
     */
    open func contentsOfDirectory(
        atPath path: String, recursive: Bool = false,
        completionHandler: @Sendable @escaping (_ result: Result<[[URLResourceKey: any Sendable]], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            try self.mapDirectory(client: client, path: path, recursive: recursive) { relativePath, entry in
                var result: [URLResourceKey: any Sendable] = [
                    .nameKey: entry.name, .pathKey: path.appendingPath(relativePath, isDirectory: entry.st.isDirectory),
                ]
                entry.st.populateResourceValue(&result)
                return result
            }
        }
    }

    /**
     Enumerates directory contents in the give path.

     - Parameters:
       - atPath: path of directory to be enumerated.
       - recursive: subdirectories will enumerated if `true`.
     - Returns: An array of `[URLResourceKey: Any]` which holds files' attributes. file name is stored in `.nameKey`.
     */
    open func contentsOfDirectory(atPath path: String, recursive: Bool = false) async throws
        -> [[URLResourceKey: Any]]
    {
        try await withCheckedThrowingContinuation { continuation in
            contentsOfDirectory(
                atPath: path, recursive: recursive, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Returns a dictionary that describes the attributes of the mounted file system on which a given path resides.

     - Parameters:
       - forPath: Any pathname within the mounted file system.
       - completionHandler: closure will be run after fetching attributes is completed.
       - result: A dictionary object that describes the attributes of the mounted file system on which path resides.
           See _File-System Attribute Keys_ for a description of the keys available in the dictionary.
     */
    open func attributesOfFileSystem(
        forPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<[FileAttributeKey: any Sendable], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            // This exactly matches implementation of Swift Foundation.
            let stat = try client.statvfs(path)
            var result = [FileAttributeKey: any Sendable]()
            let blockSize = UInt64(stat.f_bsize)
            // NSNumber allows to cast to any number type, but it is unsafe to cast to types with lower bitwidth
            result[.systemNumber] = NSNumber(value: stat.f_fsid)
            // A defective server can report f_bsize == 0 or absurd counts;
            // guard the divisions and multiplications (overflow would trap).
            if blockSize > 0,
                stat.f_blocks < UInt64.max / blockSize,
                stat.f_bavail < UInt64.max / blockSize
            {
                result[.systemSize] = NSNumber(value: blockSize * stat.f_blocks)
                result[.systemFreeSize] = NSNumber(value: blockSize * stat.f_bavail)
            }
            result[.systemNodes] = NSNumber(value: stat.f_files)
            result[.systemFreeNodes] = NSNumber(value: stat.f_ffree)
            return result
        }
    }

    /**
     Returns a dictionary that describes the attributes of the mounted file system on which a given path resides.

     - Parameters:
       - forPath: Any pathname within the mounted file system.
     - Returns: A dictionary object that describes the attributes of the mounted file system on which path resides.
           See _File-System Attribute Keys_ for a description of the keys available in the dictionary.
     */
    open func attributesOfFileSystem(forPath path: String) async throws -> [FileAttributeKey: Any] {
        try await withCheckedThrowingContinuation { continuation in
            attributesOfFileSystem(forPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Returns the attributes of the item at given path.

     - Parameters:
       - atPath: path of file to be enumerated.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An dictionary with `URLResourceKey` as key which holds file's attributes.
     */
    open func attributesOfItem(
        atPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<[URLResourceKey: any Sendable], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            let stat = try client.statWithLinkFallback(path)
            var result = [URLResourceKey: any Sendable]()
            let fullPath = path.trimmedPath
            let (_, fileName) = fullPath.pathComponents
            result[.nameKey] = fileName
            result[.pathKey] = stat.isDirectory ? fullPath + "/" : fullPath
            stat.populateResourceValue(&result)
            return result
        }
    }

    /**
     Returns the attributes of the item at given path.

     - Parameters:
       - atPath: path of file to be enumerated.
     - Returns: An dictionary with `URLResourceKey` as key which holds file's attributes.
     */
    open func attributesOfItem(atPath path: String) async throws -> [URLResourceKey: any Sendable] {
        try await withCheckedThrowingContinuation { continuation in
            attributesOfItem(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }
    
    /**
     Sets the attributes of the specified file or directory.

     - Parameters:
       - attributes: A dictionary containing as keys the attributes to set for path
            and as values the corresponding value for the attribute.
            You can set the following attributes: `creationDateKey`, `contentAccessDateKey`,
            `contentModificationDateKey`, `attributeModificationDateKey`,
            `isUserImmutableKey`, `isSystemImmutableKey` and `isHiddenKey`.
            You can change single attributes or any combination of attributes;
            you need not specify keys for all attributes. Attribute flags the
            dictionary does not mention keep their current values, and a `false`
            value clears the corresponding flag. Values of the wrong type are
            rejected with an error instead of being ignored.
       - path: The path of a file or directory.
       - completionHandler: closure will be run after operation is completed.

     The flag update is a read-modify-write and not atomic: a concurrent
     attribute writer on another connection can interleave and lose its update.
     */
    open func setAttributes(
        attributes: [URLResourceKey: Any],
        ofItemAtPath path: String,
        completionHandler: SimpleCompletionHandler
    ) {
        var times = SMB2FileTimes()
        var flagUpdates: [(set: SMB2FileHandle.Attributes, clear: SMB2FileHandle.Attributes)] = []
        func typeError(_ key: URLResourceKey) -> POSIXError {
            .init(.invalidArgument, description: "Wrong value type for \(key).")
        }
        do {
            for attribute in attributes {
                switch attribute.key {
                case .creationDateKey:
                    guard let date = attribute.value as? Date else { throw typeError(attribute.key) }
                    times.creation = try SMB2Timestamp(date).fileTime
                case .contentAccessDateKey:
                    guard let date = attribute.value as? Date else { throw typeError(attribute.key) }
                    times.access = try SMB2Timestamp(date).fileTime
                case .contentModificationDateKey:
                    guard let date = attribute.value as? Date else { throw typeError(attribute.key) }
                    times.write = try SMB2Timestamp(date).fileTime
                case .attributeModificationDateKey:
                    guard let date = attribute.value as? Date else { throw typeError(attribute.key) }
                    times.change = try SMB2Timestamp(date).fileTime
                case .isUserImmutableKey:
                    guard let value = attribute.value as? Bool else { throw typeError(attribute.key) }
                    flagUpdates.append(value ? (.readonly, []) : ([], .readonly))
                case .isSystemImmutableKey:
                    guard let value = attribute.value as? Bool else { throw typeError(attribute.key) }
                    flagUpdates.append(value ? (.system, []) : ([], .system))
                case .isHiddenKey:
                    guard let value = attribute.value as? Bool else { throw typeError(attribute.key) }
                    flagUpdates.append(value ? (.hidden, []) : ([], .hidden))
                default:
                    break
                }
            }
        } catch {
            // Same contract as everywhere else: never synchronous.
            q.async { completionHandler?(error) }
            return
        }

        with(completionHandler: completionHandler) { [times, flagUpdates] client in
            // Attribute-only access: no data read or write, so servers allow
            // this on files the caller can neither read nor write — which is
            // what makes clearing a readonly/immutable flag possible at all.
            let file = try SMB2FileHandle(
                path: path,
                desiredAccess: flagUpdates.isEmpty ? .fileWriteAttributes : [.fileReadAttributes, .fileWriteAttributes],
                shareAccess: [.read, .write],
                createDisposition: .open,
                on: client
            )
            defer { try? file.close() }
            // Serialize the flag read and full-word replacement on this connection.
            try client.withThreadSafeContext { _ in
                // The wire field is a full replacement (0 = leave unchanged), so
                // merge the caller's flags into the file's current word instead
                // of clobbering flags the dictionary does not mention.
                var word = SMB2FileHandle.Attributes()
                if !flagUpdates.isEmpty {
                    word = SMB2FileHandle.Attributes(
                        rawValue: try file.fstat().smb2_attributes
                    ).subtracting(.normal)
                    for update in flagUpdates {
                        word.formUnion(update.set)
                        word.subtract(update.clear)
                    }
                    if word.isEmpty { word = .normal }
                }
                try file.set(times: times, attributes: word)
            }
            try file.close(requireAcknowledgement: true)
        }
    }
    
    /**
     Sets the attributes of the specified file or directory.

     - Parameters:
       - attributes: A dictionary containing as keys the attributes to set for path
            and as values the corresponding value for the attribute.
            You can set the following attributes: `creationDateKey`, `contentAccessDateKey`,
            `contentModificationDateKey`, `attributeModificationDateKey`,
            `isUserImmutableKey`, `isSystemImmutableKey` and `isHiddenKey`.
            You can change single attributes or any combination of attributes;
            you need not specify keys for all attributes. Attribute flags the
            dictionary does not mention keep their current values, a `false`
            value clears the corresponding flag, and values of the wrong type
            are rejected with an error.
       - path: The path of a file or directory.

     The flag update is a read-modify-write and not atomic: a concurrent
     attribute writer on another connection can interleave and lose its update.
     */
    open func setAttributes(attributes: [URLResourceKey: Any], ofItemAtPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            setAttributes(attributes: attributes, ofItemAtPath: path, completionHandler: asyncHandler(continuation))
        }
    }
    
    /**
     Creates a new symbolic link pointed to given destination.
     
     - Parameters:
       - path: The path of a file or directory.
       - destination:  Item that symbolic link will point to.
       - completionHandler: closure will be run after reading link is completed.
     */
    func createSymbolicLink(
        atPath path: String, withDestinationPath destination: String,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.symlink(path, to: destination)
        }
    }

    /**
     Creates a new symbolic link pointed to given destination.

     - Parameters:
       - path: The path of a file or directory.
       - destination:  Item that symbolic link will point to.
     */
    func createSymbolicLink(atPath path: String, withDestinationPath destination: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            createSymbolicLink(atPath: path, withDestinationPath: destination, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Returns the path of the item pointed to by a symbolic link.

     - Parameters:
       - atPath: The path of a file or directory.
       - completionHandler: closure will be run after reading link is completed.
       - result: An String object containing the path of the directory or file to which the symbolic link path refers.
                 If the symbolic link is specified as a relative path, that relative path is returned.
     */
    open func destinationOfSymbolicLink(
        atPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<String, any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            try client.readlink(path)
        }
    }

    /**
     Returns the path of the item pointed to by a symbolic link.

     - Parameters:
       - atPath: The path of a file or directory.
     - Returns: An String object containing the path of the directory or file to which the symbolic link path refers.
                 If the symbolic link is specified as a relative path, that relative path is returned.
     */
    open func destinationOfSymbolicLink(atPath path: String) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            destinationOfSymbolicLink(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Creates a new directory at given path.

     - Parameters:
       - atPath: path of new directory to be created.
       - completionHandler: closure will be run after operation is completed.
     */
    open func createDirectory(atPath path: String, completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            try client.mkdir(path)
        }
    }

    /**
     Creates a new directory at given path.

     - Parameters:
       - atPath: path of new directory to be created.
     */
    open func createDirectory(atPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            createDirectory(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Removes an existing directory at given path.

     - Parameters:
       - atPath: path of directory to be removed.
       - recursive: children items will be deleted if `true`.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeDirectory(
        atPath path: String, recursive: Bool, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.removeDirectory(client: client, path: path, recursive: recursive)
        }
    }

    /**
     Removes an existing directory at given path.

     - Parameters:
       - atPath: path of directory to be removed.
       - recursive: children items will be deleted if `true`.
     - Returns: closure will be run after operation is completed.
     */
    open func removeDirectory(atPath path: String, recursive: Bool) async throws {
        try await withCheckedThrowingContinuation { continuation in
            removeDirectory(
                atPath: path, recursive: recursive, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Removes an existing file at given path.

     - Parameters:
       - atPath: path of file to be removed.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeFile(atPath path: String, completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            do {
                try client.unlink(path)
            } catch POSIXError.ENOLINK {
                // Try to remove file as a symbolic link.
                try client.unlink(path, type: .link)
            }
        }
    }

    /**
     Removes an existing file at given path.

     - Parameters:
       - atPath: path of file to be removed.
     */
    open func removeFile(atPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            removeFile(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Removes an existing file or directory at given path.

     - Parameters:
       - atPath: path of file or directory to be removed.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeItem(atPath path: String, completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            try SMB2RemovalPlan(path, on: client).remove()
        }
    }

    /**
     Removes an existing file or directory at given path.

     - Parameters:
       - atPath: path of file or directory to be removed.
     */
    open func removeItem(atPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            removeItem(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Truncates or extends the file represented by the path to a specified offset within the file and
     puts the file pointer at that position.

     If the file is extended (if offset is beyond the current end of file), the added characters are null bytes.

     - Parameters:
       - atPath: path of file to be truncated.
       - atOffset: final size of truncated file.
       - completionHandler: closure will be run after operation is completed.
     */
    open func truncateFile(
        atPath path: String, atOffset: UInt64, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.resize(path, to: atOffset)
        }
    }

    /**
     Truncates or extends the file represented by the path to a specified offset within the file and
     puts the file pointer at that position.

     If the file is extended (if offset is beyond the current end of file), the added characters are null bytes.

     - Parameters:
       - atPath: path of file to be truncated.
       - atOffset: final size of truncated file.
     */
    open func truncateFile(atPath path: String, atOffset: UInt64) async throws {
        try await withCheckedThrowingContinuation { continuation in
            truncateFile(
                atPath: path, atOffset: atOffset, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Moves/Renames an existing file at given path to a new location.

     - Parameters:
       - atPath: path of file to be move.
       - toPath: new location of file.
       - completionHandler: closure will be run after operation is completed.
     */
    open func moveItem(
        atPath path: String, toPath: String, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.rename(path, to: toPath)
        }
    }

    /**
     Moves/Renames an existing file at given path to a new location.

     - Parameters:
       - atPath: path of file to be move.
       - toPath: new location of file.
     */
    open func moveItem(atPath path: String, toPath: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            moveItem(atPath: path, toPath: toPath, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     per negotiated I/O chunk (64KiB to 8MiB).

     - Note: If range's lowerBound is bigger than file's size, an empty `Data` will be returned.
             If range's length exceeds file, returned data will be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: a standard Swift integer range (custom range expressions are rejected) that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
       - progress: reports progress of received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - bytes: received bytes count.
       - total: expected content length.
       - completionHandler: closure will be run after reading data is completed.
       - result: a `Data` object which contains file contents.
     */
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none,
        progress: ReadProgressHandler,
        completionHandler: @Sendable @escaping (_ result: Result<Data, any Error>) -> Void
    ) where R.Bound: FixedWidthInteger {
        let bounds = range == nil ? 0..<Int64.max : range?.int64Range
        with(completionHandler: completionHandler) { client in
            guard let range = bounds else { throw POSIXError(.EINVAL) }
            guard !range.isEmpty else {
                return Data()
            }

            let stream = OutputStream.toMemory()
            try self.read(
                client: client, path: path, range: range, to: .stream(stream), progress: progress
            )
            return try (stream.property(forKey: .dataWrittenToMemoryStreamKey) as? Data).unwrap()
        }
    }

    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     per negotiated I/O chunk (64KiB to 8MiB).

     - Note: If range's lowerBound is bigger than file's size, an empty `Data` will be returned.
             If range's length exceeds file, returned data will be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: a standard Swift integer range (custom range expressions are rejected) that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
       - progress: reports progress of received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - bytes: received bytes count.
       - total: expected content length.
       - completionHandler: closure will be run after reading data is completed.
     - Returns: a `Data` object which contains file contents.
     */
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none, progress: ReadProgressHandler = nil
    ) async throws -> Data where R.Bound: FixedWidthInteger {
        try await withCheckedThrowingContinuation { continuation in
            contents(
                atPath: path, range: range, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Streams data contents of a file from an offset with specified length. With reporting data and progress
     per negotiated I/O chunk (64KiB to 8MiB).

     - Parameters:
       - atPath: path of file to be fetched.
       - offset: first byte of file to be read, starting from zero.
       - fetchedData: returns data portion fetched and received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - offset: offset of first byte of data portion in file.
       - total: expected content length.
       - data: data portion which read from server.
       - completionHandler: closure will be run after reading data is completed.
     */
    open func contents(
        atPath path: String, offset: Int64 = 0,
        fetchedData: @Sendable @escaping (_ offset: Int64, _ total: Int64, _ data: Data) -> Bool,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
            defer { try? file.close() }
            let size = Int64(clamping: try file.fstat().smb2_size)

            var position = try file.seek(offset: offset, from: .start)
            let chunkSize = Int64(file.optimizedReadSize)
            while position < size {
                let data = try file.read(length: Int(min(chunkSize, size - position)))
                guard !data.isEmpty, fetchedData(position, size, data) else { break }
                position += Int64(data.count)
            }
        }
    }

    // **DEPRECATED, DON'T USE**
    @available(swift, deprecated: 1, message: "Use the range-based variants; this one reports progress through a side closure.")
    open func contents(
        atPath path: String, offset: Int64 = 0,
        fetchedData: @Sendable @escaping (_ offset: Int64, _ total: Int64, _ data: Data) -> Bool
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            contents(
                atPath: path, offset: offset, fetchedData: fetchedData,
                completionHandler: asyncHandler(continuation)
            )
        }
    }
    
    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     per negotiated I/O chunk (64KiB to 8MiB).

     - Note: If range's lowerBound is bigger than file's size, the stream finishes
             without yielding any element. If range's length exceeds file, returned data will
             be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: a standard Swift integer range (custom range expressions are rejected) that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
     - Returns: an async stream of `Data` object which contains file contents.

     The stream is pull-driven: each chunk is read from the server only when the
     consumer asks for the next element, so memory stays at one chunk no matter
     how slow the consumer is or how large the file is. An error surfaced by a
     failing read ends the iteration at that point (earlier chunks stay with the
     consumer); iteration does not register as a pending manager operation,
     so `disconnectShare(gracefully: true)` does not wait for it and the next
     pull fails once the connection is down. A stream abandoned mid-iteration
     has its file handle closed asynchronously when the stream is released.
     */
    @available(swift 5.9)
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none
    ) -> AsyncThrowingStream<Data, any Error> where R.Bound: FixedWidthInteger {
        let bounds = range == nil ? 0..<Int64.max : range?.int64Range
        guard let range = bounds else {
            return AsyncThrowingStream { $0.finish(throwing: POSIXError(.EINVAL)) }
        }
        let client = self.client

        let cursor = SMB2StreamReadCursor(client: client, path: path, offset: range.lowerBound, upperBound: range.upperBound)
        let reads = DispatchQueue(label: "AMSMB2.stream.read", target: .global())
        return AsyncThrowingStream(unfolding: { () async throws -> Data? in
            // Separate iterators can pull the same stream. Keep the cursor on
            // one serial queue and leave the caller's cooperative thread free.
            try await withCheckedThrowingContinuation { continuation in
                reads.async {
                    do {
                        continuation.resume(returning: try cursor.nextChunk())
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        })
    }
    
    /**
     Creates and writes data to file. With reporting progress per negotiated I/O chunk.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.
     */
    open func write<DataType: DataProtocol>(
        data: DataType, toPath path: String, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        let data = (data as? Data) ?? Data(data)
        with(completionHandler: completionHandler) { client in
            try self.write(
                client: client, from: InputStream(data: data), toPath: path,
                progress: progress
            )
        }
    }

    /**
     Creates and writes data to file. With reporting progress per negotiated I/O chunk.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
     */
    open func write<DataType: DataProtocol>(
        data: DataType, toPath path: String, progress: WriteProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            write(
                data: data, toPath: path, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }
    
    /**
     Appends data to an existing file at the given offset (the file is not created; use write(data:) for that). With reporting progress per negotiated I/O chunk.
     
     - Important: If file size is greater than offset, contents after offset shall be truncated.
         If file size is less than offset, file size will be increased to the offset first.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - offset: The offset that new data will be written to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.
     */
    open func append<DataType: DataProtocol>(
        data: DataType, toPath path: String, offset: Int64, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        guard offset >= 0 else {
            // The class documents that completions run on the internal queue;
            // calling back synchronously on the caller's thread deadlocks
            // users who rely on that (e.g. dispatch_sync back into it).
            q.async {
                completionHandler?(POSIXError(.invalidArgument, description: "Offset must not be negative."))
            }
            return
        }
        let data = (data as? Data) ?? Data(data)
        with(completionHandler: completionHandler) { client in
            try self.write(
                client: client, from: InputStream(data: data), toPath: path,
                offset: offset, progress: progress
            )
        }
    }

    /**
     Appends data to an existing file at the given offset (the file is not created; use write(data:) for that). With reporting progress per negotiated I/O chunk.
     
     - Important: If file size is greater than offset, contents after offset shall be truncated.
         If file size is less than offset, file size will be increased to the offset first.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - offset: The offset that new data will be written to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
     */
    open func append<DataType: DataProtocol>(
        data: DataType, toPath path: String, offset: Int64, progress: WriteProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            append(
                data: data, toPath: path, offset: offset, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Creates and writes input stream to file. With reporting progress per chunk.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Important: Stream will be closed eventually if is not already opened when passed.

     - Note: The upload buffer uses a 4 MiB high-water mark for unread data. The uploader may also
         hold one element it has already pulled while waiting for room. An element larger
         than 4 MiB enters the buffer only when it is empty. The uploader drains that
         element completely before pulling another. An upstream `AsyncThrowingStream`
         with unbounded buffering can still accumulate data independently. Use
         `AsyncThrowingStream(unfolding:)` to produce each element on demand.

     - Parameters:
       - stream: input stream that provides data to be written to file.
       - toPath: path of file to be written.
       - chunkSize: chunk size to read from the stream. 0 (the default) picks the connection's negotiated optimal write size; values are capped at 16 MiB.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func write<S>(
        stream: S, toPath path: String,
        chunkSize: Int = 0, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) where S: AsyncSequence & Sendable, S.Element: DataProtocol, S: SendableMetatype, S.Element: SendableMetatype, S.AsyncIterator: SendableMetatype {
        upload(AsyncInputStream(stream: stream), toPath: path, chunkSize: chunkSize,
               progress: progress, completionHandler: completionHandler)
    }

    private func upload<S>(
        _ input: AsyncInputStream<S>, toPath path: String, chunkSize: Int,
        progress: WriteProgressHandler, completionHandler: SimpleCompletionHandler
    ) {
        perform({ requests, target in
            let client = try (target?.client).unwrap()
            try requests.cancellation.withHandler(for: ObjectIdentifier(input), onCancel: { input.cancel() }) {
                if let error = input.streamError { throw error }
                try self.write(client: client, from: input, toPath: path, chunkSize: chunkSize, progress: progress)
            }
        }, completion: Self.simpleResult(completionHandler))
    }

    /**
     Creates and writes input stream to file. With reporting progress per chunk.

     - Note: Data saved in server maybe truncated when an error is thrown.
     - Note: Cancelling the task interrupts a wait for input and requests cancellation
       of its producer. An in-flight SMB operation can take until its network timeout.

     - Important: Stream will be closed eventually if is not already opened when passed.

     - Note: The upload buffer uses a 4 MiB high-water mark for unread data. The uploader may also
         hold one element it has already pulled while waiting for room. An element larger
         than 4 MiB enters the buffer only when it is empty. The uploader drains that
         element completely before pulling another. An upstream `AsyncThrowingStream`
         with unbounded buffering can still accumulate data independently. Use
         `AsyncThrowingStream(unfolding:)` to produce each element on demand.

     - Parameters:
       - stream: input stream that provides data to be written to file.
       - toPath: path of file to be written.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func write<S>(
        stream: S, toPath path: String, progress: WriteProgressHandler
    ) async throws where S: AsyncSequence & Sendable, S.Element: DataProtocol, S: SendableMetatype, S.Element: SendableMetatype, S.AsyncIterator: SendableMetatype {
        try Task.checkCancellation()
        let input = AsyncInputStream(stream: stream)
        try await withTaskCancellationHandler { @Sendable [self] in
            try await withCheckedThrowingContinuation { continuation in
                upload(input, toPath: path, chunkSize: 0, progress: progress,
                       completionHandler: asyncHandler(continuation))
            }
        } onCancel: {
            input.cancel()
        }
    }

    /**
     Copy file contents to a new location. With reporting progress per negotiated I/O chunk.

     - Note: This operation consists downloading and uploading file.
       Directory copies can return `ENOTSUP` when the server cannot identify the destination
       parent through normalized names or the IDs of its ancestors.
       Links to regular files copy their target contents and contribute the target size to progress.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
       - completionHandler: closure will be run after copying is completed.
     */
    @available(
        *, deprecated, message: "New method does server-side copy and is much faster.",
        renamed: "copyItem(atPath:toPath:recursive:progress:completionHandler:)"
    )
    open func copyContentsOfItem(
        atPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.recursiveCopyIterator(
                client: client, fromPath: path, toPath: toPath, recursive: recursive,
                progress: progress,
                handle: self.copyContentsOfFile(client:fromPath:toPath:progress:)
            )
        }
    }

    /**
     Copy files to a new location. Server-side copies report progress after each chunk (up to 1 MiB, subject to the server's limit).

     Directory copies can return `ENOTSUP` when the server cannot identify the destination
     parent through normalized names or the IDs of its ancestors.
     Links to regular files copy their target contents and contribute the target size to progress.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to. Must not already exist.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
       - completionHandler: closure will be run after copying is completed.
     */
    open func copyItem(
        atPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.recursiveCopyIterator(
                client: client, fromPath: path, toPath: toPath, recursive: recursive,
                progress: progress,
                handle: self.copyFile(client:fromPath:toPath:progress:)
            )
        }
    }

    /**
     Copy files to a new location. Server-side copies report progress after each chunk (up to 1 MiB, subject to the server's limit).

     Directory copies can return `ENOTSUP` when the server cannot identify the destination
     parent through normalized names or the IDs of its ancestors.
     Links to regular files copy their target contents and contribute the target size to progress.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to. Must not already exist.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
     */
    open func copyItem(
        atPath path: String, toPath: String, recursive: Bool, progress: ReadProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            copyItem(
                atPath: path, toPath: toPath, recursive: recursive, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Uploads local file contents to a new location. With reporting progress per negotiated I/O chunk.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func uploadItem(
        at url: URL, toPath: String, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        uploadItem(
            at: url, toPath: toPath, overwrite: false, progress: progress,
            completionHandler: completionHandler
        )
    }

    /**
     Uploads local file contents to a location, optionally replacing an existing file. With reporting progress per negotiated I/O chunk.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of file to be uploaded to.
       - overwrite: if `true`, replaces the file in place. Stopping progress before completion preserves its unwritten tail.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func uploadItem(
        at url: URL, toPath: String, overwrite: Bool, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            let url = try url.localFileURLForTransfer()
            guard try url.checkResourceIsReachable() else {
                throw POSIXError(.ioError, description: "Could not open the local upload source.")
            }
            let source = try url.withUnsafeFileSystemRepresentation {
                try FileDescriptor.open($0.unwrap(), .readOnly, options: .closeOnExec)
            }
            try source.closeAfter {
                func regularFileSize() throws -> UInt64? {
                    var info = stat()
                    guard fstat(source.rawValue, &info) == 0 else {
                        throw POSIXError(Errno(rawValue: errno), description: nil)
                    }
                    return info.st_mode & S_IFMT == S_IFREG ? UInt64(exactly: info.st_size) : nil
                }
                let initialSize = try regularFileSize()
                try self.write(client: client, toPath: toPath, overwrite: overwrite, progress: progress, read: { buffer, offset in
                    let count = try buffer.withUnsafeMutableBytes { try source.read(into: $0) }
                    // Some virtual files report a nominal size. Confirm a real shrink on the same descriptor.
                    if count == 0, let initialSize, offset < initialSize,
                       let currentSize = try regularFileSize(), currentSize < initialSize {
                        throw POSIXError(.ioError, description: "The local upload source was truncated during the transfer.")
                    }
                    return count
                }, atEnd: { written in
                    guard let initialSize, written > 0, written >= initialSize else { return false }
                    return (try? regularFileSize()) == written
                })
            }
        }
    }

    /**
     Uploads local file contents to a new location. With reporting progress per negotiated I/O chunk.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func uploadItem(
        at url: URL, toPath: String, progress: WriteProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            uploadItem(
                at: url, toPath: toPath, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Uploads local file contents to a location, optionally replacing an existing file. With reporting progress per negotiated I/O chunk.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of file to be uploaded to.
       - overwrite: if `true`, replaces the file in place. Stopping progress before completion preserves its unwritten tail.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func uploadItem(
        at url: URL, toPath: String, overwrite: Bool, progress: WriteProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            uploadItem(
                at: url, toPath: toPath, overwrite: overwrite, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Downloads file contents to a local url. With reporting progress per negotiated I/O chunk.

     - Note: An existing destination is overwritten in place. Stopping progress before completion preserves its unwritten tail.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.

     - Throws: `POSIXErrorCode.EIO` if the server acknowledges a non-empty write with zero bytes written (a spin-guard, not a retryable condition).
     */
    open func downloadItem(
        atPath path: String, to url: URL, progress: ReadProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            let url = try url.localFileURLForTransfer()
            try self.read(client: client, path: path, to: .file(url), progress: progress)
        }
    }

    /**
     Downloads file contents to a local url. With reporting progress per negotiated I/O chunk.

     - Note: An existing destination is overwritten in place. Stopping progress before completion preserves its unwritten tail.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
     */
    open func downloadItem(
        atPath path: String, to url: URL, progress: ReadProgressHandler
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            downloadItem(
                atPath: path, to: url, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }
    
    /// Monitor file/folder for changes and calls `completionHandler` when a change occurs.
    ///
    /// - Parameters:
    ///   - path: Path of file or folder to be monitored for changes.
    ///   - filter: Change types that will be monitored.
    ///   - completionHandler: closure will be run after a change in montored file/folder.
    func monitorItem(
        atPath path: String,
        for filter: SMB2FileChangeType,
        completionHandler: @Sendable @escaping (_ result: Result<[SMB2FileChangeInfo], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            var options: FileDescriptor.OpenOptions = .sync
            switch try client.stat(path).resourceType {
            case .directory:
                options.insert(.directory)
            case .link:
                options.insert(.symlink)
            default:
                break
            }
            let file = try SMB2FileHandle(path: path, .readOnly, options: options, on: client)
            defer { try? file.close() }
            return try file.changeNotify(for: filter)
        }
    }
    
    /// Monitor file/folder for changes and returns when a change occurs.
    ///
    /// - Parameters:
    ///   - path: Path of file or folder to be monitored for changes.
    ///   - filter: Change types that will be monitored.
    @discardableResult
    func monitorItem(atPath path: String, for filter: SMB2FileChangeType) async throws -> [SMB2FileChangeInfo] {
        try await withCheckedThrowingContinuation { continuation in
            monitorItem(atPath: path, for: filter, completionHandler: asyncHandler(continuation))
        }
    }
}

extension SMB2Manager {
    private func perform<T>(
        _ operation: @Sendable @escaping (Requests, Session?) throws -> T,
        completion: @Sendable @escaping (Result<T, any Error>) -> Void
    ) {
        clientLock.lock()
        let submitted = requests
        let target = session
        submitted.operations.enter()
        clientLock.unlock()
        q.async {
            let result = Result { try operation(submitted, target) }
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
        let client = try SMB2Client(timeout: configuredTimeout, cancellation: requests.cancellation)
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

    private static func simpleResult(
        _ completionHandler: SimpleCompletionHandler
    ) -> @Sendable (Result<Void, any Error>) -> Void {
        { result in
            switch result {
            case .success: completionHandler?(nil)
            case let .failure(error): completionHandler?(error)
            }
        }
    }

    private func with(
        completionHandler: SimpleCompletionHandler,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> Void
    ) {
        with(completionHandler: Self.simpleResult(completionHandler), handler: handler)
    }

    private func with<T>(
        completionHandler: @Sendable @escaping (Result<T, any Error>) -> Void,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> T
    ) {
        perform({ _, target in try handler((target?.client).unwrap()) }, completion: completionHandler)
    }

    private func with<T>(
        shareName: String, encrypted: Bool, completionHandler: @Sendable @escaping (Result<T, any Error>) -> Void,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> T
    ) {
        perform({ requests, _ in
            // The private IPC$ session has no other users. Release its transport
            // locally so a completed RPC never waits for extra teardown replies.
            let client = try self.connect(shareName: shareName, encrypted: encrypted, for: requests)
            defer { client.destroyContext() }
            return try handler(client)
        }, completion: completionHandler)
    }
}

extension SMB2Manager {
    /// Budget for one recursive listing. The walk depth is driven entirely
    /// by the server's replies; without a bound a hostile server can keep
    /// producing "directory" entries forever (the self-referential form
    /// keeps the path constant, so a path cap alone never trips) or fan out
    /// wide and exhaust memory. The path cap sits above what real servers
    /// accept (~4 KiB, so honest trees never trip it) and also keeps the
    /// client clear of the 16-bit CREATE NameLength wrap the C layer now
    /// rejects; the entry cap matches the cost of listing a legitimately
    /// enormous share.
    static let recursiveListingMaxEntries = 1_000_000
    static let recursiveListingMaxPathUTF16Count = 8_192

    static func checkRecursiveListingBudget(entries: Int, pathUTF16Count: Int) throws {
        if entries > recursiveListingMaxEntries {
            throw POSIXError(
                .fileTooLarge,
                description: "Recursive listing exceeded \(recursiveListingMaxEntries) entries; the server may be hostile."
            )
        }
        if pathUTF16Count > recursiveListingMaxPathUTF16Count {
            throw POSIXError(
                .invalidArgument,
                description: "A path grew past \(recursiveListingMaxPathUTF16Count) UTF-16 characters during recursive listing."
            )
        }
    }

    /// Visit each directory before its descendants, in the order used by contentsOfDirectory.
    private func mapDirectory<T>(
        client: SMB2Client, path: String, recursive: Bool,
        transform: (String, SMB2DirectoryEntry) throws -> T
    ) throws -> [T] {
        var contents = [T]()
        var pending = [""]
        while let parent = pending.popLast() {
            let current = parent.isEmpty ? path : path.appendingPath(parent, isDirectory: true)
            if recursive {
                try Self.checkRecursiveListingBudget(entries: contents.count, pathUTF16Count: current.utf16.count)
            }
            let entries = try SMB2Directory.read(
                current.trimmedPath, on: client,
                maxEntries: recursive ? Self.recursiveListingMaxEntries - contents.count : nil
            )
            var subdirectories = [String]()
            for entry in entries where entry.name != "." && entry.name != ".." {
                let relativePath = parent.isEmpty ? entry.name : parent + "/" + entry.name
                contents.append(try transform(relativePath, entry))
                if recursive, entry.st.isDirectory { subdirectories.append(relativePath) }
            }
            pending.append(contentsOf: subdirectories.reversed())
        }
        return contents
    }

    private func recursiveCopyIterator(
        client: SMB2Client, fromPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler,
        handle: (SMB2Client, String, String, ReadProgressHandler) throws -> Int64?
    ) throws {
        guard try client.statWithLinkFallback(path).isDirectory else {
            _ = try handle(client, path, toPath, progress)
            return
        }

        let entries = try SMB2CopyDirectory.prepare(from: path, to: toPath, on: client) {
            try mapDirectory(client: client, path: path, recursive: recursive) { relativePath, entry in
                if entry.st.isDirectory {
                    return .init(path: relativePath, kind: .directory(id: entry.st.smb2_ino))
                }
                var size = entry.st.smb2_size
                if entry.st.resourceType == .link, progress != nil {
                    let target = try SMB2FileHandle(forReadingAtPath: path.appendingPath(relativePath), on: client)
                    defer { try? target.close() }
                    size = try target.fstat().smb2_size
                }
                return .init(path: relativePath, kind: .file(size: Int64(clamping: size)))
            }
        }

        let total = entries.reduce(Int64(0)) { sum, entry in
            guard case let .file(size) = entry.kind else { return sum }
            return SMB2CopyDirectory.addBytes(sum, size)
        }
        var copied: Int64 = 0
        for entry in entries {
            let destination = toPath.appendingPath(entry.path)
            switch entry.kind {
            case .directory:
                try client.mkdir(destination)
            case .file:
                let fileProgress: ReadProgressHandler = progress.map { report in
                    { @Sendable [copied] bytes, _ in report(SMB2CopyDirectory.addBytes(copied, bytes), total) }
                }
                guard let bytes = try handle(client, path.appendingPath(entry.path), destination, fileProgress)
                else { return }
                copied = SMB2CopyDirectory.addBytes(copied, bytes)
            }
        }
    }

    private func copyFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: ReadProgressHandler
    ) throws -> Int64? {
        let fileSource = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? fileSource.close() }
        let size = Int64(clamping: try fileSource.fstat().smb2_size)
        let sourceKey = try fileSource.requestResumeKey()
        let preferredSize = UInt32(min(SMB2FileHandle.optimizedWriteSize(on: client), 1_048_576))
        let fileDest = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        defer { try? fileDest.close() }
        var serverLimit: UInt32?
        var shouldContinue = true
        var offset: UInt64 = 0
        while offset < UInt64(size) {
            let length = UInt32(min(UInt64(serverLimit ?? preferredSize), UInt64(size) - offset))
            let chunk = smb2_srv_copychunk(source_offset: offset, target_offset: offset, length: length, reserved: 0)
            if let limit = try fileDest.copyChunk(chunk, resumeKey: sourceKey) {
                guard serverLimit == nil else { throw POSIXError(.EINVAL) }
                serverLimit = limit
                continue
            }
            offset += UInt64(length)
            if progress?(Int64(offset), size) == false {
                shouldContinue = false
                break
            }
        }
        try fileDest.close(requireAcknowledgement: true)
        return shouldContinue ? size : nil
    }

    private func copyContentsOfFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: ReadProgressHandler
    ) throws -> Int64? {
        let fileRead = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? fileRead.close() }
        let size = Int64(clamping: try fileRead.fstat().smb2_size)
        let fileWrite = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        defer { try? fileWrite.close() }
        let chunkSize = Int64(fileRead.optimizedReadSize)
        var cancelled = false
        var written: Int64 = 0
        while written < size {
            let data = try fileRead.read(length: Int(min(chunkSize, size - written)))
            guard !data.isEmpty else {
                throw POSIXError(.ioError, description: "The remote file ended before its reported size.")
            }
            written += Int64(try fileWrite.write(toAbsoluteOffset: UInt64(written), data: data))
            if progress?(written, size) == false {
                cancelled = true
                break
            }
        }
        try fileWrite.fsync()
        try fileWrite.close(requireAcknowledgement: true)
        return cancelled ? nil : written
    }

    private func removeDirectory(client: SMB2Client, path: String, recursive: Bool) throws {
        guard recursive else { return try client.rmdir(path) }

        try SMB2RemovalPlan(path, on: client, requireDirectory: true).remove()
    }

    private func read(
        client: SMB2Client, path: String, range: Range<Int64> = 0..<Int64.max,
        to destination: SMB2DownloadDestination, progress: ReadProgressHandler
    ) throws {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? file.close() }
        let filesize = Int64(clamping: try file.fstat().smb2_size)
        // Both operands are non-negative here (int64Range clamps negative
        // lower bounds to 0), so the subtraction cannot overflow.
        let length = range.upperBound - range.lowerBound
        let size = min(length, filesize - range.lowerBound)

        if size > 0 { try file.seek(offset: range.lowerBound, from: .start) }
        try destination.copyContents(length: size, chunkSize: file.optimizedReadSize,
                                     read: file.read(length:), progress: progress)
    }

    func write(
        client: SMB2Client, from stream: InputStream, toPath: String,
        offset: Int64? = nil, chunkSize: Int = 0, progress: WriteProgressHandler
    ) throws {
        try stream.withOpenStream {
            try write(client: client, toPath: toPath, offset: offset, chunkSize: chunkSize,
                      progress: progress, read: { buffer, _ in try stream.read(into: &buffer) })
        }
    }

    private func write(
        client: SMB2Client, toPath: String, offset: Int64? = nil, overwrite: Bool = false,
        chunkSize: Int = 0, progress: WriteProgressHandler, read: (inout Data, UInt64) throws -> Int,
        atEnd: (UInt64) -> Bool = { _ in false }
    ) throws {
        let chunkSize = min(chunkSize > 0 ? chunkSize : SMB2FileHandle.optimizedWriteSize(on: client), 16 << 20)
        // The first read can still fail after opening the source.
        var buffer = Data(count: chunkSize)
        var count = try read(&buffer, 0)
        let file: SMB2FileHandle
        if offset != nil {
            file = try SMB2FileHandle(forWritingAtPath: toPath, on: client)
        } else if overwrite {
            file = try SMB2FileHandle(forWritingOrCreatingAtPath: toPath, on: client)
        } else {
            file = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        }
        defer { try? file.close() }
        if let offset { try file.resize(to: UInt64(offset)) }

        var totalWritten: UInt64 = 0
        var complete = true
        while count > 0 {
            let written = try file.write(toAbsoluteOffset: UInt64(offset ?? 0) + totalWritten, data: buffer.prefix(count))
            totalWritten += UInt64(written)
            if progress?(Int64(totalWritten)) == false {
                complete = atEnd(totalWritten)
                break
            }
            count = try read(&buffer, totalWritten)
        }
        // An unwritten tail can also belong to the source through another name.
        if overwrite, complete {
            try file.resize(to: totalWritten)
        }
        try file.fsync()
        try file.close(requireAcknowledgement: true)
    }
}


/// The stream's serial queue owns the file handle, offset and terminal state.
final class SMB2StreamReadCursor: @unchecked Sendable {
    let client: SMB2Client?
    let path: String
    let upperBound: Int64
    var file: SMB2FileHandle?
    var offset: Int64
    var finished = false

    init(client: SMB2Client?, path: String, offset: Int64, upperBound: Int64) {
        self.client = client
        self.path = path
        self.offset = offset
        self.upperBound = upperBound
    }

    func finish() {
        finished = true
        let open = file
        file = nil
        try? open?.close()
    }

    deinit {
        // A consumer that abandons the stream mid-way never pulls again, so
        // finish() may never run. Close asynchronously here — never block
        // the releasing thread, close can wait on the context lock behind
        // an in-flight read.
        if let file {
            DispatchQueue.global().async { try? file.close() }
        }
    }

    func nextChunk() throws -> Data? {
        guard !finished, offset < upperBound else {
            finish()
            return nil
        }
        do {
            guard let client else { throw POSIXError(.socketNotConnected, description: nil) }
            let handle: SMB2FileHandle
            if let file {
                handle = file
            } else {
                handle = try SMB2FileHandle(forReadingAtPath: path, includingAttributes: false, on: client)
                file = handle
                try handle.seek(offset: offset, from: .start)
            }
            // Read optimal read size, or less if less is remaining.
            let remainingLength = upperBound - offset
            let optimizedReadSize = handle.optimizedReadSize
            let length = remainingLength < optimizedReadSize ? Int(remainingLength) : optimizedReadSize
            let data = try handle.read(length: length)
            if data.isEmpty {
                finish()
                return nil
            }
            offset += Int64(data.count)
            if offset >= upperBound { finish() }
            return data
        } catch {
            finish()
            throw error
        }
    }
}
