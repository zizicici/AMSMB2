//
//  Extensions.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/21/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif
#if canImport(System)
import System
#else
import SystemPackage
#endif

#if !canImport(Darwin)
let NSEC_PER_SEC = 1_000_000_000
#endif

#if swift(<6.2)
public typealias SendableMetatype = Any
#endif

extension Optional {
    func unwrap() throws -> Wrapped {
        guard let self = self else {
            throw POSIXError(.noData, description: "Invalid/Empty data.")
        }
        return self
    }
}

extension Optional where Wrapped: SMB2Client {
    func unwrap() throws -> SMB2Client {
        guard let self = self, self.fileDescriptor.isValidSocket else {
            throw POSIXError(.socketNotConnected, description: "SMB2 server not connected.")
        }
        return self
    }
}

extension RawRepresentable where RawValue == UInt32 {
    init(_ rawValue: Int32) {
        self.init(rawValue: .init(bitPattern: rawValue))!
    }
}



extension POSIXError {
    static func throwIfError<Number: SignedInteger>(_ result: Number, description: String?) throws {
        guard result < 0 else { return }
        let errno = Errno(rawValue: CInt(-result))
        let errorDesc = description.map { "Error code \(errno): \($0)" }
        throw POSIXError(errno, description: errorDesc)
    }
    
    public init(_ code: Errno, description: String?) {
        let description = description ?? code.description
        let userInfo: [String: Any] = [NSLocalizedDescriptionKey: description]
        self = POSIXError(.init(code), userInfo: userInfo)
    }
}

extension POSIXErrorCode {
    init(_ code: Errno) {
        self = POSIXErrorCode(rawValue: code.rawValue) ?? .ECANCELED
    }
}

/// The conformant must be able to be initialized with no arguments.
///
/// This is also known as the default initial value.
protocol EmptyInitializable {
    init()
}

/// Booleans can be initialized with no arguments and it would be `false` by default.
extension Bool: EmptyInitializable {}

extension Dictionary where Key == URLResourceKey {
    private func value<T>(forKey key: Key) -> T? {
        self[key] as? T
    }

    private func value<T>(forKey key: Key) -> T where T: EmptyInitializable {
        self[key] as? T ?? T()
    }

    public var name: String? {
        value(forKey: .nameKey)
    }

    public var path: String? {
        value(forKey: .pathKey)
    }

    public var fileResourceType: URLFileResourceType? {
        value(forKey: .fileResourceTypeKey)
    }

    public var isDirectory: Bool {
        value(forKey: .isDirectoryKey)
    }

    public var isRegularFile: Bool {
        value(forKey: .isRegularFileKey)
    }

    public var isSymbolicLink: Bool {
        value(forKey: .isSymbolicLinkKey)
    }

    public var fileSize: Int64? {
        value(forKey: .fileSizeKey)
    }

    public var attributeModificationDate: Date? {
        value(forKey: .attributeModificationDateKey)
    }

    public var contentModificationDate: Date? {
        value(forKey: .contentModificationDateKey)
    }

    public var contentAccessDate: Date? {
        value(forKey: .contentAccessDateKey)
    }

    public var creationDate: Date? {
        value(forKey: .creationDateKey)
    }
}

extension Array where Element == SMB2Share {
    func map(enumerateHidden: Bool) -> [(name: String, comment: String)] {
        var shares = self
        if enumerateHidden {
            shares = shares.filter { $0.props.type == .diskTree }
        } else {
            shares = shares.filter { !$0.props.isHidden && $0.props.type == .diskTree }
        }
        return shares.map { ($0.name, $0.comment) }
    }
}

extension RangeExpression where Bound: FixedWidthInteger {
    var int64Range: Range<Int64>? {
        // Handled per shape: relative(to:) on a collection that excludes
        // Bound.max traps for closed upper bounds at .max (the successor of
        // .max does not exist), and callers legitimately pass 0...Int64.max
        // to mean "the whole file".
        let lower: Int64
        let upper: Int64
        // Negative lower bounds have no file-offset meaning; clamp them to 0
        // so downstream seek/length arithmetic stays in non-negative Int64.
        switch self {
        case let range as Range<Bound>:
            lower = max(0, Int64(clamping: range.lowerBound))
            upper = Int64(clamping: range.upperBound)
        case let range as ClosedRange<Bound>:
            lower = max(0, Int64(clamping: range.lowerBound))
            // The inclusive-to-exclusive conversion needs upperBound + 1;
            // that is only unrepresentable when the bound's Int64 value is
            // already saturated (e.g. 0...Int64.max). Narrow bounds such as
            // UInt32.max convert fine and must not be widened to whole-file.
            upper = Int64(clamping: range.upperBound) == Int64.max
                ? Int64.max
                : Int64(clamping: range.upperBound) + 1
        case let range as PartialRangeFrom<Bound>:
            lower = max(0, Int64(clamping: range.lowerBound))
            upper = Int64.max
        case let range as PartialRangeUpTo<Bound>:
            lower = 0
            upper = Int64(clamping: range.upperBound)
        case let range as PartialRangeThrough<Bound>:
            lower = 0
            upper = Int64(clamping: range.upperBound) == Int64.max
                ? Int64.max
                : Int64(clamping: range.upperBound) + 1
        default:
            return nil
        }
        // Both bounds are non-negative by now (negative uppers clamp to an
        // empty range instead of passing a negative bound to seek).
        let clampedLower = max(0, lower)
        let clampedUpper = max(clampedLower, upper)
        return clampedLower..<clampedUpper
    }
}

extension Date {
    init(smb2Seconds: UInt64, nanoseconds: UInt64) {
        // The stat ABI stores negative Unix seconds in an unsigned 64-bit field.
        // Keep the full range even when the platform's Int and time_t are 32-bit.
        self.init(
            timeIntervalSince1970: TimeInterval(Int64(bitPattern: smb2Seconds))
                + TimeInterval(nanoseconds) / TimeInterval(NSEC_PER_SEC)
        )
    }
}

struct SMB2Timestamp: Equatable, Sendable {
    private static let unixEpochSecondsSince1601: Int64 = 11_644_473_600

    /// The latest whole second accepted by the FILETIME encoder. Reserve
    /// one second for fractional ticks to keep the 64-bit sum representable.
    ///
    /// Note this bounds what fits in the wire type, not what a server
    /// accepts: a FILETIME at or above 2⁶³ (seconds ≥ 910_692_730_085, about
    /// the year 30828) is a negative `LARGE_INTEGER` under Windows semantics
    /// and is typically rejected with `STATUS_INVALID_PARAMETER` rather than
    /// stored. Dates between that and this bound are sent and fail remotely.
    static let maxEncodableSeconds: UInt64 = (UInt64.max - 116_444_736_000_000_000) / 10_000_000 - 1

    let fileTime: UInt64

    init(_ date: Date) throws {
        let interval = date.timeIntervalSince1970
        let integralSeconds = interval.rounded(.down)
        guard interval.isFinite, let signedSeconds = Int64(exactly: integralSeconds),
              signedSeconds >= -Self.unixEpochSecondsSince1601, signedSeconds <= Self.maxEncodableSeconds else {
            throw Self.invalidDateError
        }

        // Apply the epoch offset to whole seconds so it cannot round away fractional ticks.
        let seconds = UInt64(signedSeconds + Self.unixEpochSecondsSince1601)
        let nanoseconds = UInt64((interval - integralSeconds) * Double(NSEC_PER_SEC))
        fileTime = seconds * 10_000_000 + nanoseconds / 100
        // FILE_BASIC_INFORMATION interprets zero as a request to keep the current timestamp.
        guard fileTime != 0 else { throw Self.invalidDateError }
    }

    private static var invalidDateError: POSIXError {
        POSIXError(
            .invalidArgument,
            description: "Date cannot be set as an SMB file timestamp."
        )
    }
}

extension Data {
    init<T: FixedWidthInteger>(value: T) {
        var value = value.littleEndian
        let bytes = Swift.withUnsafeBytes(of: &value) { Array($0) }
        self.init(bytes)
    }

    mutating func append<T: FixedWidthInteger>(value: T) {
        append(Data(value: value))
    }

    func scanValue<T: FixedWidthInteger>(offset: Int, as _: T.Type) -> T? {
        guard count >= offset + MemoryLayout<T>.size else { return nil }
        return T(littleEndian: withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: T.self) })
    }
}

extension CharacterSet {
    static let pathSeparator = CharacterSet(charactersIn: "/\\")
}

enum SMB2DownloadDestination {
    case stream(OutputStream)
    case file(URL)

    func copyContents(length: Int64, chunkSize: Int, read: (Int) throws -> Data,
                      progress: SMB2Manager.ReadProgressHandler) throws {
        func readChunk(remaining: Int64) throws -> Data {
            let data = try read(Int(min(remaining, Int64(chunkSize))))
            if case .file = self, data.isEmpty {
                throw POSIXError(.ioError, description: "The remote file ended before its reported size.")
            }
            return data
        }

        // A source read can still fail after the remote file was opened and sized.
        var data = length > 0 ? try readChunk(remaining: length) : Data()
        // Return the final size only after the source has been fully copied.
        func copy(write: (Data) throws -> Void) throws -> Int64? {
            var written: Int64 = 0
            while !data.isEmpty {
                try write(data)
                written += Int64(data.count)
                let shouldContinue = progress?(written, length)
                if written == length { break }
                if shouldContinue == false { return nil }
                data = try readChunk(remaining: length - written)
            }
            return written
        }

        switch self {
        case let .stream(stream):
            try stream.withOpenStream { _ = try copy(write: stream.writeAll) }
        case let .file(url):
            try url.writeDownloadedFile(copy)
        }
    }
}

extension URL {
    /// Foundation file streams can ignore a nonlocal authority and open the same path on this machine.
    func localFileURLForTransfer() throws -> URL {
        guard isFileURL, var parts = URLComponents(url: self, resolvingAgainstBaseURL: true),
              parts.user == nil, parts.password == nil, parts.rangeOfPort == nil,
              !parts.percentEncodedPath.contains("%00") else { throw POSIXError(.EINVAL) }
        try path.validateCString()
        guard let encodedHost = parts.percentEncodedHost, !encodedHost.isEmpty else { return self }
        guard let host = parts.host, Self.isLocalFileHost(host) else { throw POSIXError(.EINVAL) }
        parts.host = ""
        return try parts.url.unwrap()
    }

    func writeDownloadedFile(_ copy: ((Data) throws -> Void) throws -> Int64?) throws {
        let file = try withUnsafeFileSystemRepresentation {
            try FileDescriptor.open($0.unwrap(), .writeOnly, options: [.create, .closeOnExec],
                                    permissions: [.ownerReadWrite, .groupReadWrite, .otherReadWrite])
        }
        try file.closeAfter {
            var info = stat()
            guard fstat(file.rawValue, &info) == 0 else {
                throw POSIXError(Errno(rawValue: errno), description: nil)
            }
            let handle = FileHandle(fileDescriptor: file.rawValue, closeOnDealloc: false)
            let written = try copy { data in
                if info.st_mode & S_IFMT == S_IFIFO {
                    try handle.writeToFIFO(data)
                } else {
                    try handle.write(contentsOf: data)
                }
            }
            // Preserve links to this inode. A mounted SMB path can refer to our source.
            if let written, info.st_mode & S_IFMT == S_IFREG, info.st_size > written {
                try handle.truncate(atOffset: UInt64(written))
            }
        }
    }

    private static func isLocalFileHost(_ host: String) -> Bool {
        guard !host.utf8.contains(0) else { return false }
        func dnsName(_ value: String) -> String {
            (value.hasSuffix(".") ? String(value.dropLast()) : value).lowercased()
        }
        let name = dnsName(host)
        if !name.isEmpty, name == "localhost" || name == dnsName(ProcessInfo.processInfo.hostName) { return true }
        let literal = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        var v4 = in_addr()
        if inet_pton(AF_INET, literal, &v4) == 1 {
            return UInt32(bigEndian: v4.s_addr) >> 24 == 127
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, literal, &v6) == 1 else { return false }
        return withUnsafeBytes(of: v6) { bytes in
            if bytes.prefix(15).allSatisfy({ $0 == 0 }) { return bytes[15] == 1 }
            return bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 &&
                bytes[11] == 255 && bytes[12] == 127
        }
    }
}

private extension FileHandle {
    /// Report a closed pipe reader as a write error without changing the application's signal handler.
    func writeToFIFO(_ data: Data) throws {
        #if canImport(Darwin)
        guard fcntl(fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            throw POSIXError(Errno(rawValue: errno), description: nil)
        }
        #else
        var pipeSignal = sigset_t()
        sigemptyset(&pipeSignal)
        sigaddset(&pipeSignal, SIGPIPE)
        var previous = sigset_t()
        let error = pthread_sigmask(SIG_BLOCK, &pipeSignal, &previous)
        guard error == 0 else { throw POSIXError(Errno(rawValue: error), description: nil) }
        defer { pthread_sigmask(SIG_SETMASK, &previous, nil) }
        var pending = sigset_t()
        guard sigpending(&pending) == 0 else { throw POSIXError(Errno(rawValue: errno), description: nil) }
        // Leave a caller's pre-existing blocked or pending signal alone.
        if sigismember(&previous, SIGPIPE) == 0, sigismember(&pending, SIGPIPE) == 0 {
            do {
                try write(contentsOf: data)
            } catch {
                var zero = timespec()
                while sigtimedwait(&pipeSignal, nil, &zero) == -1 && errno == EINTR {}
                throw error
            }
            return
        }
        #endif
        try write(contentsOf: data)
    }
}

extension String {
    func validateCString() throws {
        guard !utf8.contains(0) else { throw POSIXError(.EINVAL) }
    }

    var smbPathComponents: [String] {
        components(separatedBy: .pathSeparator).filter { !$0.isEmpty }
    }

    var trimmedPath: String {
        trimmingCharacters(in: .pathSeparator)
    }
    
    func appendingPath(_ component: String, isDirectory: Bool = false) -> String {
        var result = self
        if let last = result.unicodeScalars.last, CharacterSet.pathSeparator.contains(last) {
            result.unicodeScalars.removeLast()
        }
        result = result + "/" + component.trimmedPath
        if isDirectory && result.unicodeScalars.last != "/" {
            result += "/"
        }
        return result
    }
    
    var pathComponents: (dirName: String, fileName: String) {
        let scalars = unicodeScalars
        guard let separator = scalars.lastIndex(where: { $0 == "/" || $0 == "\\" }) else {
            return ("", self)
        }
        return (String(scalars[..<separator]), String(scalars[scalars.index(after: separator)...]))
    }
}

func asyncHandler(_ continuation: CheckedContinuation<Void, any Error>) -> @Sendable (_ error: (any Error)?) -> Void {
    { error in
        if let error = error {
            continuation.resume(throwing: error)
            return
        }
        continuation.resume(returning: ())
    }
}

func asyncHandler<T>(_ continuation: CheckedContinuation<T, any Error>)
    -> @Sendable (Result<T, any Error>) -> Void where T: Sendable
{
    { result in
        continuation.resume(with: result)
    }
}
