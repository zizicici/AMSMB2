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

extension Optional {
    func unwrap() throws -> Wrapped {
        guard let self = self else {
            throw POSIXError(.noData, description: "Invalid/Empty data.")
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
    init?(smb2StatSeconds seconds: UInt64, nanoseconds: UInt64) {
        guard seconds != SMB2Timestamp.missingStatSeconds || nanoseconds != 0 else { return nil }
        self.init(smb2Seconds: seconds, nanoseconds: nanoseconds)
    }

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

    // The native stat ABI exposes an unavailable FILETIME after conversion to time_t.
    static let missingStatSeconds: UInt64 = {
        var time = smb2_timeval()
        smb2_win_to_timeval(0, &time)
        return UInt64(truncatingIfNeeded: time.tv_sec)
    }()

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
        var ticks = UInt64((interval - integralSeconds) * 10_000_000)
        // Stat returns whole microseconds. Floating-point conversion can put its
        // Date just below the original microsecond, so writing it would lose one.
        let microseconds = ticks / 10
        func statDate(_ us: UInt64) -> Date {
            Date(smb2Seconds: UInt64(bitPattern: signedSeconds), nanoseconds: us * 1_000)
        }
        if statDate(microseconds + 1) == date, statDate(microseconds) != date {
            ticks = (microseconds + 1) * 10
        }
        fileTime = seconds * 10_000_000 + ticks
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
    mutating func append<T: FixedWidthInteger>(value: T) {
        var littleEndian = value.littleEndian
        Swift.withUnsafeBytes(of: &littleEndian) { append(contentsOf: $0) }
    }
}

extension DataProtocol {
    /// Copies contiguous regions in bulk, avoiding byte-by-byte iteration of segmented data.
    func contiguousSnapshot() -> Data {
        if let data = self as? Data { return data }
        var data = Data(capacity: count)
        for region in regions {
            region.withUnsafeBytes { bytes in
                guard let start = bytes.bindMemory(to: UInt8.self).baseAddress, !bytes.isEmpty else { return }
                data.append(start, count: bytes.count)
            }
        }
        return data
    }
}

extension CharacterSet {
    static let pathSeparator = CharacterSet(charactersIn: "/\\")
}

enum SMB2DownloadDestination {
    case collect((Data) -> Void)
    case file(URL)

    func copyContents(length: Int64, chunkSize: Int, read: (Int) throws -> Data,
                      progress: SMB2FileOperations.ReadProgressHandler) throws {
        var range = SMBTransferRange(end: length)
        let requireFullLength = if case .file = self { true } else { false }
        func next() throws -> Data? {
            try range.read(upTo: chunkSize, requireFullLength: requireFullLength, using: read)?.data
        }

        // Read before opening the destination so a source failure leaves it untouched.
        var chunk = try next()
        func copy(write: (Data) throws -> Void) throws -> Int64? {
            while let data = chunk {
                try write(data)
                if progress?(range.offset, length) == false, range.offset < length { return nil }
                chunk = try next()
            }
            return range.offset
        }

        switch self {
        case let .collect(append):
            _ = try copy(write: append)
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
            func fileInfo() throws -> stat {
                var info = stat()
                guard fstat(file.rawValue, &info) == 0 else {
                    throw POSIXError(Errno(rawValue: errno), description: nil)
                }
                return info
            }
            let type = try fileInfo().st_mode & S_IFMT
            let handle = FileHandle(fileDescriptor: file.rawValue, closeOnDealloc: false)
            let written = try copy { data in
                if type == S_IFIFO {
                    try handle.writeToFIFO(data)
                } else {
                    try handle.write(contentsOf: data)
                }
            }
            // Preserve links to this inode. A mounted SMB path can refer to our source.
            if let written, type == S_IFREG, try fileInfo().st_size > written {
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
        // Even a successful short write can generate SIGPIPE if the reader disappears.
        // Drain a newly pending signal before restoring the caller's original signal mask.
        defer {
            if sigismember(&pending, SIGPIPE) == 0 {
                var zero = timespec()
                while sigtimedwait(&pipeSignal, nil, &zero) == -1 && errno == EINTR {}
            }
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
