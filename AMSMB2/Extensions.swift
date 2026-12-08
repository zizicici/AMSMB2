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

extension Array where Element == [URLResourceKey: any Sendable] {
    func sortedByPath(_ comparison: ComparisonResult) -> [[URLResourceKey: any Sendable]] {
        sorted {
            guard let firstPath = $0.path, let secPath = $1.path else {
                return false
            }
            return firstPath.localizedStandardCompare(secPath) == comparison
        }
    }

    var overallSize: Int64 {
        reduce(0) { result, value -> Int64 in
            guard value.isRegularFile else { return result }
            // Saturate instead of trapping: two fabricated >4EiB sizes from
            // a malicious listing would otherwise crash the caller.
            let (sum, overflow) = result.addingReportingOverflow(value.fileSize ?? 0)
            return overflow ? Int64.max : sum
        }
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
        guard interval.isFinite, interval >= 0 else {
            throw Self.invalidDateError
        }

        let integralSeconds = interval.rounded(.down)
        guard let signedSeconds = Int64(exactly: integralSeconds) else {
            throw Self.invalidDateError
        }

        let fractionalSeconds = interval - integralSeconds
        let scaledNanoseconds = (fractionalSeconds * Double(NSEC_PER_SEC)).rounded(.towardZero)
        guard let nanoseconds = UInt64(exactly: scaledNanoseconds),
              nanoseconds < UInt64(NSEC_PER_SEC) else {
            throw Self.invalidDateError
        }
        guard UInt64(signedSeconds) <= Self.maxEncodableSeconds else {
            throw Self.invalidDateError
        }

        fileTime = 116_444_736_000_000_000 + UInt64(signedSeconds) * 10_000_000 + nanoseconds / 100
    }

    private static var invalidDateError: POSIXError {
        POSIXError(
            .invalidArgument,
            description: "Date cannot be represented by libsmb2's unsigned timestamp fields."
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

    init(value uuid: UUID) {
        self.init([
            uuid.uuid.3, uuid.uuid.2, uuid.uuid.1, uuid.uuid.0,
            uuid.uuid.5, uuid.uuid.4, uuid.uuid.7, uuid.uuid.6,
            uuid.uuid.8, uuid.uuid.9, uuid.uuid.10, uuid.uuid.11,
            uuid.uuid.12, uuid.uuid.13, uuid.uuid.14, uuid.uuid.15,
        ])
    }

    mutating func append(value uuid: UUID) {
        append(Data(value: uuid))
    }

    func scanValue<T: FixedWidthInteger>(offset: Int, as _: T.Type) -> T? {
        guard count >= offset + MemoryLayout<T>.size else { return nil }
        return T(littleEndian: withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: T.self) })
    }
}

extension CharacterSet {
    static let pathSeparator = CharacterSet(charactersIn: "/\\")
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
