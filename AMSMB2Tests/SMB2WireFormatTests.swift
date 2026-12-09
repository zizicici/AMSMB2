//
//  SMB2WireFormatTests.swift
//  AMSMB2
//
//  Byte-level golden tests for the Swift-side wire encoders, verified
//  against [MS-SMB2]/[MS-FSCC] in the third full review round.
//
//  Distributed under MIT license.
//

import XCTest
@testable import AMSMB2
import SMB2

final class SMB2WireFormatTests: XCTestCase {
    func testCopyLimitsMustExplainWhyTheRequestWasTooLarge() {
        var reply = smb2_srv_copychunk_reply(chunks_written: 1, chunk_bytes_written: 64, total_bytes_written: 32)
        XCTAssertEqual(reply.fallbackCopyLength(chunkCount: 1, chunkLength: 128, totalLength: 128), 32)
        XCTAssertEqual(reply.fallbackCopyLength(chunkCount: 4, chunkLength: 16, totalLength: 64), 16)
        XCTAssertNil(reply.fallbackCopyLength(chunkCount: 1, chunkLength: 32, totalLength: 32))
        reply.chunks_written = 8
        XCTAssertEqual(reply.fallbackCopyLength(chunkCount: 4, chunkLength: 16, totalLength: 64), 16)
        reply.total_bytes_written = 128
        XCTAssertNil(reply.fallbackCopyLength(chunkCount: 4, chunkLength: 16, totalLength: 64))
        reply.chunks_written = 0
        XCTAssertNil(reply.fallbackCopyLength(chunkCount: 1, chunkLength: 128, totalLength: 128))
        reply.chunks_written = 1
        reply.chunk_bytes_written = 0
        XCTAssertNil(reply.fallbackCopyLength(chunkCount: 1, chunkLength: 128, totalLength: 128))
    }

    // MARK: symbolic link reparse buffer

    func testSymbolicLinkReparseEncoding() throws {
        for (target, substituteName, printName, isRelative) in [
            ("target/🍉.txt", #"target\🍉.txt"#, #"target\🍉.txt"#, true),
            ("C:/🍉", #"\??\C:\🍉"#, #"C:\🍉"#, false),
            ("//server/share/🍉", #"\??\UNC\server\share\🍉"#, #"\\server\share\🍉"#, false),
            ("/🍉", #"\??\\🍉"#, #"\🍉"#, false),
            (#"\\?\C:\🍉"#, #"\??\C:\🍉"#, #"\\?\C:\🍉"#, false),
            (#"\\.\C:\🍉"#, #"\??\C:\🍉"#, #"\\.\C:\🍉"#, false),
            ("é:🍉", "é:🍉", "é:🍉", true),
        ] {
            let blob = try Data(symbolicLinkReparseTarget: target)
            let substitute = try XCTUnwrap(substituteName.data(using: .utf16LittleEndian))
            let print = try XCTUnwrap(printName.data(using: .utf16LittleEndian))
            let substituteLength = UInt8(substitute.count)
            let header = Data([
                0x0C, 0x00, 0x00, 0xA0, UInt8(12 + substitute.count + print.count), 0, 0, 0,
                0, 0, substituteLength, 0, substituteLength, 0, UInt8(print.count), 0, isRelative ? 1 : 0, 0, 0, 0,
            ])
            XCTAssertEqual(blob, header + substitute + print)
            let decoded = try decodeLink(blob)
            XCTAssertEqual(decoded.substituteName, substituteName)
            XCTAssertEqual(decoded.printName, printName)
            XCTAssertEqual(decoded.isRelative, isRelative)
            XCTAssertEqual(try decodeLink(blob + Data(repeating: 0, count: 8)).substituteName, substituteName)
        }
    }

    func testSymbolicLinkTargetLimitIncludesTheAbsolutePrefix() throws {
        let target = "/" + String(repeating: "a", count: 16_377)
        XCTAssertEqual(try Data(symbolicLinkReparseTarget: target).count, 65_540)
        let client = try SMB2Client()
        XCTAssertThrowsError(try client.symlink("link", to: target + "a")) {
            XCTAssertEqual(($0 as? POSIXError)?.code, .EINVAL)
        }
    }

    private func decodeLink(_ data: Data) throws -> (substituteName: String, printName: String, isRelative: Bool) {
        let context = try XCTUnwrap(smb2_init_context())
        defer { smb2_destroy_context(context) }
        let memory = try XCTUnwrap(smb2_alloc_init(context, MemoryLayout<smb2_reparse_data_buffer>.size))
        defer { smb2_free_data(context, memory) }
        let reparse = memory.assumingMemoryBound(to: smb2_reparse_data_buffer.self)
        var data = data
        return try data.withUnsafeMutableBytes { buffer in
            var vector = smb2_iovec(buf: buffer.bindMemory(to: UInt8.self).baseAddress, len: buffer.count, free: nil)
            guard smb2_decode_reparse_data_buffer(context, memory, reparse, &vector) == 0 else {
                throw POSIXError(.EINVAL)
            }
            let link = reparse.pointee.symlink
            return (String(cString: try XCTUnwrap(link.subname)), String(cString: try XCTUnwrap(link.printname)),
                    link.flags & 1 != 0)
        }
    }

    // MARK: int64Range must not trap on whole-file range expressions

    func test_int64RangeHandlesMaxBounds() {
        XCTAssertEqual((0...Int64.max).int64Range, 0..<Int64.max)
        XCTAssertEqual((...Int64.max).int64Range, 0..<Int64.max)
        XCTAssertEqual((0...UInt64.max).int64Range, 0..<Int64.max)
        XCTAssertEqual((...UInt64.max).int64Range, 0..<Int64.max)
        XCTAssertEqual((Int64.max...Int64.max).int64Range?.lowerBound, Int64.max)
        XCTAssertEqual((10...20).int64Range, 10..<21)
        XCTAssertEqual((..<10).int64Range, 0..<10)
        XCTAssertEqual((5..<Int32.max).int64Range, 5..<Int64(Int32.max))
        XCTAssertEqual((100...).int64Range, 100..<Int64.max)
        XCTAssertEqual((0..<0).int64Range, 0..<0)
        // Narrow bounds whose successor is representable must NOT be
        // widened to "the whole file".
        XCTAssertEqual((0...UInt32.max).int64Range, 0..<4_294_967_296)
        XCTAssertEqual((0...Int8.max).int64Range, 0..<128)
        XCTAssertEqual((...UInt16.max).int64Range, 0..<65_536)
        // Negative lower bounds clamp to 0 (file offsets are non-negative),
        // which also keeps upper - lower from overflowing downstream.
        XCTAssertEqual((Int64(-5)..<10).int64Range, 0..<10)
        XCTAssertEqual((Int64.min...Int64(-1)).int64Range, 0..<0)
        XCTAssertEqual((Int8(-5)...).int64Range, 0..<Int64.max)
        // Negative upper bounds clamp to an empty range instead of leaking
        // a negative lower bound into seek.
        XCTAssertEqual((..<(Int64(-5))).int64Range, 0..<0)
        XCTAssertEqual((...(Int64(-5))).int64Range, 0..<0)
        XCTAssertEqual((Int64(-8)...Int64(-5)).int64Range, 0..<0)
    }

    func testCustomRangeDoesNotExpandToWholeFile() {
        struct Slice: RangeExpression {
            func contains(_ element: Int) -> Bool { (1..<3).contains(element) }
            func relative<C: Collection>(to collection: C) -> Range<Int> where C.Index == Int { 1..<3 }
        }
        XCTAssertNil(Slice().int64Range)
    }

    // MARK: timeout normalization

    func test_timeoutNormalization() {
        func norm(_ v: TimeInterval) -> TimeInterval {
            SMB2Manager.normalizedTimeout(v)
        }
        XCTAssertEqual(norm(.infinity), 0, "infinity disables")
        XCTAssertEqual(norm(.nan), 0)
        XCTAssertEqual(norm(-5), 0)
        XCTAssertEqual(norm(0), 0)
        XCTAssertEqual(norm(0.5), 1, "sub-second rounds up, not down to disabled")
        XCTAssertEqual(norm(1e12), TimeInterval(Int32.max))
        XCTAssertEqual(SMB2Client.clampedTimeout(0.5), 1)
        XCTAssertEqual(SMB2Client.clampedTimeout(.infinity), 0)
    }

    func test_timeoutDecodersNormalize() throws {
        // A negative timeout in a decoded payload used to reach libsmb2
        // verbatim and stamp every PDU with an already-expired deadline.
        let bad = #"{"url":"smb://h/s","timeout":-5}"#
        let decoded = try JSONDecoder().decode(SMB2Manager.self, from: Data(bad.utf8))
        XCTAssertEqual(decoded.timeout, 0)
    }

    // MARK: reparse names bounded by PathBuffer, not padding

    func test_reparseNameBoundUsesPathBufferLength() throws {
        // count=12 declares an empty PathBuffer; a name claiming 20 bytes
        // at offset 8 used to read straight into the padding.
        var blob = Data()
        blob.append(value: UInt32(SMB2_REPARSE_TAG_SYMLINK))
        blob.append(value: 12 as UInt16) // ReparseDataLength
        blob.append(value: 0 as UInt16)
        blob.append(value: 8 as UInt16) // substitute offset
        blob.append(value: 20 as UInt16) // substitute length
        blob.append(value: 0 as UInt16)
        blob.append(value: 0 as UInt16)
        blob.append(value: 0 as UInt32)
        blob.append(Data(repeating: 0x41, count: 40))
        XCTAssertThrowsError(try decodeLink(blob))

        // count=14: PathBuffer is exactly one UTF-16 code unit ("A\0");
        // a name of that length at offset 0 is legitimate.
        var ok = Data()
        ok.append(value: UInt32(SMB2_REPARSE_TAG_SYMLINK))
        ok.append(value: 14 as UInt16) // ReparseDataLength: 12 fields + 2
        ok.append(value: 0 as UInt16) // reserved
        ok.append(value: 0 as UInt16) // substitute offset
        ok.append(value: 2 as UInt16) // substitute length
        ok.append(value: 0 as UInt16) // print offset
        ok.append(value: 0 as UInt16) // print length
        ok.append(value: 0 as UInt32) // flags
        ok.append(Data([0x41, 0x00])) // PathBuffer
        ok.append(Data(repeating: 0, count: 38)) // padding past declared length
        let decoded = try decodeLink(ok)
        XCTAssertEqual(decoded.substituteName, "A")
    }

    // MARK: reparse decoders reject names that live in the padding

    func test_reparseDecodersRejectNamesOutsideDeclaredData() throws {
        // Declared data ends at offset 20 (count 12), but the substitute name
        // claims 20 bytes starting at 8: it would be read from the padding.
        var blob = Data()
        blob.append(value: UInt32(SMB2_REPARSE_TAG_SYMLINK))
        blob.append(value: 12 as UInt16) // ReparseDataLength
        blob.append(value: 0 as UInt16)
        blob.append(value: 8 as UInt16) // substitute offset
        blob.append(value: 20 as UInt16) // substitute length (overruns count)
        blob.append(value: 0 as UInt16)
        blob.append(value: 0 as UInt16)
        blob.append(value: 0 as UInt32)
        blob.append(Data(repeating: 0x41, count: 40)) // padding
        XCTAssertThrowsError(try decodeLink(blob))
    }

    // MARK: overallSize saturates instead of trapping

    func test_overallSizeSaturates() {
        let huge: Int64 = 5_000_000_000_000_000_000
        XCTAssertEqual(SMB2CopyDirectory.addBytes(huge, huge), .max)
    }
}
