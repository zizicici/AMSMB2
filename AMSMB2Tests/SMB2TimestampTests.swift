//
//  SMB2TimestampTests.swift
//  AMSMB2
//
//  Distributed under MIT license.
//

import XCTest

@testable import AMSMB2
import SMB2

final class SMB2TimestampTests: XCTestCase, @unchecked Sendable {
    func testConvertsUnixEpochAndFractionalSeconds() throws {
        let epoch = try SMB2Timestamp(Date(timeIntervalSince1970: 0))
        XCTAssertEqual(epoch.fileTime, 116_444_736_000_000_000)

        let fractional = try SMB2Timestamp(Date(timeIntervalSince1970: 1.25))
        XCTAssertEqual(fractional.fileTime, 116_444_736_012_500_000)
    }

    func testEncodesHistoricalDatesAndTheirFractionalSeconds() throws {
        let filetimeEpoch: TimeInterval = -11_644_473_600
        XCTAssertEqual(try SMB2Timestamp(Date(timeIntervalSince1970: filetimeEpoch + 0.125)).fileTime,
                       1_250_000)
        XCTAssertEqual(try SMB2Timestamp(Date(timeIntervalSince1970: -0.25)).fileTime,
                       116_444_735_997_500_000)
        let firstDate = Date(timeIntervalSince1970: filetimeEpoch.nextUp)
        XCTAssertEqual(try SMB2Timestamp(firstDate).fileTime, 19)
    }

    func testWritingAStatDatePreservesTheServersMicrosecond() throws {
        let seconds: [Int64] = [-315_619_200, 0, 978_307_200, 1_700_000_000, 2_208_988_800]
        for second in seconds where time_t(exactly: second) != nil {
            for microsecond: Int64 in [1, 11, 123_456, 999_999] {
                let date = Date(smb2Seconds: UInt64(bitPattern: second), nanoseconds: UInt64(microsecond) * 1_000)
                var actual = smb2_timeval()
                smb2_win_to_timeval(try SMB2Timestamp(date).fileTime, &actual)
                XCTAssertEqual(Int64(actual.tv_sec), second)
                XCTAssertEqual(Int64(actual.tv_usec), microsecond)
            }
        }
    }

    func testRejectsNoChangeSentinelOutOfRangeAndNonFiniteDates() {
        let invalidDates = [
            Date(timeIntervalSince1970: -11_644_473_600), // FILETIME zero means no change.
            Date(timeIntervalSince1970: -11_644_473_601),
            Date(timeIntervalSince1970: .nan),
            Date(timeIntervalSince1970: .infinity),
            Date(timeIntervalSince1970: -.infinity),
            Date(timeIntervalSince1970: Double(Int64.max)),
            Date(timeIntervalSince1970: .greatestFiniteMagnitude),
        ]

        for date in invalidDates {
            XCTAssertThrowsError(try SMB2Timestamp(date)) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EINVAL)
            }
        }
    }

    func testRejectsDatesBeyondFILETIMECapacity() throws {
        // libsmb2 encodes seconds × 10⁷ + 116444736000000000 into a uint64;
        // anything later than this bound would silently wrap on the wire.
        let maxSeconds = SMB2Timestamp.maxEncodableSeconds
        XCTAssertGreaterThan(maxSeconds, 1_800_000_000_000)

        let boundary = try SMB2Timestamp(Date(timeIntervalSince1970: Double(maxSeconds)))
        XCTAssertEqual(boundary.fileTime, 116_444_736_000_000_000 + maxSeconds * 10_000_000)

        XCTAssertThrowsError(try SMB2Timestamp(Date(timeIntervalSince1970: Double(maxSeconds + 1)))) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EINVAL)
        }
    }

    @MainActor
    func testCallbackSetAttributesRejectsEveryUnrepresentableDateKey() {
        let manager = makeManager()
        let keys: [URLResourceKey] = [
            .creationDateKey,
            .contentAccessDateKey,
            .contentModificationDateKey,
            .attributeModificationDateKey,
        ]

        for key in keys {
            let completion = expectation(description: key.rawValue)
            manager.setAttributes(
                attributes: [key: Date(timeIntervalSince1970: -11_644_473_600)],
                ofItemAtPath: "/unused"
            ) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EINVAL)
                completion.fulfill()
            }
        }

        waitForExpectations(timeout: 1)
    }

    func testAsyncSetAttributesThrowsInsteadOfTrapping() async {
        let manager = makeManager()

        do {
            try await manager.setAttributes(
                attributes: [.contentModificationDateKey: Date(timeIntervalSince1970: -11_644_473_601)],
                ofItemAtPath: "/unused"
            )
            XCTFail("Expected an invalid-argument error")
        } catch {
            XCTAssertEqual((error as? POSIXError)?.code, .EINVAL)
        }
    }

    private func makeManager() -> SMB2Manager {
        SMB2Manager(url: URL(string: "smb://localhost")!, credential: nil)!
    }
}

extension SMB2ManagerTests {
    func testHistoricalModificationDateRoundTrip() async throws {
        let manager = try XCTUnwrap(SMB2Manager(url: server, credential: credential))
        try await manager.connectShare(name: share, encrypted: encrypted)
        let path = "historical-date-\(UUID().uuidString).dat"
        try await manager.write(data: Data(), toPath: path, progress: nil)
        addTeardownBlock { try? await manager.removeFile(atPath: path) }

        let date = Date(timeIntervalSince1970: -315_619_199.875) // 1960-01-01 00:00:00.125 UTC
        try await manager.setAttributes(attributes: [.contentModificationDateKey: date], ofItemAtPath: path)
        let attributes = try await manager.attributesOfItem(atPath: path)
        XCTAssertEqual(attributes.contentModificationDate, date)
    }
}

extension SMB2TimestampTests {
    func testMissingStatDatesAreOmittedWhileUnixEpochCanBeRestored() throws {
        var missing = smb2_timeval()
        smb2_win_to_timeval(0, &missing)
        var st = smb2_stat_64()
        st.smb2_btime = UInt64(truncatingIfNeeded: missing.tv_sec)
        st.smb2_atime = st.smb2_btime
        st.smb2_ctime = st.smb2_btime
        st.smb2_mtime = st.smb2_btime
        var values: [URLResourceKey: any Sendable] = [:]
        st.populateResourceValue(&values)
        for key: URLResourceKey in [.creationDateKey, .contentAccessDateKey, .attributeModificationDateKey,
                                    .contentModificationDateKey] {
            XCTAssertNil(values[key])
        }
        st.smb2_mtime = 0
        st.populateResourceValue(&values)
        let epoch = try XCTUnwrap(values.contentModificationDate)
        XCTAssertEqual(epoch, Date(timeIntervalSince1970: 0))
        XCTAssertEqual(try SMB2Timestamp(epoch).fileTime, 116_444_736_000_000_000)
    }

    func testResourceDatesAccept64BitUnixSeconds() throws {
        var st = smb2_stat_64()
        st.smb2_btime = UInt64(bitPattern: -2_208_988_800) // 1900-01-01
        st.smb2_mtime = 2_208_988_800 // 2040-01-01
        st.smb2_mtime_nsec = 125_000_000
        st.smb2_atime = 978_307_200 // 2001-01-01
        st.smb2_atime_nsec = 500

        var values: [URLResourceKey: any Sendable] = [:]
        st.populateResourceValue(&values)
        XCTAssertEqual(try XCTUnwrap(values[.creationDateKey] as? Date).timeIntervalSince1970, -2_208_988_800)
        XCTAssertEqual(try XCTUnwrap(values[.contentModificationDateKey] as? Date).timeIntervalSince1970,
                       2_208_988_800.125)
        XCTAssertEqual(try XCTUnwrap(values[.contentAccessDateKey] as? Date).timeIntervalSince1970, 978_307_200.000_000_5)
    }

    func testPre1970StatTimestampsDecodeWithoutTrapping() {
        var st = smb2_stat_64()
        // libsmb2 decodes pre-1970 FILETIMEs into negative seconds stored in
        // uint64 fields (e.g. Windows FILETIME 0 → 1601); Int() on those traps.
        st.smb2_mtime = UInt64(bitPattern: -315_619_200) // 1960-01-01 UTC
        st.smb2_mtime_nsec = 0
        st.smb2_btime = UInt64(bitPattern: -1_420_156_800) // 1925-01-01 UTC
        st.smb2_atime = st.smb2_mtime
        st.smb2_ctime = st.smb2_mtime

        var dic: [URLResourceKey: any Sendable] = [:]
        st.populateResourceValue(&dic)

        let mtime = dic[.contentModificationDateKey] as? Date
        XCTAssertEqual(mtime?.timeIntervalSince1970 ?? 0, -315_619_200, accuracy: 1)
        let btime = dic[.creationDateKey] as? Date
        XCTAssertEqual(btime?.timeIntervalSince1970 ?? 0, -1_420_156_800, accuracy: 1)
    }
}
