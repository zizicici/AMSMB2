//
//  SMB2FileStatTests.swift
//  AMSMB2
//
//  Distributed under MIT license.
//

import XCTest
import SMB2
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
@testable import AMSMB2

final class SMB2FileStatTests: XCTestCase {
    func testFileCopyUsesTheDataOnlyHandleBeforeCreatingTheDestination() throws {
        try withPeer(serve: { fd in
            let peer = RemovalPeer(fd: fd)
            try peer.open("source", handle: 1, access: .readData, share: [.read, .write], reparsePoint: false)
            let key = try receivePacket(fd)
            XCTAssertEqual(key.integer(at: 12, as: UInt16.self), UInt16(SMB2_IOCTL.rawValue))
            XCTAssertEqual(key[72..<88], Data(repeating: 1, count: 16))
            try sendPacket(fd, queryResponse(for: key, status: UInt32(SMB2_STATUS_ACCESS_DENIED), output: Data()))
            try peer.close(handles: [1])
        }) { client in
            XCTAssertThrowsError(try SMB2CopyDirectory.copy(client: client, fromPath: "source", toPath: "copy",
                                                            recursive: false, progress: { nil }, serverSide: true)) {
                XCTAssertEqual(($0 as? POSIXError)?.code, .EACCES)
            }
        }
    }

    func testBatchedCopyUsesTheSameOffsetAfterARejectedLimit() throws {
        try withCopyPeer(size: 1_048_577, serve: { peer in
            try peer.copyChunks(offset: 0, lengths: [1_048_576, 1], status: UInt32(SMB2_STATUS_INVALID_PARAMETER),
                                reply: [1, 524_288, 524_288])
            try peer.copyChunks(offset: 0, lengths: [524_288], reply: [1, 0, 524_288])
            try peer.copyChunks(offset: 524_288, lengths: [524_288], reply: [1, 0, 524_288])
            try peer.copyChunks(offset: 1_048_576, lengths: [1], reply: [1, 0, 1])
        })
    }

    func testBatchedCopyDoesNotRetryAPartialSuccess() throws {
        try withCopyPeer(size: 1_048_577, serve: { peer in
            try peer.copyChunks(offset: 0, lengths: [1_048_576, 1], reply: [1, 0, 1_048_576])
        }, expectedError: .EIO)
    }

    func testBatchedCopyDoesNotTreatOtherErrorsAsLimits() throws {
        try withCopyPeer(size: 1_048_577, serve: { peer in
            try peer.copyChunks(offset: 0, lengths: [1_048_576, 1], status: UInt32(SMB2_STATUS_ACCESS_DENIED),
                                reply: [1, 65_536, 65_536])
        }, expectedError: .EACCES)
    }

    func testServerSideCopyWithProgressStopsAtTheFirstChunk() throws {
        try withCopyPeer(size: 65_537, serve: { peer in
            try peer.copyChunks(offset: 0, lengths: [65_536], reply: [1, 0, 65_536])
        }, progress: { copied, total in
            XCTAssertEqual(copied, 65_536)
            XCTAssertEqual(total, 65_537)
            return false
        })
    }

    func testEmptyServerSideCopyCreatesTheDestinationWithoutCopyChunks() throws {
        try withCopyPeer(size: 0, serve: { _ in })
    }

    private func withCopyPeer(size: UInt64, serve: @escaping @Sendable (RemovalPeer) throws -> Void,
                              progress: SMB2FileOperations.ReadProgressHandler = nil,
                              expectedError: POSIXErrorCode? = nil) throws {
        try withPeer(serve: { fd in
            let peer = RemovalPeer(fd: fd)
            try peer.open("source", handle: 1, access: .readData, share: [.read, .write],
                          reparsePoint: false, endOfFile: size)
            try peer.resumeKey()
            try peer.open("copy", handle: 2, access: .writeData, share: [.read, .write], reparsePoint: false)
            try serve(peer)
            try peer.close(handles: [1, 2])
        }) { client in
            func copy() throws {
                try SMB2CopyDirectory.copy(client: client, fromPath: "source", toPath: "copy",
                                           recursive: false, progress: { progress }, serverSide: true)
            }
            if let expectedError {
                XCTAssertThrowsError(try copy()) { XCTAssertEqual(($0 as? POSIXError)?.code, expectedError) }
            } else {
                try copy()
            }
        }
    }

    func testRenameOpensTheLinkItselfAndReportsAnUnconfirmedClose() throws {
        try withPeer(serve: { fd in
            try RemovalPeer(fd: fd).open("source/link", handle: 1, access: .delete, share: [.read, .write, .delete])
            let set = try receivePacket(fd)
            XCTAssertEqual(set.integer(at: 12, as: UInt16.self), UInt16(SMB2_SET_INFO.rawValue))
            XCTAssertEqual(set[67], UInt8(SMB2_FILE_RENAME_INFORMATION))
            XCTAssertEqual(set[80..<96], Data(repeating: 1, count: 16))
            let start = Int(set.integer(at: 72, as: UInt16.self))
            XCTAssertEqual(set[start], 0) // Existing destination names must be preserved.
            XCTAssertEqual(set.integer(at: start + 8, as: UInt64.self), 0)
            let length = Int(set.integer(at: start + 16, as: UInt32.self))
            let name = try XCTUnwrap("moved\\link-🍉".data(using: .utf16LittleEndian))
            XCTAssertEqual(set.subdata(in: (start + 20)..<(start + 20 + length)), name)
            try sendPacket(fd, responseHeader(for: set) + Data([2, 0]))
            let close = try receivePacket(fd)
            XCTAssertEqual(close.integer(at: 12, as: UInt16.self), UInt16(SMB2_CLOSE.rawValue))
            XCTAssertEqual(close[72..<88], Data(repeating: 1, count: 16))
            try sendPacket(fd, queryResponse(for: close, status: UInt32(SMB2_STATUS_ACCESS_DENIED), output: Data()))
        }) { client in
            XCTAssertThrowsError(try client.rename("/source/link", to: "/moved/link-🍉")) {
                XCTAssertEqual(($0 as? POSIXError)?.code, .EACCES)
            }
        }
    }

    func testOnlyAnInitialDirectoryQueryTreatsNoSuchFileAsEmpty() throws {
        for sendEntry in [false, true] {
            try withPeer(serve: { fd in
                let peer = RemovalPeer(fd: fd)
                try peer.open("dir", handle: 1, access: .listDirectory, share: [.read, .write], reparsePoint: false)
                if sendEntry {
                    let query = try receivePacket(fd)
                    XCTAssertEqual(query.integer(at: 12, as: UInt16.self), UInt16(SMB2_QUERY_DIRECTORY.rawValue))
                    var entry = Data(repeating: 0, count: 80)
                    entry.put(UInt32(2), at: 60)
                    entry.append(contentsOf: [120, 0]) // UTF-16LE "x"
                    try sendPacket(fd, queryResponse(for: query, output: entry))
                }
                let query = try receivePacket(fd)
                XCTAssertEqual(query.integer(at: 12, as: UInt16.self), UInt16(SMB2_QUERY_DIRECTORY.rawValue))
                try sendPacket(fd, queryResponse(for: query, status: UInt32(SMB2_STATUS_NO_SUCH_FILE), output: Data()))
                try peer.close(handles: [1])
            }) { client in
                if sendEntry {
                    XCTAssertThrowsError(try SMB2Directory.read("dir", on: client)) {
                        XCTAssertEqual(($0 as? POSIXError)?.code, .ENOENT)
                    }
                } else {
                    XCTAssertTrue(try SMB2Directory.read("dir", on: client).isEmpty)
                }
            }
        }
        // The same status from CREATE means that the requested directory does not exist.
        try withPeer(serve: { fd in
            let open = try receivePacket(fd)
            XCTAssertEqual(open.integer(at: 12, as: UInt16.self), UInt16(SMB2_CREATE.rawValue))
            try sendPacket(fd, queryResponse(for: open, status: UInt32(SMB2_STATUS_NO_SUCH_FILE), output: Data()))
        }) { client in
            XCTAssertThrowsError(try SMB2Directory.read("missing", on: client)) {
                XCTAssertEqual(($0 as? POSIXError)?.code, .ENOENT)
            }
        }
    }

    func testDirectoryBudgetCountsChildrenAndBoundsDotRecords() throws {
        let cases: [(names: [String], limit: Int, endOfListing: Bool, fits: Bool)] = [
            ([".", ".."], 0, true, true),
            ([".", "..", "child"], 1, true, true),
            (["one", "two"], 1, true, false),
            ([".", "..", "."], 0, false, false),
        ]
        for (names, limit, endOfListing, fits) in cases {
            try withPeer(serve: { fd in
                let peer = RemovalPeer(fd: fd)
                try peer.open("dir", handle: 1, access: .listDirectory, share: [.read, .write], reparsePoint: false)
                // A server may return dot entries and children in separate pages.
                for name in names {
                    let query = try receivePacket(fd)
                    XCTAssertEqual(query.integer(at: 12, as: UInt16.self), UInt16(SMB2_QUERY_DIRECTORY.rawValue))
                    let encodedName = try XCTUnwrap(name.data(using: .utf16LittleEndian))
                    var entry = Data(repeating: 0, count: 80)
                    entry.put(UInt32(encodedName.count), at: 60)
                    entry.append(encodedName)
                    try sendPacket(fd, queryResponse(for: query, output: entry))
                }
                if endOfListing {
                    let query = try receivePacket(fd)
                    XCTAssertEqual(query.integer(at: 12, as: UInt16.self), UInt16(SMB2_QUERY_DIRECTORY.rawValue))
                    try sendPacket(fd, queryResponse(for: query, status: UInt32(SMB2_STATUS_NO_MORE_FILES), output: Data()))
                }
                try peer.close(handles: [1])
            }) { client in
                if fits {
                    let entries = try SMB2Directory.read("dir", on: client, maxEntries: limit)
                    XCTAssertEqual(entries.map(\.name), Array(names.reversed()))
                } else {
                    XCTAssertThrowsError(try SMB2Directory.read("dir", on: client, maxEntries: limit)) {
                        XCTAssertEqual(($0 as? POSIXError)?.code, .EFBIG)
                    }
                }
            }
        }
    }

    func testDirectoryMetadataOmitsUnknownFileIdentifiersAndLinkCounts() {
        var stat = smb2_stat_64()
        let values = stat.resourceValues(name: "item", path: "item")
        XCTAssertNil(values[.documentIdentifierKey])
        XCTAssertNil(values[.linkCountKey])
        stat.smb2_ino = 42
        let identified = stat.resourceValues(name: "item", path: "item")
        XCTAssertEqual(identified[.documentIdentifierKey] as? NSNumber, 42)
    }

    func testRemovalIdentityDetectsAChangedBirthTimeWithAReusedOrMissingFileNumber() {
        var listed = smb2_stat_64()
        listed.smb2_type = UInt32(SMB2_TYPE_FILE)
        listed.smb2_btime = 1_700_000_000
        listed.smb2_btime_nsec = 123_000_000
        for inode: UInt64 in [42, 0] {
            listed.smb2_ino = inode
            let identity = SMB2RemovalPlan.Identity(listed)
            XCTAssertEqual(identity.canReopen, inode != 0)
            var current = listed
            current.smb2_ino = 42
            XCTAssertNoThrow(try identity.verify(current))
            current.smb2_btime_nsec += 1_000
            XCTAssertThrowsError(try identity.verify(current)) { XCTAssertEqual(($0 as NSError).code, Int(ESTALE)) }
        }
        listed.smb2_ino = 42
        listed.smb2_btime_nsec = 0
        XCTAssertFalse(SMB2RemovalPlan.Identity(listed).canReopen)
    }

    func testRemovalRejectsSameNameReplacementWhenFstatSuppliesTheMissingInode() throws {
        // A whole-second birth time requires an anchor. Subsecond precision allows
        // the initial handle to close without an anchor. The replacement has the
        // same name, type and birth time in both cases; only its inode differs.
        for fractionalTicks: UInt64 in [0, 1_250_000] {
            let birth = UInt64(133_444_736_000_000_000) + fractionalTicks
            try withRemovalPeer(preflight: { peer in
                try peer.preflightChild(inode: 41, birth: birth)
                if fractionalTicks == 0 {
                    try peer.open("tree/child", handle: 3, access: .fileReadAttributes, share: [.read, .write, .delete])
                    try peer.stat(handle: 3, inode: 41, birth: birth)
                }
                try peer.close(handles: [2])
            }, replay: { peer in
                try peer.open("tree/child", handle: 4, access: [.fileReadAttributes, .delete], share: [.read, .write, .delete])
                try peer.stat(handle: 4, inode: 42, birth: birth)
                // Rejection may only close handles. It must never set delete disposition.
                try peer.close(handles: fractionalTicks == 0 ? [1, 3, 4] : [1, 4])
            }) { plan in
                XCTAssertThrowsError(try plan.remove()) { XCTAssertEqual(($0 as? POSIXError)?.code, .ESTALE) }
            }
        }
    }

    func testRemovalUsesTheOriginalHandleWhenFstatAlsoOmitsTheInode() throws {
        try withRemovalPeer(preflight: { peer in
            try peer.preflightChild(inode: 0, birth: 133_444_736_000_000_000)
        }, replay: { peer in
            // No CLOSE or name lookup is allowed between that first OPEN and deletion.
            try peer.deleteAndClose(handle: 2)
            try peer.deleteAndClose(handle: 1)
        }) { plan in
            try plan.remove()
        }
    }

    func testFileInfoPreservesMetadataAndPre1970Timestamps() throws {
        let attributes = UInt32(SMB2_FILE_ATTRIBUTE_ARCHIVE)
        try withStatPeer(replies: [tagReply(), .all(attributes: attributes)]) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .file)
            XCTAssertEqual(stat.smb2_attributes, attributes)
            XCTAssertEqual(stat.smb2_size, 5_000_000_000)
            XCTAssertEqual(stat.smb2_nlink, 3)
            XCTAssertEqual(stat.smb2_ino, 42)

            let values = stat.resourceValues(name: "item", path: "item")
            let expected: [(URLResourceKey, TimeInterval)] = [
                (.contentAccessDateKey, -0.875),
                (.contentModificationDateKey, -315_619_199.75),
                (.attributeModificationDateKey, 12.5),
                (.creationDateKey, -1_420_156_799.25),
            ]
            for (key, seconds) in expected {
                XCTAssertEqual((values[key] as? Date)?.timeIntervalSince1970 ?? .nan, seconds, accuracy: 0.000_001)
            }
        }
    }

    func testNonReparseFilesIgnoreTagsAndKeepDirectoryType() throws {
        try withStatPeer(replies: [tagReply(), .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_DIRECTORY))]) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .directory)
            XCTAssertEqual(stat.smb2_reparse_tag, 0)
        }
    }

    func testReparsePointsPreserveLinkAndSpecialFileTypes() throws {
        let attributes = UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT)
        let cases: [(UInt32, UInt32, URLFileResourceType)] = [
            (UInt32(SMB2_REPARSE_TAG_SYMLINK), UInt32(SMB2_TYPE_LINK), .symbolicLink),
            (UInt32(SMB2_REPARSE_TAG_MOUNT_POINT), UInt32(SMB2_TYPE_LINK), .symbolicLink),
            (UInt32(SMB2_REPARSE_TAG_LX_SYMLINK), UInt32(SMB2_TYPE_LINK), .symbolicLink),
            (UInt32(SMB2_REPARSE_TAG_LX_FIFO), UInt32(SMB2_TYPE_FIFO), .namedPipe),
            (UInt32(SMB2_REPARSE_TAG_LX_CHR), UInt32(SMB2_TYPE_CHARDEV), .characterSpecial),
            (UInt32(SMB2_REPARSE_TAG_LX_BLK), UInt32(SMB2_TYPE_BLOCKDEV), .blockSpecial),
            (UInt32(SMB2_REPARSE_TAG_AF_UNIX), UInt32(SMB2_TYPE_SOCKET), .socket),
            (0xA000_FFFE, UInt32(SMB2_TYPE_LINK), .symbolicLink), // Unknown name-surrogate tag.
            (0x8000_FFFE, UInt32(SMB2_TYPE_FILE), .regular), // Unknown ordinary reparse tag.
        ]
        for (tag, type, resourceType) in cases {
            try withStatPeer(replies: [tagReply(tag), .all(attributes: attributes)]) { file in
                let stat = try file.fstat()
                XCTAssertEqual(stat.smb2_type, type, "Reparse tag: \(String(tag, radix: 16))")
                XCTAssertEqual(stat.smb2_reparse_tag, tag)
                let values = stat.resourceValues(name: "item", path: "item")
                XCTAssertEqual(values.fileResourceType, resourceType)
            }
        }
        let directory = attributes | UInt32(SMB2_FILE_ATTRIBUTE_DIRECTORY)
        try withStatPeer(replies: [tagReply(0x8000_FFFE), .all(attributes: directory)]) { file in
            XCTAssertEqual(try file.fstat().resourceType, .directory)
        }
    }

    func testFstatCompoundClassifiesInOrder() throws {
        try withStatPeer(replies: [tagReply(), .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT))]) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .link)
            XCTAssertEqual(stat.smb2_reparse_tag, UInt32(SMB2_REPARSE_TAG_SYMLINK))
            XCTAssertEqual(stat.smb2_size, 5_000_000_000)
            XCTAssertEqual(stat.smb2_ino, 42)
        }
    }

    func testFstatCompoundAppliesLateTagWhenInfoRepliesFirst() throws {
        // The fstat compound is unrelated, so the server may reorder the
        // replies: the info reply first, the attribute tag late. The tag
        // must still be applied at completion.
        try withStatPeer(
            replies: [tagReply(), .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT))],
            reverseReplyOrder: true
        ) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .link)
            XCTAssertEqual(stat.smb2_reparse_tag, UInt32(SMB2_REPARSE_TAG_SYMLINK))
        }
    }

    func testFstatFallsBackWhenTagQueryIsUnsupported() throws {
        try withStatPeer(replies: [
            StatReply(infoClass: UInt8(SMB2_FILE_ATTRIBUTE_TAG_INFORMATION),
                      status: UInt32(SMB2_STATUS_INVALID_INFO_CLASS)),
            .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT)),
        ]) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .link)
            XCTAssertEqual(stat.smb2_reparse_tag, 0)
            XCTAssertEqual(stat.smb2_size, 5_000_000_000)
        }
    }

    func testFstatRegularFileIgnoresTag() throws {
        try withStatPeer(replies: [
            tagReply(),
            .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_ARCHIVE)),
        ]) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .file)
            XCTAssertEqual(stat.smb2_reparse_tag, 0)
        }
    }

    func testFstatRejectsEOFInRequiredQuery() throws {
        try withStatPeer(replies: [
            tagReply(),
            StatReply(infoClass: UInt8(SMB2_FILE_ALL_INFORMATION), status: UInt32(SMB2_STATUS_END_OF_FILE)),
        ]) { file in
            XCTAssertThrowsError(try file.fstat()) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EIO)
            }
        }
    }

    func testStatPreservesShareErrorWhenPeerClosesAfterReply() throws {
        try withPeer(serve: { fd in
            var request = try receivePacket(fd)
            var response = Data()
            while true {
                let next = Int(request.integer(at: 20, as: UInt32.self))
                var failure = queryResponse(for: request, status: UInt32(SMB2_STATUS_BAD_NETWORK_NAME), output: Data())
                if next != 0 { failure.put(UInt32(failure.count), at: 20) }
                response.append(failure)
                guard next != 0 else { break }
                request = Data(request.dropFirst(next))
            }
            try sendPacket(fd, response)
            // Returning closes the socket immediately after the compound reply.
        }) { client in
            XCTAssertThrowsError(try client.stat("photo.jpg")) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ENOENT)
                // Darwin preserves POSIXError's userInfo. Corelibs Foundation exposes only the errno.
                #if canImport(Darwin)
                XCTAssertTrue(error.localizedDescription.contains("STATUS_BAD_NETWORK_NAME"), error.localizedDescription)
                #endif
            }
        }
    }

    func testFstatRejectsEmptyFileInfoReply() throws {
        try withStatPeer(replies: [
            tagReply(),
            StatReply(infoClass: UInt8(SMB2_FILE_ALL_INFORMATION)),
        ]) { file in
            XCTAssertThrowsError(try file.fstat()) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EIO)
            }
        }
    }

    func testFstatTagTimeoutFallsBack() throws {
        // The tag query is optional in the compound: when it never gets a
        // reply, its PDU timeout completes it and fstat still succeeds with
        // the tag-less fallback (the connection is torn down by the timeout).
        try withStatPeer(
            replies: [nil, .all(attributes: UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT))],
            expectsClose: false
        ) { file in
            let stat = try file.fstat()
            XCTAssertEqual(stat.resourceType, .link)
            XCTAssertEqual(stat.smb2_reparse_tag, 0)
        }
    }

    private func tagReply(_ reparseTag: UInt32 = UInt32(SMB2_REPARSE_TAG_SYMLINK)) -> StatReply {
        var tag = Data(repeating: 0, count: 8)
        tag.put(UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT), at: 0)
        tag.put(reparseTag, at: 4)
        return StatReply(infoClass: UInt8(SMB2_FILE_ATTRIBUTE_TAG_INFORMATION), output: tag)
    }

    /// Speaks the fstat compound: one chained request packet carrying the
    /// attribute-tag and all-info queries, answered per member (optionally in
    /// reverse order), then a CLOSE unless the caller expects the teardown
    /// path. `replies` are in chain order; nil never answers that member.
    private func withStatPeer(
        replies: [StatReply?],
        reverseReplyOrder: Bool = false,
        expectsClose: Bool = true,
        check: (SMB2FileHandle) throws -> Void
    ) throws {
        try withPeer(serve: { peerFD in
            let members = try StatReply.requests(on: peerFD)
            var order = [Int](replies.indices)
            if reverseReplyOrder { order.reverse() }
            for index in order {
                guard let reply = replies[index] else { continue }
                try sendPacket(peerFD, reply.packet(for: members[index]))
            }
            if expectsClose {
                let request = try receivePacket(peerFD)
                XCTAssertEqual(request.integer(at: 12, as: UInt16.self), UInt16(SMB2_CLOSE.rawValue))
                var body = Data(repeating: 0, count: 60)
                body.put(UInt16(60), at: 0)
                try sendPacket(peerFD, responseHeader(for: request) + body)
            } else {
                var byte: UInt8 = 0
                XCTAssertEqual(recv(peerFD, &byte, 1, 0), 0, "client must tear the connection down")
            }
        }) { client in
            let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
            defer { try? file.close() }
            try check(file)
        }
    }

    private func withRemovalPeer(preflight: @escaping @Sendable (RemovalPeer) throws -> Void,
                                 replay: @escaping @Sendable (RemovalPeer) throws -> Void,
                                 check: (SMB2RemovalPlan) throws -> Void) throws {
        let startReplay = DispatchSemaphore(value: 0)
        try withPeer(serve: { fd in
            let peer = RemovalPeer(fd: fd)
            try preflight(peer)
            guard startReplay.wait(timeout: .now() + 5) == .success else { throw POSIXError(.ETIMEDOUT) }
            try replay(peer)
        }) { client in
            let plan = try SMB2RemovalPlan("tree", on: client)
            startReplay.signal()
            try check(plan)
        }
    }

    private func withPeer(serve: @escaping @Sendable (Int32) throws -> Void,
                          check: (SMB2Client) throws -> Void) throws {
        var sockets: [Int32] = [-1, -1]
#if canImport(Darwin)
        let socketType = SOCK_STREAM
#else
        let socketType = Int32(SOCK_STREAM.rawValue)
#endif
        XCTAssertEqual(socketpair(AF_UNIX, socketType, 0, &sockets), 0)
        guard sockets[0] >= 0 else { throw POSIXError(.EIO) }
        XCTAssertEqual(fcntl(sockets[0], F_SETFL, O_NONBLOCK), 0)
        let peerFD = sockets[1]
        var deadline = timeval(tv_sec: 8, tv_usec: 0)
        _ = setsockopt(peerFD, SOL_SOCKET, SO_RCVTIMEO, &deadline, socklen_t(MemoryLayout<timeval>.size))
#if canImport(Darwin)
        var noSignal: Int32 = 1
        _ = setsockopt(peerFD, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
#endif
        let finished = expectation(description: "SMB test peer completed")
        DispatchQueue.global().async {
            defer {
                _ = close(peerFD)
                finished.fulfill()
            }
            do {
                try serve(peerFD)
            } catch {
                XCTFail("SMB test peer failed: \(error)")
            }
        }

        let client = try SMB2Client()
        try client.withThreadSafeContext { context in
            context.pointee.fd = sockets[0]
            context.pointee.credits = 32
            context.pointee.dialect = UInt16(SMB2_VERSION_0302.rawValue)
            context.pointee.max_transact_size = 65_536
        }
        client.timeout = 2
        defer {
            client.destroyContext()
            wait(for: [finished], timeout: 8)
        }
        try check(client)
    }
}

private struct StatReply: Sendable {
    let infoClass: UInt8
    var status: UInt32 = 0
    var output = Data()

    static func requests(on fd: Int32) throws -> [Data] {
        let packet = try receivePacket(fd)
        let split = Int(packet.integer(at: 20, as: UInt32.self))
        guard split >= 104, packet.count >= split + 104 else { throw POSIXError(.EIO) }
        let members = [Data(packet.prefix(split)), Data(packet.dropFirst(split))]
        for request in members {
            XCTAssertEqual(request.integer(at: 12, as: UInt16.self), UInt16(SMB2_QUERY_INFO.rawValue))
        }
        XCTAssertEqual(members[1].integer(at: 20, as: UInt32.self), 0)
        XCTAssertEqual(members[0][67], UInt8(SMB2_FILE_ATTRIBUTE_TAG_INFORMATION))
        XCTAssertEqual(members[1][67], UInt8(SMB2_FILE_ALL_INFORMATION))
        return members
    }

    static func all(attributes: UInt32) -> Self {
        var output = Data(repeating: 0, count: 100)
        let times = [
            smb2_timeval(tv_sec: -1_420_156_800, tv_usec: 750_000), // creation
            smb2_timeval(tv_sec: -1, tv_usec: 125_000),             // access
            smb2_timeval(tv_sec: -315_619_200, tv_usec: 250_000),   // write
            smb2_timeval(tv_sec: 12, tv_usec: 500_000),             // change
        ]
        for (index, var time) in times.enumerated() {
            output.put(smb2_timeval_to_win(&time), at: index * 8)
        }
        output.put(attributes, at: 32)
        output.put(UInt64(5_000_000_000), at: 48)
        output.put(UInt32(3), at: 56)
        output.put(UInt64(42), at: 64)
        return Self(infoClass: UInt8(SMB2_FILE_ALL_INFORMATION), output: output)
    }

    func packet(for request: Data) -> Data {
        XCTAssertEqual(request[67], infoClass)
        return queryResponse(for: request, status: status, output: output)
    }
}

/// A one-child directory. SMB open IDs identify individual handles independently
/// of the filesystem inode reported by QUERY_DIRECTORY and FILE_ALL_INFORMATION.
private struct RemovalPeer {
    let fd: Int32

    private func receive(_ command: smb2_command) throws -> Data {
        let packet = try receivePacket(fd)
        let actual = packet.integer(at: 12, as: UInt16.self)
        guard actual == UInt16(command.rawValue) else {
            XCTFail("Expected SMB command \(command.rawValue), got \(actual)")
            throw POSIXError(.EIO)
        }
        return packet
    }

    func open(_ path: String, handle: UInt8, access: SMB2FileHandle.Access, share: SMB2FileHandle.ShareAccess,
              reparsePoint: Bool = true, endOfFile: UInt64 = 0) throws {
        let request = try receive(SMB2_CREATE)
        let start = Int(request.integer(at: 108, as: UInt16.self))
        let length = Int(request.integer(at: 110, as: UInt16.self))
        let name = String(data: request.subdata(in: start..<start + length), encoding: .utf16LittleEndian)
        XCTAssertEqual(name?.replacingOccurrences(of: "\\", with: "/"), path)
        XCTAssertEqual(request.integer(at: 88, as: UInt32.self), access.rawValue)
        XCTAssertEqual(request.integer(at: 96, as: UInt32.self), share.rawValue)
        XCTAssertEqual(request.integer(at: 104, as: UInt32.self) & UInt32(SMB2_FILE_OPEN_REPARSE_POINT) != 0, reparsePoint)
        var body = Data(repeating: 0, count: 88)
        body.put(UInt16(89), at: 0)
        body.put(endOfFile, at: 48)
        body.replaceSubrange(64..<80, with: Data(repeating: handle, count: 16))
        try sendPacket(fd, responseHeader(for: request) + body)
    }

    func resumeKey() throws {
        let request = try receive(SMB2_IOCTL)
        XCTAssertEqual(request.integer(at: 68, as: UInt32.self), UInt32(SMB2_FSCTL_SRV_REQUEST_RESUME_KEY))
        try ioctlReply(for: request, output: Data(repeating: 3, count: 24))
    }

    func copyChunks(offset: UInt64, lengths: [UInt32], status: UInt32 = 0, reply: [UInt32]) throws {
        let request = try receive(SMB2_IOCTL)
        XCTAssertEqual(request.integer(at: 68, as: UInt32.self), UInt32(SMB2_FSCTL_SRV_COPYCHUNK_WRITE))
        let start = Int(request.integer(at: 88, as: UInt32.self))
        XCTAssertEqual(request[start..<start + 24], Data(repeating: 3, count: 24))
        XCTAssertEqual(request.integer(at: start + 24, as: UInt32.self), UInt32(lengths.count))
        var cursor = offset
        for (index, length) in lengths.enumerated() {
            let chunk = start + 32 + index * 24
            guard chunk + 24 <= request.count else { throw POSIXError(.EIO) }
            XCTAssertEqual(request.integer(at: chunk, as: UInt64.self), cursor)
            XCTAssertEqual(request.integer(at: chunk + 8, as: UInt64.self), cursor)
            XCTAssertEqual(request.integer(at: chunk + 16, as: UInt32.self), length)
            cursor += UInt64(length)
        }
        var output = Data()
        for word in reply { output.append(value: word) }
        try ioctlReply(for: request, status: status, output: output)
    }

    private func ioctlReply(for request: Data, status: UInt32 = 0, output: Data) throws {
        var body = Data(repeating: 0, count: 48)
        body.put(UInt16(49), at: 0)
        body.replaceSubrange(4..<24, with: request[68..<88])
        body.put(UInt32(112), at: 32)
        body.put(UInt32(output.count), at: 36)
        try sendPacket(fd, responseHeader(for: request, status: status) + body + output)
    }

    func stat(handle: UInt8, inode: UInt64, birth: UInt64, directory: Bool = false) throws {
        let requests = try StatReply.requests(on: fd)
        for request in requests { XCTAssertEqual(request[88..<104], Data(repeating: handle, count: 16)) }
        let tag = StatReply(infoClass: requests[0][67], output: Data(repeating: 0, count: 8))
        var all = StatReply.all(attributes: directory ? UInt32(SMB2_FILE_ATTRIBUTE_DIRECTORY) : 0)
        all.output.put(birth, at: 0)
        all.output.put(inode, at: 64)
        try sendPacket(fd, tag.packet(for: requests[0]))
        try sendPacket(fd, all.packet(for: requests[1]))
    }

    func preflightChild(inode: UInt64, birth: UInt64) throws {
        try open("tree", handle: 1, access: [.listDirectory, .fileReadAttributes, .delete], share: .read)
        try stat(handle: 1, inode: 10, birth: birth, directory: true)
        let request = try receive(SMB2_QUERY_DIRECTORY)
        XCTAssertEqual(request[72..<88], Data(repeating: 1, count: 16))
        XCTAssertEqual(request[66], UInt8(SMB2_FILE_ID_FULL_DIRECTORY_INFORMATION))
        let name = try XCTUnwrap("child".data(using: .utf16LittleEndian))
        var entry = Data(repeating: 0, count: 80)
        entry.put(birth, at: 8)
        entry.put(UInt32(name.count), at: 60)
        entry.put(UInt64(0), at: 72) // Directory enumeration omits the inode.
        entry.append(name)
        try sendPacket(fd, queryResponse(for: request, output: entry))
        let end = try receive(SMB2_QUERY_DIRECTORY)
        try sendPacket(fd, queryResponse(for: end, status: UInt32(SMB2_STATUS_NO_MORE_FILES), output: Data()))
        try open("tree/child", handle: 2, access: [.fileReadAttributes, .delete], share: [.read, .write])
        try stat(handle: 2, inode: inode, birth: birth)
    }

    func close(handles: Set<UInt8>) throws {
        var pending = handles
        while !pending.isEmpty {
            let request = try receive(SMB2_CLOSE)
            let handle = request[72]
            guard pending.remove(handle) != nil else {
                XCTFail("Unexpected CLOSE for handle \(handle)")
                throw POSIXError(.EIO)
            }
            XCTAssertEqual(request[72..<88], Data(repeating: handle, count: 16))
            var body = Data(repeating: 0, count: 60)
            body.put(UInt16(60), at: 0)
            try sendPacket(fd, responseHeader(for: request) + body)
        }
    }

    func deleteAndClose(handle: UInt8) throws {
        let request = try receive(SMB2_SET_INFO)
        XCTAssertEqual(request[67], UInt8(SMB2_FILE_DISPOSITION_INFORMATION))
        XCTAssertEqual(request[80..<96], Data(repeating: handle, count: 16))
        XCTAssertEqual(request[Int(request.integer(at: 72, as: UInt16.self))], 1)
        try sendPacket(fd, responseHeader(for: request) + Data([2, 0]))
        try close(handles: [handle])
    }
}

private func queryResponse(for request: Data, status: UInt32 = 0, output: Data) -> Data {
    var body = Data(repeating: 0, count: 8)
    body.put(UInt16(9), at: 0)
    if status == 0 {
        body.put(UInt16(72), at: 2)
        body.put(UInt32(output.count), at: 4)
        body.append(output)
    }
    return responseHeader(for: request, status: status) + body
}

private func responseHeader(for request: Data, status: UInt32 = 0) -> Data {
    var header = Data(request.prefix(64))
    header.put(status, at: 8)
    header.put(UInt16(1), at: 14) // Grant a credit for the next request.
    header.put(UInt32(SMB2_FLAGS_SERVER_TO_REDIR), at: 16)
    header.put(UInt32(0), at: 20)
    return header
}

private func receivePacket(_ fd: Int32) throws -> Data {
    func receive(_ count: Int) throws -> Data {
        var data = Data(repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let received = data.withUnsafeMutableBytes { bytes in
                recv(fd, bytes.baseAddress!.advanced(by: offset), count - offset, 0)
            }
            guard received > 0 else { throw POSIXError(.EIO) }
            offset += received
        }
        return data
    }
    let prefix = try receive(4)
    let length = prefix.reduce(0) { ($0 << 8) | Int($1) }
    guard length >= 64, length <= 8 << 20 else { throw POSIXError(.EIO) }
    return try receive(length)
}

private func sendPacket(_ fd: Int32, _ packet: Data) throws {
    var prefix = UInt32(packet.count).bigEndian
    let data = withUnsafeBytes(of: &prefix) { Data($0) } + packet
    var offset = 0
    while offset < data.count {
        let sent = data.withUnsafeBytes { bytes in
#if canImport(Darwin)
            send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
#else
            send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, Int32(MSG_NOSIGNAL))
#endif
        }
        guard sent > 0 else { throw POSIXError(.EIO) }
        offset += sent
    }
}

private extension Data {
    mutating func put<T: FixedWidthInteger>(_ value: T, at offset: Int) {
        var littleEndian = value.littleEndian
        Swift.withUnsafeBytes(of: &littleEndian) { bytes in
            replaceSubrange(offset..<(offset + bytes.count), with: bytes)
        }
    }

    func integer<T: FixedWidthInteger>(at offset: Int, as type: T.Type) -> T {
        withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: type)) }
    }
}
