//
//  Directory.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2

/// A directory entry copied out of libsmb2's directory cache.
struct SMB2DirectoryEntry {
    let name: String
    let st: smb2_stat_64
}

/// A snapshot copied from one native directory page at a time.
final class SMB2Directory: Collection {
    private let entries: [SMB2DirectoryEntry]

    init(_ path: String, on client: SMB2Client, maxEntries: Int? = nil) throws {
        let start = ProcessInfo.processInfo.systemUptime
        let directory = try SMB2FileHandle(
            path: path, desiredAccess: [.listDirectory, .fileReadAttributes],
            createDisposition: .open, createOptions: .directoryFile, since: start, on: client
        )
        do {
            entries = try Self.read(directory, on: client, maxEntries: maxEntries, start: start)
            try directory.close(since: start)
            try client.checkDeadline(since: start)
        } catch {
            // A deadline can expire between requests while the session remains
            // healthy. Release its remote handle without delaying this caller.
            do {
                try directory.close(since: start)
            } catch POSIXError.ETIMEDOUT {
                DispatchQueue.global().async { try? directory.close() }
            } catch {
                // close() tears down the session when a submitted CLOSE fails.
            }
            throw error
        }
    }

    static func read(_ directory: SMB2FileHandle, on client: SMB2Client, maxEntries: Int?,
                     start: TimeInterval = ProcessInfo.processInfo.systemUptime) throws -> [SMB2DirectoryEntry] {
        var entries = [SMB2DirectoryEntry]()
        while try directory.readDirectoryPage(into: &entries, limit: maxEntries ?? Int.max, since: start) {
            try client.checkDeadline(since: start)
        }
        try client.checkDeadline(since: start)
        // opendir historically returned the native prepended list in reverse server order.
        entries.reverse()
        return entries
    }

    func makeIterator() -> IndexingIterator<[SMB2DirectoryEntry]> {
        entries.makeIterator()
    }

    var startIndex: Int {
        entries.startIndex
    }

    var endIndex: Int {
        entries.endIndex
    }

    var count: Int {
        entries.count
    }

    subscript(index: Int) -> SMB2DirectoryEntry {
        entries[index]
    }

    func index(after index: Int) -> Int {
        entries.index(after: index)
    }
}
