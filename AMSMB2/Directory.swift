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
            createDisposition: .open, createOptions: .directoryFile, on: client
        )
        defer { try? directory.close() }
        entries = try Self.read(directory, on: client, maxEntries: maxEntries, start: start)
        try directory.close()
    }

    static func read(_ directory: SMB2FileHandle, on client: SMB2Client, maxEntries: Int?,
                     start: TimeInterval = ProcessInfo.processInfo.systemUptime) throws -> [SMB2DirectoryEntry] {
        var entries = [SMB2DirectoryEntry]()
        while try directory.readDirectoryPage(into: &entries, limit: maxEntries ?? Int.max) {
            // Preserve the deadline for the whole listing across page requests.
            let timeout = client.timeout
            if timeout > 0, ProcessInfo.processInfo.systemUptime - start > timeout + 2 {
                throw POSIXError(.ETIMEDOUT)
            }
        }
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
