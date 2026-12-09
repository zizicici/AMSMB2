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
enum SMB2Directory {
    static func read(_ path: String, on client: SMB2Client, maxEntries: Int? = nil) throws -> [SMB2DirectoryEntry] {
        let start = ProcessInfo.processInfo.systemUptime
        let directory = try SMB2FileHandle(
            path: path, desiredAccess: .listDirectory,
            createDisposition: .open, createOptions: .directoryFile, since: start, on: client
        )
        do {
            let entries = try Self.read(directory, on: client, maxEntries: maxEntries, start: start)
            try directory.close(since: start)
            try client.checkDeadline(since: start)
            return entries
        } catch {
            // A deadline can expire between requests while the session remains
            // healthy. Release its remote handle without delaying this caller.
            do {
                try directory.close(since: start)
            } catch POSIXError.ETIMEDOUT {
                client.enqueueNative { try? directory.close() }
            } catch {
                // close() tears down the session when a submitted CLOSE fails.
            }
            throw error
        }
    }

    static func read(_ directory: SMB2FileHandle, on client: SMB2Client, maxEntries: Int?,
                     start: TimeInterval = ProcessInfo.processInfo.systemUptime) throws -> [SMB2DirectoryEntry] {
        var entries = [SMB2DirectoryEntry]()
        // Recursive callers budget real items. Still bound raw records, including dot entries.
        let recordLimit = maxEntries.map { min($0, Int.max - 2) + 2 } ?? Int.max
        while try directory.readDirectoryPage(into: &entries, limit: recordLimit, firstPage: entries.isEmpty, since: start) {
            try client.checkDeadline(since: start)
        }
        try client.checkDeadline(since: start)
        if let maxEntries, entries.count > maxEntries,
           entries.lazy.filter({ $0.name != "." && $0.name != ".." }).count > maxEntries {
            throw POSIXError(.EFBIG)
        }
        // opendir historically returned the native prepended list in reverse server order.
        entries.reverse()
        return entries
    }

}

extension SMB2Directory {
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
    static func map<T>(
        client: SMB2Client, path: String, recursive: Bool, root: SMB2FileHandle? = nil,
        transform: (String, SMB2DirectoryEntry) throws -> T
    ) throws -> [T] {
        var contents = [T]()
        try walk(client: client, path: path, recursive: recursive, root: root, initial: ()) { _, relativePath, entry in
            contents.append(try transform(relativePath, entry))
        }
        return contents
    }

    /// The state returned for a directory entry is passed back when visiting that directory's children.
    static func walk<Node>(
        client: SMB2Client, path: String, recursive: Bool, root: SMB2FileHandle?, initial: Node,
        visit: (Node, String, SMB2DirectoryEntry) throws -> Node
    ) throws {
        var count = 0
        var pending = [(path: "", node: initial)]
        while let (parent, node) = pending.popLast() {
            let current = parent.isEmpty ? path : path.appendingPath(parent, isDirectory: true)
            if recursive {
                try Self.checkRecursiveListingBudget(entries: count, pathUTF16Count: current.utf16.count)
            }
            let maxEntries = recursive ? Self.recursiveListingMaxEntries - count : nil
            let entries: [SMB2DirectoryEntry]
            if parent.isEmpty, let root {
                entries = try read(root, on: client, maxEntries: maxEntries)
            } else {
                entries = try read(current.trimmedPath, on: client, maxEntries: maxEntries)
            }
            var subdirectories = [(path: String, node: Node)]()
            for entry in entries where entry.name != "." && entry.name != ".." {
                let relativePath = parent.isEmpty ? entry.name : parent + "/" + entry.name
                let child = try visit(node, relativePath, entry)
                count += 1
                if recursive, entry.st.isDirectory { subdirectories.append((relativePath, child)) }
            }
            pending.append(contentsOf: subdirectories.reversed())
        }
    }
}
