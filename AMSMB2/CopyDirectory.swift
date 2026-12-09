import Foundation
import SMB2

struct SMB2CopyDirectory {
    private struct Entry {
        let path: String
        let isDirectory: Bool
    }

    static func addBytes(_ first: Int64, _ second: Int64) -> Int64 {
        let (sum, overflow) = first.addingReportingOverflow(second)
        return overflow ? .max : sum
    }

    private static func prepare(from path: String, source: SMB2FileHandle, to destination: String, on client: SMB2Client,
                                recursive: Bool, countBytes: Bool) throws -> (entries: [Entry], total: Int64, root: SMB2FileHandle?) {
        let sourceID = try source.fstat().smb2_ino
        let parentPath = destination.trimmedPath.pathComponents.dirName
        // A data/traverse access bit makes the no-delete-sharing reservation effective.
        // A drop-box may grant permission to add subdirectories without allowing metadata reads.
        let parent: SMB2FileHandle
        do {
            parent = try SMB2FileHandle(path: parentPath, desiredAccess: [.traverse, .fileReadAttributes],
                                        shareAccess: .read, createDisposition: .open, createOptions: .directoryFile, on: client)
        } catch POSIXError.EACCES {
            parent = try SMB2FileHandle(path: parentPath, desiredAccess: .addSubdirectory,
                                        shareAccess: .read, createDisposition: .open, createOptions: .directoryFile, on: client)
        }
        defer { try? parent.close() }
        let parentID = try metadata { try parent.fstat().smb2_ino } ?? 0
        if parentID != 0, parentID == sourceID { throw POSIXError(.EINVAL) }
        var total: Int64 = 0
        let entries = try SMB2Directory.map(client: client, path: path, recursive: recursive, root: source) { relativePath, entry in
            if matchesParent(entry.st, id: parentID) { throw POSIXError(.EINVAL) }
            if countBytes, !entry.st.isDirectory {
                var size = entry.st.smb2_size
                if entry.st.resourceType == .link {
                    let target = try SMB2FileHandle(forReadingAtPath: path.appendingPath(relativePath), on: client)
                    defer { try? target.close() }
                    size = try target.initialReadSize
                }
                total = addBytes(total, Int64(clamping: size))
            }
            return Entry(path: relativePath, isDirectory: entry.st.isDirectory)
        }
        // The traversal lists the direct children first. Use access needed by the first child's CREATE.
        let access: SMB2FileHandle.Access? = entries.first.map { $0.isDirectory ? .addSubdirectory : .addFile }
        if !parentPath.isEmpty || parentID == 0 || sourceID == 0 {
            if let sourceName = try metadata({ try source.normalizedDirectoryPath() }),
               let parentName = try metadata({ try parent.normalizedDirectoryPath() }) {
                if contains(sourceName, parentName) { throw POSIXError(.EINVAL) }
            } else {
                let root = try createWithVerifiedAncestors(destination, parentPath: parentPath, parentID: parentID,
                                                           sourceID: sourceID, on: client, access: access)
                return (entries, total, root)
            }
        }
        return (entries, total, try createDestination(destination, on: client, access: access))
    }

    private static func createDestination(_ path: String, on client: SMB2Client,
                                          access: SMB2FileHandle.Access?) throws -> SMB2FileHandle? {
        guard let access else {
            try client.mkdir(path)
            return nil
        }
        // Hold the newly created root in place while child paths are opened.
        return try SMB2FileHandle(path: path, desiredAccess: access, shareAccess: [.read, .write],
                                  createDisposition: .create, createOptions: .directoryFile, on: client)
    }

    static func contains(_ source: [String], _ candidate: [String]) -> Bool {
        candidate.starts(with: source, by: { $0.utf16.elementsEqual($1.utf16) })
    }

    static func matchesParent(_ entry: smb2_stat_64, id: UInt64) -> Bool {
        id != 0 && entry.isDirectory && entry.smb2_ino == id
    }

    private static func metadata<T>(_ lookup: () throws -> T?) throws -> T? {
        do { return try lookup() }
        catch POSIXError.EACCES, POSIXError.EPERM { return nil }
    }

    /// Legacy servers can establish ancestry with the ID returned for '..' on each directory
    /// handle. Keep the checked path components open until the destination CREATE finishes.
    @discardableResult
    static func createWithVerifiedAncestors(_ destination: String, parentPath: String, parentID: UInt64,
                                            sourceID: UInt64, on client: SMB2Client,
                                            access: SMB2FileHandle.Access? = nil) throws -> SMB2FileHandle? {
        guard sourceID != 0, parentID != 0 else { throw POSIXError(.notSupported, description: nil) }
        var pins: [SMB2FileHandle] = []
        defer { for file in pins.reversed() { try? file.close() } }
        var path = ""
        var previousID: UInt64?
        let components = [""] + parentPath.smbPathComponents.filter { $0 != "." }
        for component in components {
            guard component != ".." else { throw POSIXError(.notSupported, description: nil) }
            path = path.isEmpty ? component : path.appendingPath(component)
            let file = try SMB2FileHandle(path: path, desiredAccess: [.fileReadAttributes, .listDirectory],
                                          shareAccess: .read, createDisposition: .open,
                                          createOptions: [.directoryFile, .openReparsePoint], on: client)
            pins.append(file)
            let stat = try file.fstat()
            guard stat.resourceType == .directory, stat.smb2_attributes & UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                  stat.smb2_ino != 0 else { throw POSIXError(.notSupported, description: nil) }
            if stat.smb2_ino == sourceID { throw POSIXError(.EINVAL) }
            if let previousID {
                guard try parentDirectoryID(of: file) == previousID else { throw POSIXError(.notSupported, description: nil) }
            }
            previousID = stat.smb2_ino
        }
        guard previousID == parentID else { throw POSIXError(.ESTALE) }
        return try createDestination(destination, on: client, access: access)
    }

    private static func parentDirectoryID(of file: SMB2FileHandle) throws -> UInt64? {
        // Samba rejects an exact ".." search but includes that entry in a wildcard page.
        let start = ProcessInfo.processInfo.systemUptime
        var remaining = SMB2Directory.recursiveListingMaxEntries
        while remaining > 0 {
            var page: [SMB2DirectoryEntry] = []
            guard try file.readDirectoryPage(into: &page, limit: min(64, remaining),
                                             firstPage: remaining == SMB2Directory.recursiveListingMaxEntries,
                                             since: start) else { return nil }
            if let parent = page.first(where: { $0.name == ".." }) { return parent.st.smb2_ino }
            remaining -= page.count
        }
        throw POSIXError(.EFBIG)
    }
}

extension SMB2CopyDirectory {
    static func copy(
        client: SMB2Client, fromPath path: String, toPath: String, recursive: Bool,
        progress takeProgress: () throws -> SMB2FileOperations.ReadProgressHandler, serverSide: Bool
    ) throws {
        let file: SMB2FileHandle?
        do {
            file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        } catch let error as POSIXError where [.EISDIR, .EACCES, .EPERM].contains(error.code) {
            // Servers can reject the non-directory open before reporting the item's type.
            guard try client.statWithLinkFallback(path).isDirectory else { throw error }
            file = nil
        }
        defer { try? file?.close() }
        let progress = try takeProgress()
        if let file {
            _ = try copyFile(client: client, from: file, to: toPath, serverSide: serverSide, progress: progress)
            return
        }

        let sourceParts = path.smbPathComponents
        let destinationParts = toPath.smbPathComponents
        if contains(sourceParts, destinationParts), !destinationParts.dropFirst(sourceParts.count).contains("..") {
            throw POSIXError(.EINVAL)
        }
        // The copy opens children by path. Prevent a rename of the listed root until it finishes.
        let root = try SMB2FileHandle(path: path, desiredAccess: [.listDirectory, .fileReadAttributes],
                                      shareAccess: .read, createDisposition: .open, createOptions: .directoryFile, on: client)
        defer { try? root.close() }
        let (entries, total, destinationRoot) = try prepare(from: path, source: root, to: toPath, on: client,
                                                            recursive: recursive, countBytes: progress != nil)
        guard let destinationRoot else { return }
        try destinationRoot.withAcknowledgedClose {
            var copied: Int64 = 0
            for entry in entries {
                let destination = toPath.appendingPath(entry.path)
                if entry.isDirectory {
                    try client.mkdir(destination)
                } else {
                    let fileProgress: SMB2FileOperations.ReadProgressHandler = progress.map { report in
                        { @Sendable [copied] bytes, _ in report(SMB2CopyDirectory.addBytes(copied, bytes), total) }
                    }
                    let source = try SMB2FileHandle(forReadingAtPath: path.appendingPath(entry.path), on: client)
                    defer { try? source.close() }
                    guard let bytes = try copyFile(client: client, from: source, to: destination,
                                                   serverSide: serverSide, progress: fileProgress) else { return }
                    copied = SMB2CopyDirectory.addBytes(copied, bytes)
                }
            }
        }
    }

    private static func copyFile(
        client: SMB2Client, from source: SMB2FileHandle, to destination: String, serverSide: Bool,
        progress: SMB2FileOperations.ReadProgressHandler
    ) throws -> Int64? {
        let size = Int64(clamping: try source.initialReadSize)
        // A rejected resume-key request must leave the destination uncreated.
        let key = try serverSide ? source.requestResumeKey() : nil
        let target = try SMB2FileHandle(forCreatingIfNotExistsAtPath: destination, on: client)
        return try target.withAcknowledgedClose {
            let preferredSize = serverSide ? min(SMB2FileHandle.optimizedWriteSize(on: client), 1 << 20) : source.optimizedReadSize
            var serverLimit: UInt32?
            var chunks: [smb2_srv_copychunk] = []
            var range = SMBTransferRange(end: size)
            var shouldContinue = true
            while shouldContinue, range.offset < size {
                if let key {
                    let chunkSize = serverLimit.map(Int.init) ?? preferredSize
                    // The per-chunk limit keeps each batch at or below 16 MiB.
                    let chunkCount = progress == nil && serverLimit == nil ? 16 : 1
                    chunks.removeAll(keepingCapacity: true)
                    var cursor = range
                    while chunks.count < chunkCount, cursor.offset < size {
                        let length = cursor.nextLength(upTo: chunkSize)
                        let offset = UInt64(cursor.offset)
                        chunks.append(smb2_srv_copychunk(source_offset: offset, target_offset: offset,
                                                         length: UInt32(length), reserved: 0))
                        cursor.offset += Int64(length)
                    }
                    let totalLength = UInt32(cursor.offset - range.offset)
                    if let limit = try target.copyChunks(chunks, totalLength: totalLength, resumeKey: key) {
                        guard serverLimit == nil else { throw POSIXError(.EINVAL) }
                        serverLimit = limit
                        continue
                    }
                    range = cursor
                } else {
                    guard let chunk = try range.read(upTo: preferredSize, requireFullLength: true, using: source.read(length:))
                    else { break }
                    _ = try target.write(toAbsoluteOffset: UInt64(chunk.offset), data: chunk.data)
                }
                shouldContinue = progress?(range.offset, size) != false
            }
            if !serverSide { try target.fsync() }
            return shouldContinue ? range.offset : nil
        }
    }
}
