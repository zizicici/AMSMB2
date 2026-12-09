import Foundation
import SMB2

struct SMB2CopyDirectory {
    struct Entry {
        enum Kind: Equatable {
            case directory(id: UInt64)
            case file(size: Int64)
        }

        let path: String
        let kind: Kind
    }

    static func addBytes(_ first: Int64, _ second: Int64) -> Int64 {
        let (sum, overflow) = first.addingReportingOverflow(second)
        return overflow ? .max : sum
    }

    static func prepare(from path: String, to destination: String, on client: SMB2Client,
                        list: () throws -> [Entry]) throws -> [Entry] {
        let sourceParts = path.smbPathComponents
        let destinationParts = destination.smbPathComponents
        if contains(sourceParts, destinationParts), !destinationParts.dropFirst(sourceParts.count).contains("..") {
            throw POSIXError(.EINVAL)
        }
        let source = try SMB2FileHandle(path: path, desiredAccess: [.listDirectory, .fileReadAttributes],
                                        shareAccess: .read, createDisposition: .open, createOptions: .directoryFile, on: client)
        defer { try? source.close() }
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
        let contents = try list()
        if isListed(parentID, sourceID: sourceID, contents: contents) { throw POSIXError(.EINVAL) }
        if parentPath.isEmpty, parentID != 0, sourceID != 0 {
            try client.mkdir(destination)
            return contents
        }
        if let sourceName = try metadata({ try source.normalizedDirectoryPath() }),
           let parentName = try metadata({ try parent.normalizedDirectoryPath() }) {
            if contains(sourceName, parentName) { throw POSIXError(.EINVAL) }
            try client.mkdir(destination)
        } else {
            try createWithVerifiedAncestors(destination, parentPath: parentPath, parentID: parentID,
                                            sourceID: sourceID, on: client)
        }
        return contents
    }

    static func contains(_ source: [String], _ candidate: [String]) -> Bool {
        candidate.starts(with: source, by: { $0.utf16.elementsEqual($1.utf16) })
    }

    static func isListed(_ id: UInt64, sourceID: UInt64, contents: [Entry]) -> Bool {
        id != 0 && (id == sourceID || contents.contains { $0.kind == .directory(id: id) })
    }

    private static func metadata<T>(_ lookup: () throws -> T?) throws -> T? {
        do { return try lookup() }
        catch POSIXError.EACCES, POSIXError.EPERM { return nil }
    }

    /// Legacy servers can establish ancestry with the ID returned for '..' on each directory
    /// handle. Keep the checked path components open until the destination CREATE finishes.
    static func createWithVerifiedAncestors(_ destination: String, parentPath: String, parentID: UInt64,
                                            sourceID: UInt64, on client: SMB2Client) throws {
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
        try client.mkdir(destination)
    }

    private static func parentDirectoryID(of file: SMB2FileHandle) throws -> UInt64? {
        // Samba rejects an exact ".." search but includes that entry in a wildcard page.
        let start = ProcessInfo.processInfo.systemUptime
        var remaining = SMB2Directory.recursiveListingMaxEntries
        while remaining > 0 {
            var page: [SMB2DirectoryEntry] = []
            guard try file.readDirectoryPage(into: &page, limit: min(64, remaining), since: start) else { return nil }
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
        let handle = serverSide ? copyFile : copyContentsOfFile
        let isDirectory = try client.statWithLinkFallback(path).isDirectory
        let progress = try takeProgress()
        guard isDirectory else {
            _ = try handle(client, path, toPath, progress)
            return
        }

        let entries = try SMB2CopyDirectory.prepare(from: path, to: toPath, on: client) {
            try SMB2Directory.map(client: client, path: path, recursive: recursive) { relativePath, entry in
                if entry.st.isDirectory {
                    return .init(path: relativePath, kind: .directory(id: entry.st.smb2_ino))
                }
                var size = entry.st.smb2_size
                if entry.st.resourceType == .link, progress != nil {
                    let target = try SMB2FileHandle(forReadingAtPath: path.appendingPath(relativePath), on: client)
                    defer { try? target.close() }
                    size = try target.fstat().smb2_size
                }
                return .init(path: relativePath, kind: .file(size: Int64(clamping: size)))
            }
        }

        let total = entries.reduce(Int64(0)) { sum, entry in
            guard case let .file(size) = entry.kind else { return sum }
            return SMB2CopyDirectory.addBytes(sum, size)
        }
        var copied: Int64 = 0
        for entry in entries {
            let destination = toPath.appendingPath(entry.path)
            switch entry.kind {
            case .directory:
                try client.mkdir(destination)
            case .file:
                let fileProgress: SMB2FileOperations.ReadProgressHandler = progress.map { report in
                    { @Sendable [copied] bytes, _ in report(SMB2CopyDirectory.addBytes(copied, bytes), total) }
                }
                guard let bytes = try handle(client, path.appendingPath(entry.path), destination, fileProgress)
                else { return }
                copied = SMB2CopyDirectory.addBytes(copied, bytes)
            }
        }
    }

    private static func copyFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: SMB2FileOperations.ReadProgressHandler
    ) throws -> Int64? {
        let fileSource = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? fileSource.close() }
        let size = Int64(clamping: try fileSource.fstat().smb2_size)
        let sourceKey = try fileSource.requestResumeKey()
        let preferredSize = UInt32(min(SMB2FileHandle.optimizedWriteSize(on: client), 1_048_576))
        let fileDest = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        defer { try? fileDest.close() }
        var serverLimit: UInt32?
        var shouldContinue = true
        var offset: UInt64 = 0
        while offset < UInt64(size) {
            let length = UInt32(min(UInt64(serverLimit ?? preferredSize), UInt64(size) - offset))
            let chunk = smb2_srv_copychunk(source_offset: offset, target_offset: offset, length: length, reserved: 0)
            if let limit = try fileDest.copyChunk(chunk, resumeKey: sourceKey) {
                guard serverLimit == nil else { throw POSIXError(.EINVAL) }
                serverLimit = limit
                continue
            }
            offset += UInt64(length)
            if progress?(Int64(offset), size) == false {
                shouldContinue = false
                break
            }
        }
        try fileDest.close(requireAcknowledgement: true)
        return shouldContinue ? size : nil
    }

    private static func copyContentsOfFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: SMB2FileOperations.ReadProgressHandler
    ) throws -> Int64? {
        let fileRead = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? fileRead.close() }
        let size = Int64(clamping: try fileRead.fstat().smb2_size)
        let fileWrite = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        defer { try? fileWrite.close() }
        let chunkSize = Int64(fileRead.optimizedReadSize)
        var cancelled = false
        var written: Int64 = 0
        while written < size {
            let data = try fileRead.read(length: Int(min(chunkSize, size - written)))
            guard !data.isEmpty else {
                throw POSIXError(.ioError, description: "The remote file ended before its reported size.")
            }
            written += Int64(try fileWrite.write(toAbsoluteOffset: UInt64(written), data: data))
            if progress?(written, size) == false {
                cancelled = true
                break
            }
        }
        try fileWrite.fsync()
        try fileWrite.close(requireAcknowledgement: true)
        return cancelled ? nil : written
    }
}
