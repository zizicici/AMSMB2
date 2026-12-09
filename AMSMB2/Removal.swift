import Foundation
import SMB2

/// Preflight the tree, then recheck each object's identity before deletion.
/// A closed child's file number and reported creation time can both be reused.
final class SMB2RemovalPlan {
    private final class Pin {
        let handle: SMB2FileHandle
        init(_ handle: SMB2FileHandle) { self.handle = handle }
        convenience init(metadataAt path: String, on client: SMB2Client) throws {
            try self.init(SMB2FileHandle(
                path: path, desiredAccess: .fileReadAttributes, shareAccess: [.read, .write, .delete],
                createDisposition: .open, createOptions: .openReparsePoint, on: client
            ))
        }
        deinit { try? handle.close() }
    }

    struct Identity {
        let type: smb2_stat_64.ResourceType
        let inode: UInt64
        private let birthSeconds: UInt64
        private let birthNanoseconds: UInt64

        init(_ stat: smb2_stat_64) {
            type = stat.resourceType
            inode = stat.smb2_ino
            birthSeconds = stat.smb2_btime
            birthNanoseconds = stat.smb2_btime_nsec
        }

        // With only whole-second precision a replacement can readily have the
        // same creation time and recycled inode. Keep these children open.
        var canReopen: Bool { inode != 0 && birthNanoseconds != 0 }

        func verify(_ stat: smb2_stat_64) throws {
            guard stat.resourceType == type, inode == 0 || stat.smb2_ino == inode else {
                throw POSIXError(.ESTALE)
            }
            // Some servers omit creation time in the listing or round it to seconds.
            if birthNanoseconds == 0 && (birthSeconds == 0 || birthSeconds == SMB2Timestamp.missingStatSeconds) { return }
            guard stat.smb2_btime == birthSeconds,
                  birthNanoseconds == 0 || stat.smb2_btime_nsec == birthNanoseconds else {
                throw POSIXError(.ESTALE)
            }
        }
    }

    private struct Item {
        enum Target {
            case original(Pin, type: smb2_stat_64.ResourceType)
            case reopen(Identity, anchor: Pin?)
        }

        let name: String
        let target: Target
        var type: smb2_stat_64.ResourceType {
            switch target {
            case let .original(_, type): type
            case let .reopen(identity, _): identity.type
            }
        }

        init(root path: String, on client: SMB2Client) throws {
            // Without a file number a second lookup cannot establish identity.
            // Acquire a usable deletion handle on the first successful OPEN.
            let file: SMB2FileHandle
            var directoryError: POSIXError?
            do {
                file = try SMB2FileHandle(
                    path: path, desiredAccess: [.listDirectory, .fileReadAttributes, .delete], shareAccess: .read,
                    createDisposition: .open, createOptions: [.directoryFile, .openReparsePoint], on: client
                )
            } catch let error as POSIXError where [.ENOTDIR, .EACCES, .EPERM, .ETXTBSY].contains(error.code) {
                directoryError = error
                // The directory probe asks for LIST_DIRECTORY and denies delete
                // sharing. A leaf (including a directory reparse point) needs neither.
                file = try SMB2FileHandle(
                    path: path, desiredAccess: [.fileReadAttributes, .delete], shareAccess: [.read, .write, .delete],
                    createDisposition: .open, createOptions: .openReparsePoint, on: client
                )
            }
            let owner = Pin(file)
            let type: smb2_stat_64.ResourceType
            if let attributes = file.createAttributes, !attributes.contains(.reparsePoint) {
                type = attributes.contains(.directory) ? .directory : .file
            } else {
                // CREATE does not include the reparse tag needed to classify this item.
                type = try file.fstat().resourceType
            }
            if type == .directory, let directoryError { throw directoryError }
            guard [.directory, .file, .link].contains(type) else {
                throw POSIXError(.notSupported, description: nil)
            }
            name = path
            target = .original(owner, type: type)
        }

        init(_ name: String, parent: String, stat: smb2_stat_64, on client: SMB2Client) throws {
            guard [.directory, .file, .link].contains(stat.resourceType) else {
                throw POSIXError(.notSupported, description: nil)
            }
            self.name = name
            let listed = Identity(stat)
            if listed.canReopen {
                target = .reopen(listed, anchor: nil)
                return
            }

            let path = parent.appendingPath(name)
            let owner = try listed.inode == 0
                ? Pin(Self.open(path, type: listed.type, deleting: true, pinName: true, on: client))
                : Pin(metadataAt: path, on: client)
            let current = try owner.handle.fstat()
            try listed.verify(current)
            let identity = Identity(current)
            if identity.canReopen {
                target = .reopen(identity, anchor: nil)
            } else if identity.inode == 0 {
                target = .original(owner, type: identity.type)
            } else if listed.inode == 0 {
                // fstat supplied an inode. A metadata handle keeps it occupied
                // without preventing DELETE opens through another hard link.
                let anchor = try Pin(metadataAt: path, on: client)
                try identity.verify(anchor.handle.fstat())
                try owner.handle.close()
                target = .reopen(identity, anchor: anchor)
            } else {
                target = .reopen(identity, anchor: owner)
            }
        }

        private static func open(_ path: String, type: smb2_stat_64.ResourceType, deleting: Bool, pinName: Bool,
                                 on client: SMB2Client) throws -> SMB2FileHandle {
            var access: SMB2FileHandle.Access = .fileReadAttributes
            if type == .directory { access.insert(.listDirectory) }
            if deleting { access.insert(.delete) }
            let sharing: SMB2FileHandle.ShareAccess
            if type == .directory {
                // Protect descendant path lookups from renames and reparse changes.
                sharing = .read
            } else {
                sharing = pinName ? [.read, .write] : [.read, .write, .delete]
            }
            return try SMB2FileHandle(
                path: path, desiredAccess: access, shareAccess: sharing,
                createDisposition: .open, createOptions: .openReparsePoint, on: client
            )
        }

        func open(at path: String, on client: SMB2Client, deleting: Bool) throws -> SMB2FileHandle {
            switch target {
            case let .original(owner, _):
                return owner.handle
            case let .reopen(identity, anchor):
                let file = try Self.open(path, type: identity.type, deleting: deleting, pinName: false, on: client)
                do {
                    try identity.verify(file.fstat())
                    if deleting { try anchor?.handle.close() }
                    return file
                } catch {
                    try? file.close()
                    throw error
                }
            }
        }
    }

    private enum Step {
        case visit(Item)
        case leave
    }

    private let client: SMB2Client
    private var steps: [Step]?

    init(_ path: String, on client: SMB2Client, requireDirectory: Bool = false) throws {
        self.client = client
        // The share root and the directory entries "." and ".." cannot be
        // removed. Reject them before a recursive walk can delete children.
        guard let name = path.smbPathComponents.last, name != ".", name != ".." else {
            throw POSIXError(.EINVAL)
        }
        let root = try Item(root: path, on: client)
        if requireDirectory, root.type == .file { throw POSIXError(.ENOTDIR) }
        var pending: [Step] = [.visit(root)]
        var plan = [Step]()
        var ancestors = [(path: String, handle: SMB2FileHandle?)]()
        defer { for ancestor in ancestors.reversed() { try? ancestor.handle?.close() } }
        var count = 0
        while let step = pending.popLast() {
            plan.append(step)
            switch step {
            case let .visit(item):
                guard item.type == .directory else { continue }
                let path = ancestors.last?.path.appendingPath(item.name) ?? item.name
                try SMB2Directory.checkRecursiveListingBudget(entries: count, pathUTF16Count: path.utf16.count)
                let directory = try item.open(at: path, on: client, deleting: false)
                // The plan keeps original handles through both passes.
                switch item.target {
                case .original: ancestors.append((path, nil))
                case .reopen: ancestors.append((path, directory))
                }
                pending.append(.leave)
                let children = try SMB2Directory.read(directory, on: client, maxEntries: SMB2Directory.recursiveListingMaxEntries - count)
                for child in children.reversed() where child.name != "." && child.name != ".." {
                    count += 1
                    pending.append(.visit(try Item(child.name, parent: path, stat: child.st, on: client)))
                }
            case .leave:
                try ancestors.removeLast().handle?.close()
            }
        }
        steps = plan
    }

    func remove() throws {
        // Consume the plan so its root and any unvisited pins close on every exit.
        guard let steps else { throw POSIXError(.EBADF) }
        self.steps = nil
        var ancestors = [(path: String, handle: SMB2FileHandle)]()
        defer { for ancestor in ancestors.reversed() { try? ancestor.handle.close() } }
        for step in steps {
            switch step {
            case let .visit(item):
                let path = ancestors.last?.path.appendingPath(item.name) ?? item.name
                let file = try item.open(at: path, on: client, deleting: true)
                if item.type == .directory {
                    ancestors.append((path, file))
                } else {
                    try file.deleteAndClose()
                }
            case .leave:
                try ancestors.removeLast().handle.deleteAndClose()
            }
        }
    }
}
