import Foundation
import SMB2

/// Preflight the tree, then recheck each object's identity before deletion.
/// A closed child's file number and reported creation time can both be reused.
final class SMB2RemovalPlan {
    private final class Pin {
        let handle: SMB2FileHandle
        init(_ handle: SMB2FileHandle) { self.handle = handle }
        deinit { try? handle.close() }
    }

    struct Identity {
        let type: smb2_stat_64.ResourceType
        let inode: UInt64
        private let birthSeconds: UInt64
        private let birthNanoseconds: UInt64

        // A missing Windows FILETIME is converted by the C ABI before it reaches Swift.
        private static let missingBirthSeconds: UInt64 = {
            var time = smb2_timeval()
            smb2_win_to_timeval(0, &time)
            return UInt64(truncatingIfNeeded: time.tv_sec)
        }()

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
            if birthNanoseconds == 0 && (birthSeconds == 0 || birthSeconds == Self.missingBirthSeconds) { return }
            guard stat.smb2_btime == birthSeconds,
                  birthNanoseconds == 0 || stat.smb2_btime_nsec == birthNanoseconds else {
                throw POSIXError(.ESTALE)
            }
        }
    }

    private struct Item {
        let name: String
        let identity: Identity
        var type: smb2_stat_64.ResourceType { identity.type }
        let pin: Pin?

        init(_ name: String, parent: String? = nil, stat: smb2_stat_64, on client: SMB2Client) throws {
            guard [.directory, .file, .link].contains(stat.resourceType) else {
                throw POSIXError(.notSupported, description: nil)
            }
            self.name = name
            let listed = Identity(stat)
            // The root's metadata handle keeps its nonzero inode occupied until replay.
            if listed.canReopen || (parent == nil && listed.inode != 0) {
                identity = listed
                pin = nil
            } else {
                let path = parent?.appendingPath(name) ?? name
                let file = try Self.open(path, type: listed.type, deleting: true, pinName: true, on: client)
                let owner = Pin(file)
                let current = try file.fstat()
                try listed.verify(current)
                identity = Identity(current)
                pin = identity.canReopen ? nil : owner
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
            if let pin { return pin.handle }
            let file = try Self.open(path, type: type, deleting: deleting, pinName: false, on: client)
            do {
                try identity.verify(file.fstat())
                return file
            } catch {
                try? file.close()
                throw error
            }
        }
    }

    private enum Step {
        case visit(Item)
        case leave
    }

    private let client: SMB2Client
    private var traversal: (root: Pin, steps: [Step])?

    init(_ path: String, on client: SMB2Client, requireDirectory: Bool = false) throws {
        self.client = client
        let anchor = Pin(try SMB2FileHandle(
            path: path, desiredAccess: .fileReadAttributes, shareAccess: [.read, .write, .delete],
            createDisposition: .open, createOptions: .openReparsePoint, on: client
        ))
        let root = try Item(path, stat: anchor.handle.fstat(), on: client)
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
                try SMB2Manager.checkRecursiveListingBudget(entries: count, pathUTF16Count: path.utf16.count)
                let directory = try item.open(at: path, on: client, deleting: false)
                ancestors.append((path, item.pin == nil ? directory : nil))
                pending.append(.leave)
                let children = try SMB2Directory.read(directory, on: client, maxEntries: SMB2Manager.recursiveListingMaxEntries - count)
                for child in children.reversed() where child.name != "." && child.name != ".." {
                    guard !child.name.isEmpty, child.name.rangeOfCharacter(from: .pathSeparator) == nil else {
                        throw POSIXError(.EINVAL)
                    }
                    count += 1
                    pending.append(.visit(try Item(child.name, parent: path, stat: child.st, on: client)))
                }
            case .leave:
                try ancestors.removeLast().handle?.close()
            }
        }
        traversal = (anchor, plan)
    }

    func remove() throws {
        // Consume the plan so its root and any unvisited pins close on every exit.
        guard let traversal else { throw POSIXError(.EBADF) }
        self.traversal = nil
        var ancestors = [(path: String, handle: SMB2FileHandle)]()
        defer { for ancestor in ancestors.reversed() { try? ancestor.handle.close() } }
        for step in traversal.steps {
            switch step {
            case let .visit(item):
                let path = ancestors.last?.path.appendingPath(item.name) ?? item.name
                let file = try item.open(at: path, on: client, deleting: true)
                if ancestors.isEmpty {
                    // The verified replay handle now owns the root. Release the
                    // metadata handle before marking the object for deletion.
                    do {
                        try traversal.root.handle.close()
                    } catch {
                        try? file.close()
                        throw error
                    }
                }
                if item.type == .directory {
                    ancestors.append((path, file))
                } else {
                    defer { try? file.close() }
                    try file.deleteAndClose()
                }
            case .leave:
                let directory = ancestors.removeLast().handle
                defer { try? directory.close() }
                try directory.deleteAndClose()
            }
        }
    }
}
