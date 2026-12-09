import Foundation
import SMB2

// MARK: Connectivity

extension SMB2Client {
    /// Passing `nil` bridges to a NULL `const char *`, which makes
    /// `smb2_connect_share_async` skip `smb2_set_user()` entirely: the
    /// credentials configured on the context (including the password) stay
    /// intact and NTLM_USER_FILE is not re-read at connect time. A non-nil
    /// value — even an empty string — overwrites the configured username.
    func connect(server: String, share: String, user: String?) throws {
        try server.validateCString()
        try share.validateCString()
        try user?.validateCString()
        try async_await { context, cbPtr -> Int32 in
            smb2_connect_share_async(
                context, server, share, user, SMB2Client.generic_handler, cbPtr
            )
        }
    }

    func disconnect(allowAlreadyClosed: Bool = false) throws {
        try withLockedContext { _ in
            defer { destroyContext() }
            if allowAlreadyClosed, !isActive { return }
            // The high-level helper discards LOGOFF errors and maps every
            // TREE_DISCONNECT failure to ENOMEM. Observe both raw replies.
            try async_await_pdu { context, callback in
                smb2_cmd_tree_disconnect_async(context, SMB2Client.generic_handler, callback)
            }
            try async_await_pdu { context, callback in
                smb2_cmd_logoff_async(context, SMB2Client.generic_handler, callback)
            }
        }
    }

    func echo() throws {
        if !isActive {
            throw POSIXError(.socketNotConnected, description: nil)
        }
        try async_await { context, cbPtr -> Int32 in
            smb2_echo_async(context, SMB2Client.generic_handler, cbPtr)
        }
    }
}

// MARK: DCE-RPC

extension SMB2Client {
    func shareEnum() throws -> [SMB2Share] {
        let (status, shares) = try async_await(dataHandler: [SMB2Share].init) { context, cbPtr -> Int32 in
            smb2_share_enum_async(context, SMB2_SHARE_INFO_1, SMB2Client.generic_handler, cbPtr)
        }
        // The callback owns the reply even for a positive srvsvc WERROR.
        // The parser has already released it; never publish a partial list.
        guard status == 0 else {
            throw NSError(domain: "AMSMB2.SRVSVC.WERROR", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Share enumeration failed with Windows error \(status)."
            ])
        }
        return shares
    }
}


// MARK: File information

extension SMB2Client {
    // The pinned C stat family reports EOF as errno zero but preserves the
    // failed mandatory query's NT status immediately before calling us.
    func awaitMetadata(_ submit: (UnsafeMutablePointer<smb2_context>, smb2_command_cb, UnsafeMutableRawPointer?) throws -> Int32) throws {
        _ = try async_await { context, pointer in
            context.pointee.nterror = 0
            return try submit(context, { smb, status, data, callback in
                let eof = status == 0 && UInt32(bitPattern: smb2_get_nterror(smb)) == SMB2_STATUS_END_OF_FILE
                SMB2Client.generic_handler(smb, eof ? -Int32(POSIXErrorCode.EIO.rawValue) : status, data, callback)
            }, pointer)
        }
    }

    func stat(_ path: String) throws -> smb2_stat_64 {
        try path.validateCString()
        var st = smb2_stat_64()
        // libsmb2 writes the result while servicing the reply, after submission returns.
        do {
            try withUnsafeMutablePointer(to: &st) { output in
                try awaitMetadata { context, callback, cbPtr in
                    smb2_stat_async(context, path.trimmedPath, output, callback, cbPtr)
                }
            }
        } catch POSIXError.EACCES {
            // The native path compound also asks for READ_EA. Both metadata queries
            // only require READ_ATTRIBUTES, which may be granted on its own.
            let file = try SMB2FileHandle(path: path, desiredAccess: .fileReadAttributes,
                                          createDisposition: .open, on: self)
            defer { try? file.close() }
            return try file.fstat()
        }
        return st
    }

    func statWithLinkFallback(_ path: String) throws -> smb2_stat_64 {
        do {
            return try stat(path)
        } catch POSIXError.ENOLINK {
            return try statWithoutFollowingLink(path)
        }
    }

    func statWithoutFollowingLink(_ path: String) throws -> smb2_stat_64 {
        let file = try SMB2FileHandle(
            path: path, desiredAccess: .fileReadAttributes, shareAccess: [.read, .write, .delete],
            createDisposition: .open, createOptions: .openReparsePoint, on: self
        )
        defer { try? file.close() }
        return try file.fstat()
    }

    func statvfs(_ path: String) throws -> smb2_statvfs {
        try path.validateCString()
        var st = smb2_statvfs()
        try withUnsafeMutablePointer(to: &st) { output in
            try awaitMetadata { context, callback, cbPtr in
                smb2_statvfs_async(context, path.trimmedPath, output, callback, cbPtr)
            }
        }
        return st
    }

    func readlink(_ path: String) throws -> String {
        try path.validateCString()
        return try async_await(dataHandler: String.init) { context, cbPtr -> Int32 in
            smb2_readlink_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }.data
    }

    func symlink(_ path: String, to destination: String) throws {
        try destination.validateCString()
        // Mirrors libsmb2: an absolute target gets the NT object-manager
        // prefix and must not carry SMB2_SYMLINK_FLAG_RELATIVE, or the
        // server resolves it against the link's own directory
        // ([MS-FSCC] 2.1.2.4).
        let target = destination.replacingOccurrences(of: "/", with: "\\")
        let isAbsolute = target.hasPrefix("\\")
            || (target.count >= 2 && target.first?.isLetter == true && target.dropFirst().first == ":")
        let wireTarget = isAbsolute ? "\\??\\" + target : target
        // The reparse buffer carries the target twice (substitute and print
        // names) and ReparseDataLength must cover both plus 12 bytes of
        // field offsets; everything has to fit a UInt16.
        let nameBytes = wireTarget.utf16.count * 2
        guard 2 * nameBytes + 12 <= Int(UInt16.max) else {
            throw POSIXError(.invalidArgument, description: "Symbolic link target is too long.")
        }
        let file = try SMB2FileHandle(
            path: path, .readWrite, options: [.create, .exclusiveCreate, .symlink, .sync], on: self
        )
        defer { try? file.close() }
        let reparse = IOCtl.SymbolicLinkReparse(path: wireTarget, isRelative: !isAbsolute)
        do {
            try file.setReparsePoint(reparse)
        } catch {
            // The exclusive create above made this file; without reparse
            // data it is an empty regular file, not a link. Mark it
            // delete-on-close through the handle we still hold instead of
            // leaving it behind (servers without reparse support fail here).
            try? file.setInfo(smb2_file_disposition_info(delete_pending: 1), infoClass: .disposition)
            throw error
        }
        try file.close(requireAcknowledgement: true)
    }
}

// MARK: File operation

extension SMB2Client {
    func mkdir(_ path: String) throws {
        try path.validateCString()
        try async_await { context, cbPtr -> Int32 in
            smb2_mkdir_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }
    }

    func rmdir(_ path: String) throws {
        try path.validateCString()
        try async_await { context, cbPtr -> Int32 in
            smb2_rmdir_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }
    }

    func unlink(_ path: String, type: smb2_stat_64.ResourceType = .file) throws {
        try path.validateCString()
        switch type {
        case .directory:
            throw POSIXError(.invalidArgument, description: "Use rmdir() to delete a directory.")
        case .file:
            try async_await { context, cbPtr -> Int32 in
                smb2_unlink_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
            }
        case .link:
            let file = try SMB2FileHandle(
                path: path, desiredAccess: [.delete, .fileReadAttributes], shareAccess: [.read, .write, .delete],
                createDisposition: .open, createOptions: .openReparsePoint, on: self
            )
            defer { try? file.close() }
            guard try file.fstat().resourceType == .link else { throw POSIXError(.ESTALE) }
            try file.deleteAndClose()
        default:
            preconditionFailure("Not supported file type.")
        }
    }

    func rename(_ path: String, to newPath: String) throws {
        try path.validateCString()
        try newPath.validateCString()
        try async_await { context, cbPtr -> Int32 in
            smb2_rename_async(
                context, path.trimmedPath, newPath.trimmedPath, SMB2Client.generic_handler, cbPtr
            )
        }
    }

    func resize(_ path: String, to newSize: UInt64) throws {
        let file = try SMB2FileHandle(forWritingAtPath: path, on: self)
        defer { try? file.close() }
        try file.resize(to: newSize)
        try file.close(requireAcknowledgement: true)
    }
}
