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
        // Native submission resolves the hostname synchronously before it starts the handshake.
        try async_await(since: ProcessInfo.processInfo.systemUptime) { context, cbPtr -> Int32 in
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

    func verifyTree(share: String) throws {
        // IPC$ has no directory root. Check its srvsvc pipe instead.
        let path = share.lowercased() == "ipc$" ? "srvsvc" : ""
        let file: SMB2FileHandle?
        do {
            // ECHO only verifies the transport. An OPEN checks the tree
            // without requesting data access, directory listing, or metadata.
            file = try SMB2FileHandle(path: path, desiredAccess: [], shareAccess: [.read, .write, .delete],
                                      createDisposition: .open, on: self)
        } catch POSIXError.EACCES {
            // Servers check the tree before evaluating the object's ACL.
            file = nil
        }
        try file?.close(requireAcknowledgement: true)
        // The native owner can deliver a final reply and retire the socket in
        // the same service call. A tree probe must confirm a reusable transport.
        guard isActive else {
            throw POSIXError(.ENOTCONN)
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
            try submit(context, { smb, status, data, callback in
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
        var input = try Data(symbolicLinkReparseTarget: destination)
        let file = try SMB2FileHandle(
            path: path, desiredAccess: [.read, .write, .delete, .synchronize], shareAccess: [.read, .write],
            createDisposition: .create, createOptions: [.noIntermediateBuffering, .openReparsePoint], on: self
        )
        try file.withAcknowledgedClose {
            do {
                try file.setReparsePoint(&input)
            } catch {
                // Roll back the new file through its original handle, even after task cancellation.
                try? SMBTaskOperation.$current.withValue(nil) { try file.markForDeletion() }
                throw error
            }
        }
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

    func unlink(_ path: String) throws {
        try path.validateCString()
        do {
            try async_await { context, cbPtr -> Int32 in
                smb2_unlink_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
            }
        } catch POSIXError.ENOLINK {
            let file = try SMB2FileHandle(
                path: path, desiredAccess: [.delete, .fileReadAttributes], shareAccess: [.read, .write, .delete],
                createDisposition: .open, createOptions: .openReparsePoint, on: self
            )
            try file.withAcknowledgedClose {
                guard try file.fstat().resourceType == .link else { throw POSIXError(.ESTALE) }
                try file.markForDeletion()
            }
        }
    }

    func rename(_ path: String, to newPath: String) throws {
        try newPath.validateCString()
        let destination = newPath.trimmedPath
        // The native encoder allocates 28 bytes plus the UTF-16 name using a C int.
        guard destination.utf16.count <= (Int(CInt.max) - 28) / 2 else {
            throw POSIXError(.ENAMETOOLONG)
        }
        let source = try SMB2FileHandle(path: path, desiredAccess: .delete, shareAccess: [.read, .write, .delete],
                                        createDisposition: .open, createOptions: .openReparsePoint, on: self)
        try source.withAcknowledgedClose { try source.rename(to: destination) }
    }

    func resize(_ path: String, to newSize: UInt64) throws {
        let file = try SMB2FileHandle(forWritingAtPath: path, on: self)
        try file.withAcknowledgedClose { try file.resize(to: newSize) }
    }
}
