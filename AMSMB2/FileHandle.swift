//
//  FileHandle.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
#if canImport(System)
import System
#else
import SystemPackage
#endif

/// FILE_BASIC_INFORMATION uses zero for each timestamp the caller omits.
struct SMB2FileTimes {
    var creation: UInt64 = 0
    var access: UInt64 = 0
    var write: UInt64 = 0
    var change: UInt64 = 0
}

typealias smb2fh = OpaquePointer

@inlinable
var _O_SYNC: CInt { O_SYNC }


#if os(Linux) || os(Android) || os(OpenBSD)
@usableFromInline
let O_SYMLINK: CInt = O_NOFOLLOW
#endif
@inlinable
var _O_SYMLINK: CInt { O_SYMLINK }

extension FileDescriptor.OpenOptions {
    /// Indicates that each write operation is synchronous.
    ///
    /// If this option is specified,
    /// each time you write to the file,
    /// the new data is written immediately and synchronously to the disk.
    ///
    /// The corresponding C constant is `O_SYNC`.
    @_alwaysEmitIntoClient
    public static var sync: FileDescriptor.OpenOptions {
        .init(rawValue: _O_SYNC)
    }
    
    @_alwaysEmitIntoClient
    @available(*, unavailable, renamed: "sync")
    @_disfavoredOverload
    public static var O_SYNC: FileDescriptor.OpenOptions {
        // O_SYNC is defined in compat.h in libsmb so available on all platforms
        sync
    }

#if !canImport(Darwin)
    /// Indicates that opening the file
    /// opens symbolic links instead of following them.
    ///
    /// If you specify this option
    /// and the file path you pass to
    /// <doc:FileDescriptor/open(_:_:options:permissions:retryOnInterrupt:)-2266j>
    /// is a symbolic link,
    /// then the link itself is opened instead of what it links to.
    ///
    /// The corresponding C constant is `O_SYMLINK`.
    @_alwaysEmitIntoClient
    public static var symlink: FileDescriptor.OpenOptions { .init(rawValue: _O_SYMLINK) }

    @_alwaysEmitIntoClient
    @available(*, unavailable, renamed: "symlink")
    public static var O_SYMLINK: FileDescriptor.OpenOptions { symlink }
#endif
}

final class SMB2FileHandle: @unchecked Sendable {
    private var client: SMB2Client
    private var handle: smb2fh?

    convenience init(forReadingAtPath path: String, includingAttributes: Bool = true, on client: SMB2Client) throws {
        let access: Access = includingAttributes ? [.readData, .fileReadAttributes] : .readData
        do {
            try self.init(path: path, desiredAccess: access, shareAccess: [.read, .write],
                          createDisposition: .open, createOptions: .nonDirectoryFile, on: client)
        } catch POSIXError.ENOLINK {
            // The native open can follow a relative link when the server stops on one.
            try self.init(path, .readOnly, on: client)
        }
    }

    convenience init(forUpdatingAtPath path: String, on client: SMB2Client) throws {
        try self.init(path, .readWrite, options: [.append] , on: client)
    }

    convenience init(forOverwritingOrCreatingAtPath path: String, on client: SMB2Client) throws {
        try self.init(writing: path, options: [.create, .truncate], on: client)
    }

    convenience init(forWritingAtPath path: String, on client: SMB2Client) throws {
        try self.init(writing: path, options: [], on: client)
    }
    
    convenience init(forCreatingIfNotExistsAtPath path: String, on client: SMB2Client) throws {
        try self.init(writing: path, options: [.create, .exclusiveCreate], on: client)
    }

    private convenience init(writing path: String, options: FileDescriptor.OpenOptions, on client: SMB2Client) throws {
        do {
            try self.init(path: path, desiredAccess: .writeData, shareAccess: [.read, .write],
                          createDisposition: .init(options: options), createOptions: .nonDirectoryFile, on: client)
        } catch POSIXError.ENOLINK {
            // libsmb2 resolves relative symlinks when the server stops on a path component.
            try self.init(path, .writeOnly, options: options, on: client)
        }
    }

    convenience init(
        path: String,
        opLock: OpLock = .none,
        impersonation: ImpersonationLevel = .impersonation,
        desiredAccess: Access = [.read, .write, .synchronize],
        fileAttributes: Attributes = [],
        shareAccess: ShareAccess = [.read, .write],
        createDisposition: CreateDisposition,
        createOptions: CreateOptions = [], since start: TimeInterval? = nil, on client: SMB2Client
    ) throws {
        try path.validateCString()
        var leaseData = opLock.leaseContext.map { Data($0.regions.joined()) } ?? .init()
        let (_, result) = try path.trimmedPath.withCString { path in
            try client.async_await_pdu(since: start, dataHandler: SMB2FileID.init) {
                context, cbPtr -> UnsafeMutablePointer<smb2_pdu>? in
                var req = smb2_create_request()
                req.requested_oplock_level = opLock.lockLevel
                req.impersonation_level = impersonation.rawValue
                req.desired_access = desiredAccess.rawValue
                req.file_attributes = fileAttributes.rawValue
                req.share_access = shareAccess.rawValue
                req.create_disposition = createDisposition.rawValue
                req.create_options = createOptions.rawValue
                req.name = path
                return leaseData.withUnsafeMutableBytes {
                    req.create_context = $0.count > 0 ? $0.baseAddress?.assumingMemoryBound(to: UInt8.self) : nil
                    req.create_context_length = UInt32($0.count)
                    return smb2_cmd_create_async(context, &req, SMB2Client.generic_handler, cbPtr)
                }
            }
        }
        try self.init(fileDescriptor: result.rawValue, on: client)
    }
    
    convenience init(
        path: String, _ mode: FileDescriptor.AccessMode,
        options: FileDescriptor.OpenOptions = .init(),
        lock: OpLock = .none,
        on client: SMB2Client
    ) throws {
        try self.init(
            path: path,
            opLock: lock,
            desiredAccess: .init(mode, options: options),
            shareAccess: .init(mode),
            createDisposition: .init(options: options),
            createOptions: .init(options: options),
            on: client
        )
    }

    init(fileDescriptor: smb2_file_id, on client: SMB2Client) throws {
        self.client = client
        var fileDescriptor = fileDescriptor
        self.handle = try client.withThreadSafeContext { context in
            if let handle = smb2_fh_from_file_id(context, &fileDescriptor) { return handle }
            // CREATE succeeded, but the native tracking list has no entry to sweep.
            do {
                let status = try client.async_await_pdu { context, callback in
                    var request = smb2_close_request()
                    request.file_id = fileDescriptor
                    return smb2_cmd_close_async(context, &request, SMB2Client.generic_handler, callback)
                }
                if status != SMB2_STATUS_SUCCESS { client.destroyContext() }
            } catch {
                client.destroyContext()
            }
            throw POSIXError(.ENOMEM)
        }
    }

    // This initializer does not support O_SYMLINK.
    private init(
        _ path: String, _ mode: FileDescriptor.AccessMode,
        options: FileDescriptor.OpenOptions = .init(),
        lock: OpLock = .none,
        on client: SMB2Client
    ) throws {
        try path.validateCString()
        let (_, handle) = try client.async_await(dataHandler: OpaquePointer.init) {
            context, cbPtr -> Int32 in
            let flags = mode.rawValue | options.rawValue
            var leaseKey = lock.leaseContext.map { Data(value: $0.key) } ?? Data()
            return leaseKey.withUnsafeMutableBytes {
                smb2_open_async_with_oplock_or_lease(
                    context, path.trimmedPath, flags,
                    lock.lockLevel, lock.leaseState.rawValue,
                    !$0.isEmpty ? $0.baseAddress : nil,
                    SMB2Client.generic_handler, cbPtr
                )
            }
        }
        self.client = client
        self.handle = handle
    }

    func close(requireAcknowledgement: Bool = false, since start: TimeInterval? = nil) throws {
        try client.withLockedContext { context in
            guard let handle = self.handle else { return }
            if let start { try client.checkDeadline(since: start) }
            self.handle = nil
            guard context != nil else {
                // Teardown already freed this handle, but cannot confirm a remote mutation.
                if requireAcknowledgement { throw POSIXError(.ENOTCONN) }
                return
            }
            do {
                _ = try client.async_await(since: start) { context, cbPtr in
                    smb2_close_async(context, handle, SMB2Client.generic_handler, cbPtr)
                }
            } catch {
                // A rejected or unconfirmed CLOSE must not leave a live session holding the file.
                client.destroyContext()
                throw error
            }
        }
    }

    func deleteAndClose() throws {
        try setInfo(smb2_file_disposition_info(delete_pending: 1), infoClass: .disposition)
        try close(requireAcknowledgement: true)
    }

    func fstat() throws -> smb2_stat_64 {
        // The C compound is safe since the fork's pending-refcount fix: any
        // reply order completes exactly once, and a late attribute-tag reply
        // is applied at completion, so the file type is always final.
        var st = smb2_stat_64()
        try withUnsafeMutablePointer(to: &st) { output in
            try client.awaitMetadata { context, callback, cbPtr in
                smb2_fstat_async(context, try handle.unwrap(), output, callback, cbPtr)
            }
        }
        return st
    }

    /// The server expands short names and returns the spelling stored on disk.
    func normalizedDirectoryPath() throws -> [String]? {
        let (status, name) = try client.async_await_pdu(dataHandler: { client, data -> String? in
            guard let data else { return nil }
            let reply = data.assumingMemoryBound(to: smb2_query_info_reply.self).pointee
            return try client.withThreadSafeContext { context in
                defer { smb2_free_data(context, reply.output_buffer) }
                let info = try reply.output_buffer.unwrap().assumingMemoryBound(to: smb2_file_name_info.self).pointee
                guard reply.output_buffer_length >= 4, info.file_name_length <= reply.output_buffer_length - 4
                else { throw POSIXError(.EIO) }
                // Samba can return a successful response with an empty name for the share root.
                guard info.file_name_length != 0 else { return nil }
                guard let pointer = info.name,
                      let name = String(validatingCString: UnsafeRawPointer(pointer).assumingMemoryBound(to: CChar.self)),
                      name.utf16.count * 2 == info.file_name_length else { throw POSIXError(.EIO) }
                return name
            }
        }) { context, callback in
            var request = smb2_query_info_request()
            request.info_type = UInt8(SMB2_0_INFO_FILE)
            request.file_info_class = UInt8(SMB2_FILE_NORMALIZED_NAME_INFORMATION)
            request.file_id = smb2_get_file_id(try self.handle.unwrap()).pointee
            request.output_buffer_length = 65_536
            return smb2_cmd_query_info_async(context, &request, { smb, status, data, callback in
                switch UInt32(bitPattern: status) {
                case SMB2_STATUS_INVALID_INFO_CLASS, SMB2_STATUS_INVALID_PARAMETER, SMB2_STATUS_NOT_SUPPORTED,
                     SMB2_STATUS_NOT_IMPLEMENTED, SMB2_STATUS_INVALID_DEVICE_REQUEST:
                    SMB2Client.generic_handler(smb, 0, nil, callback)
                default:
                    SMB2Client.generic_handler(smb, status, data, callback)
                }
            }, callback)
        }
        guard status == SMB2_STATUS_SUCCESS else { throw POSIXError(.EIO) }
        guard let name, name.hasPrefix("\\") || name.hasPrefix("/") else { return nil }
        return name.smbPathComponents
    }
    
    func setInfo<T>(_ value: T, type: InfoType = .file, infoClass: InfoClass) throws {
        try client.async_await_pdu {
            context, cbPtr -> UnsafeMutablePointer<smb2_pdu>? in
            var value = value
            // file_id is resolved here, under the context lock (the ioctl
            // pattern): the teardown sweep and a concurrent close free file
            // handles there, so touching `handle` outside the lock races them.
            let fileHandle = try self.handle.unwrap()
            return withUnsafeMutablePointer(to: &value) { buf in
                var req = smb2_set_info_request()
                req.file_id = smb2_get_file_id(fileHandle).pointee
                req.info_type = type.rawValue
                req.file_info_class = infoClass.rawValue
                req.input_data = .init(buf)
                return smb2_cmd_set_info_async(context, &req, SMB2Client.generic_handler, cbPtr)
            }
        }
    }
    
    func set(times: SMB2FileTimes, attributes: Attributes) throws {
        var data = Data()
        data.append(value: times.creation)
        data.append(value: times.access)
        data.append(value: times.write)
        data.append(value: times.change)
        data.append(value: attributes.rawValue)
        data.append(value: UInt32(0)) // Reserved
        try client.async_await_pdu { context, callback in
            var request = smb2_set_info_request()
            request.file_id = smb2_get_file_id(try self.handle.unwrap()).pointee
            request.info_type = InfoType.file.rawValue
            request.file_info_class = InfoClass.basic.rawValue
            request.buffer_length = UInt32(data.count)
            // Pass the exact 64-bit wire values. libsmb2's typed encoder uses
            // time_t and treats a Unix zero timeval as an omitted field.
            var previous: CInt = 0
            smb2_get_passthrough(context, &previous)
            smb2_set_passthrough(context, 1)
            defer { smb2_set_passthrough(context, previous) }
            return data.withUnsafeMutableBytes { bytes in
                request.input_data = bytes.baseAddress
                return smb2_cmd_set_info_async(context, &request, SMB2Client.generic_handler, callback)
            }
        }
    }

    func resize(to newSize: UInt64) throws {
        try client.async_await { context, cbPtr -> Int32 in
            smb2_ftruncate_async(
                context, try self.handle.unwrap(), newSize, SMB2Client.generic_handler, cbPtr)
        }
    }

    /// Chunk used when the server negotiated no sizes (zero): a single-credit
    /// amount, since the C layer bounds such requests by credits instead of by
    /// a negotiated size — never zero, which read loops would read as EOF.
    private static let unnegotiatedChunkSize = 64 * 1024

    var optimizedReadSize: Int {
        let size = (try? client.withThreadSafeContext(smb2_get_max_read_size)) ?? 0
        return size > 0 ? Int(clamping: size) : Self.unnegotiatedChunkSize
    }

    @discardableResult
    func seek(offset: Int64, from whence: FileDescriptor.SeekOrigin) throws -> Int64 {
        return try client.withThreadSafeContext { context in
            let result = smb2_lseek(context, try handle.unwrap(), offset, whence.rawValue, nil)
            try POSIXError.throwIfError(result, description: client.errorString)
            return result
        }
    }

    func read(length: Int = 0) throws -> Data {
        precondition(
            length <= UInt32.max, "Length bigger than UInt32.max can't be handled by libsmb2."
        )

        let count = length > 0 ? length : optimizedReadSize
        var buffer = Data(repeating: 0, count: count)
        let result = try buffer.withUnsafeMutableBytes { buffer in
            try client.async_await { context, cbPtr -> Int32 in
                smb2_read_async(
                    context, try self.handle.unwrap(), buffer.baseAddress, .init(buffer.count),
                    SMB2Client.generic_handler, cbPtr
                )
            }
        }
        return Data(buffer.prefix(Int(result)))
    }

    func read(toAbsoluteOffset offset: UInt64, length: Int = 0) throws -> Data {
        precondition(
            length <= UInt32.max, "Length bigger than UInt32.max can't be handled by libsmb2."
        )

        let count = length > 0 ? length : optimizedReadSize
        var buffer = Data(repeating: 0, count: count)
        let result = try buffer.withUnsafeMutableBytes { buffer in
            try client.async_await { context, cbPtr -> Int32 in
                smb2_pread_async(
                    context, try self.handle.unwrap(), buffer.baseAddress, .init(buffer.count),
                    offset, SMB2Client.generic_handler, cbPtr
                )
            }
        }
        // Copy like read(length:) does: a bare slice pins the whole chunk
        // buffer for as long as the caller holds the result.
        return Data(buffer.prefix(Int(result)))
    }

    static func optimizedWriteSize(on client: SMB2Client) -> Int {
        let size = (try? client.withThreadSafeContext(smb2_get_max_write_size)) ?? 0
        return size > 0 ? Int(clamping: size) : Self.unnegotiatedChunkSize
    }

    func write<DataType: DataProtocol>(data: DataType) throws -> Int {
        precondition(
            data.count <= Int32.max, "Data bigger than Int32.max can't be handled by libsmb2."
        )

        // Loop over short writes: libsmb2 caps each Write at the negotiated
        // size and reports the accepted count.
        var written = 0
        try Data(data).withUnsafeBytes { buffer in
            while written < buffer.count {
                let base = buffer.baseAddress!.advanced(by: written)
                let result = try client.async_await { context, cbPtr -> Int32 in
                    smb2_write_async(
                        context, try self.handle.unwrap(), base, .init(buffer.count - written),
                        SMB2Client.generic_handler, cbPtr
                    )
                }
                // A server that accepts a non-empty Write but reports zero
                // bytes written would spin this loop forever (each round
                // trip satisfies the timeout); treat it as an error.
                guard result > 0 else {
                    throw POSIXError(.ioError, description: "Server reported zero bytes written.")
                }
                written += Int(result)
            }
        }
        return written
    }

    func write(toAbsoluteOffset offset: UInt64, data: Data) throws -> Int {
        precondition(
            data.count <= Int32.max, "Data bigger than Int32.max can't be handled by libsmb2."
        )

        var written = 0
        try data.withUnsafeBytes { buffer in
            while written < buffer.count {
                guard offset <= UInt64.max - UInt64(written) else {
                    throw POSIXError(.invalidArgument, description: "Write offset overflows.")
                }
                let base = buffer.baseAddress!.advanced(by: written)
                let result = try client.async_await { context, cbPtr -> Int32 in
                    smb2_pwrite_async(
                        context, try self.handle.unwrap(), base, .init(buffer.count - written),
                        offset + UInt64(written), SMB2Client.generic_handler, cbPtr
                    )
                }
                guard result > 0 else {
                    throw POSIXError(.ioError, description: "Server reported zero bytes written.")
                }
                written += Int(result)
            }
        }
        return written
    }

    func fsync() throws {
        try client.async_await { context, cbPtr -> Int32 in
            smb2_fsync_async(context, try self.handle.unwrap(), SMB2Client.generic_handler, cbPtr)
        }
    }

    /// Requests an SMB2 server-side-copy resume key for this open file.
    func requestResumeKey() throws -> smb2_srv_copychunk_resume_key {
        let (_, key) = try client.async_await(
            dataHandler: { client, ptr -> smb2_srv_copychunk_resume_key in
                let key = try ptr.unwrap()
                    .assumingMemoryBound(to: smb2_srv_copychunk_resume_key.self).pointee
                try client.withThreadSafeContext { smb2_free_data($0, ptr) }
                return key
            }
        ) { context, cbPtr -> Int32 in
            guard let handle = try? handle.unwrap() else {
                return -Int32(POSIXErrorCode.EIO.rawValue)
            }
            return smb2_request_resume_key_async(context, handle, SMB2Client.generic_handler, cbPtr)
        }
        return key
    }

    /// Returns a smaller server limit if the request was rejected before copying any data.
    func copyChunk(_ chunk: smb2_srv_copychunk, resumeKey: smb2_srv_copychunk_resume_key) throws -> UInt32? {
        let (status, reply) = try withUnsafePointer(to: resumeKey) { key in
            try withUnsafePointer(to: chunk) { chunk in
                try client.async_await(dataHandler: { _, ptr in
                    try ptr.unwrap().assumingMemoryBound(to: smb2_srv_copychunk_reply.self).pointee
                }) { context, callback in
                    smb2_copychunk_async(context, UInt32(SMB2_FSCTL_SRV_COPYCHUNK_WRITE), key,
                                         try self.handle.unwrap(), chunk, 1, { smb, status, output, callback in
                        defer { smb2_free_data(smb, output) }
                        // A positive EINVAL passes the typed limits to Swift's data handler.
                        // An ordinary error has no limits and follows the usual errno path.
                        let hasLimits = status == -EINVAL && output != nil &&
                            UInt32(bitPattern: smb2_get_nterror(smb)) == SMB2_STATUS_INVALID_PARAMETER
                        SMB2Client.generic_handler(smb, hasLimits ? EINVAL : status, output, callback)
                    }, callback)
                }
            }
        }
        if status == EINVAL {
            guard let limit = reply.smallerCopyLength(than: chunk.length) else { throw POSIXError(.EINVAL) }
            return limit
        }
        guard status == 0, reply.chunks_written == 1, reply.total_bytes_written == chunk.length else {
            throw POSIXError(.ioError, description: "Server did not confirm the complete copy.")
        }
        return nil
    }

    /// Appends one wire page in server order and releases its C entries before the next request.
    func readDirectoryPage(into entries: inout [SMB2DirectoryEntry], limit: Int, since start: TimeInterval) throws -> Bool {
        let remaining = limit - entries.count
        // Even with a tiny remaining budget, leave space for a maximum-length name.
        let byteLimit = UInt32(max(4096, min(remaining, 131_072) * 80))
        let (status, page) = try client.async_await_pdu(since: start, dataHandler: { client, pointer -> [SMB2DirectoryEntry] in
            guard let pointer else { return [] }
            guard remaining > 0 else { throw POSIXError(.EFBIG) }
            return try client.withThreadSafeContext { context in
                var dir: UnsafeMutablePointer<smb2dir>?
                let reply = pointer.assumingMemoryBound(to: smb2_query_directory_reply.self)
                guard reply.pointee.output_buffer_length <= byteLimit else { throw POSIXError(.EIO) }
                let result = amsmb2_decode_directory_page(context, reply, &dir)
                try POSIXError.throwIfError(result, description: client.errorString)
                defer { smb2_closedir(context, dir) }
                var page = [SMB2DirectoryEntry]()
                while let entry = smb2_readdir(context, dir)?.pointee {
                    guard page.count < remaining else { throw POSIXError(.EFBIG) }
                    guard let name = String(validatingCString: try entry.name.unwrap()),
                          !name.isEmpty, name.rangeOfCharacter(from: .pathSeparator) == nil else {
                        throw POSIXError(.EIO)
                    }
                    page.append(.init(name: name, st: entry.st))
                }
                return page
            }
        }) { context, callback in
            var request = smb2_query_directory_request()
            request.file_information_class = UInt8(SMB2_FILE_ID_FULL_DIRECTORY_INFORMATION)
            request.file_id = smb2_get_file_id(try self.handle.unwrap()).pointee
            request.output_buffer_length = min(byteLimit, amsmb2_directory_page_size(context))
            return "*".withCString { name in
                request.name = name
                return smb2_cmd_query_directory_async(context, &request, { smb, status, data, callback in
                    SMB2Client.generic_handler(smb, status, status == 0 ? data : nil, callback)
                }, callback)
            }
        }
        if status == SMB2_STATUS_NO_MORE_FILES { return false }
        guard status == SMB2_STATUS_SUCCESS, !page.isEmpty else { throw POSIXError(.EIO) }
        // The native decoder prepends each entry.
        entries.append(contentsOf: page.reversed())
        return true
    }

    func changeNotify(for type: SMB2FileChangeType) throws -> [SMB2FileChangeInfo] {
        let (_, result) = try client.async_await(dataHandler: [SMB2FileChangeInfo].init) { context, dataPtr in
            smb2_notify_change_filehandle_async(
                context, try handle.unwrap(),
                UInt16(type.contains([.recursive]) ? SMB2_CHANGE_NOTIFY_WATCH_TREE : 0),
                type.completionFilter,
                0,
                SMB2Client.generic_handler,
                dataPtr
            )
        }
        return result
    }

    func setReparsePoint(_ reparse: IOCtl.SymbolicLinkReparse) throws {
        var input = Data(reparse.regions.joined())
        // The IOCTL PDU borrows its input until the exchange completes.
        _ = try input.withUnsafeMutableBytes { buffer in
            try client.async_await_pdu(dataHandler: { client, replyPointer in
                let reply = try replyPointer.unwrap().assumingMemoryBound(to: smb2_ioctl_reply.self)
                try client.withThreadSafeContext { smb2_free_data($0, reply.pointee.output) }
            }) { context, cbPtr in
                var request = smb2_ioctl_request()
                request.ctl_code = UInt32(SMB2_FSCTL_SET_REPARSE_POINT)
                request.file_id = smb2_get_file_id(try self.handle.unwrap()).pointee
                request.input_count = UInt32(buffer.count)
                request.input = buffer.baseAddress
                request.flags = UInt32(SMB2_0_IOCTL_IS_FSCTL)
                return smb2_cmd_ioctl_async(context, &request, SMB2Client.generic_handler, cbPtr)
            }
        }
    }
}

extension smb2_srv_copychunk_reply {
    func smallerCopyLength(than attempted: UInt32) -> UInt32? {
        let limit = min(chunk_bytes_written, total_bytes_written)
        guard chunks_written > 0, limit > 0, limit < attempted else { return nil }
        return limit
    }
}

extension SMB2FileHandle {

    
    struct Attributes: OptionSet, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        static let readonly = Self(rawValue: SMB2_FILE_ATTRIBUTE_READONLY)
        static let hidden = Self(rawValue: SMB2_FILE_ATTRIBUTE_HIDDEN)
        static let system = Self(rawValue: SMB2_FILE_ATTRIBUTE_SYSTEM)
        static let directory = Self(rawValue: SMB2_FILE_ATTRIBUTE_DIRECTORY)
        static let archive = Self(rawValue: SMB2_FILE_ATTRIBUTE_ARCHIVE)
        static let normal = Self(rawValue: SMB2_FILE_ATTRIBUTE_NORMAL)
        static let temporary = Self(rawValue: SMB2_FILE_ATTRIBUTE_TEMPORARY)
        static let sparseFile = Self(rawValue: SMB2_FILE_ATTRIBUTE_SPARSE_FILE)
        static let reparsePoint = Self(rawValue: SMB2_FILE_ATTRIBUTE_REPARSE_POINT)
        static let compressed = Self(rawValue: SMB2_FILE_ATTRIBUTE_COMPRESSED)
        static let offline = Self(rawValue: SMB2_FILE_ATTRIBUTE_OFFLINE)
        static let notContentIndexed = Self(rawValue: SMB2_FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
        static let encrypted = Self(rawValue: SMB2_FILE_ATTRIBUTE_ENCRYPTED)
        static let integrityStream = Self(rawValue: SMB2_FILE_ATTRIBUTE_INTEGRITY_STREAM)
        static let noScrubData = Self(rawValue: SMB2_FILE_ATTRIBUTE_NO_SCRUB_DATA)
    }
    
    struct LeaseState: OptionSet, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        static let none = Self(rawValue: SMB2_LEASE_NONE)
        static let readCaching = Self(rawValue: SMB2_LEASE_READ_CACHING)
        static let handleCaching = Self(rawValue: SMB2_LEASE_HANDLE_CACHING)
        static let writeCaching = Self(rawValue: SMB2_LEASE_WRITE_CACHING)
    }
    
    enum OpLock: Sendable {
        case none
        case ii
        case exclusive
        case batch
        case lease(state: LeaseState, key: UUID)
        
        var lockLevel: UInt8 {
            switch self {
            case .none:
                .init(SMB2_OPLOCK_LEVEL_NONE)
            case .ii:
                .init(SMB2_OPLOCK_LEVEL_II)
            case .exclusive:
                .init(SMB2_OPLOCK_LEVEL_EXCLUSIVE)
            case .batch:
                .init(SMB2_OPLOCK_LEVEL_BATCH)
            case .lease:
                .init(SMB2_OPLOCK_LEVEL_LEASE)
            }
        }
        
        var leaseState: LeaseState {
            switch self {
            case .lease(let state, _):
                state
            default:
                .none
            }
        }
        
        var leaseContext: CreateLeaseContext? {
            switch self {
            case .lease(let state, let key):
                .init(state: state, key: key)
            default:
                nil
            }
        }
    }
    
    struct ImpersonationLevel: RawRepresentable, Hashable, Sendable {
        var rawValue: UInt32
        
        static let anonymous = Self(rawValue: SMB2_IMPERSONATION_ANONYMOUS)
        static let identification = Self(rawValue: SMB2_IMPERSONATION_IDENTIFICATION)
        static let impersonation = Self(rawValue: SMB2_IMPERSONATION_IMPERSONATION)
        static let delegate = Self(rawValue: SMB2_IMPERSONATION_DELEGATE)
    }
    
    struct Access: OptionSet, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        init(_ mode: FileDescriptor.AccessMode, options: FileDescriptor.OpenOptions) {
            switch mode {
            case .readWrite:
                self = [.read, .write, .delete]
            case .writeOnly:
                self = [.write, .delete]
            default:
                self = [.read]
            }
            if options.contains(.sync) {
                insert(.synchronize)
            }
        }
        
        /* Access mask common to all objects */
        static let fileReadEA = Self(rawValue: SMB2_FILE_READ_EA)
        static let fileWriteEA = Self(rawValue: SMB2_FILE_WRITE_EA)
        static let fileDeleteChild = Self(rawValue: SMB2_FILE_DELETE_CHILD)
        static let fileReadAttributes = Self(rawValue: SMB2_FILE_READ_ATTRIBUTES)
        static let fileWriteAttributes = Self(rawValue: SMB2_FILE_WRITE_ATTRIBUTES)
        static let delete = Self(rawValue: SMB2_DELETE)
        static let readControl = Self(rawValue: SMB2_READ_CONTROL)
        static let writeDACL = Self(rawValue: SMB2_WRITE_DACL)
        static let writeOwner = Self(rawValue: SMB2_WRITE_OWNER)
        static let synchronize = Self(rawValue: SMB2_SYNCHRONIZE)
        static let acessSystemSecurity = Self(rawValue: SMB2_ACCESS_SYSTEM_SECURITY)
        static let maximumAllowed = Self(rawValue: SMB2_MAXIMUM_ALLOWED)
        static let genericAll = Self(rawValue: SMB2_GENERIC_ALL)
        static let genericExecute = Self(rawValue: SMB2_GENERIC_EXECUTE)
        static let genericWrite = Self(rawValue: SMB2_GENERIC_WRITE)
        static let genericRead = Self(rawValue: SMB2_GENERIC_READ)
        
        /* Access mask unique for file/pipe/printer */
        static let readData = Self(rawValue: SMB2_FILE_READ_DATA)
        static let writeData = Self(rawValue: SMB2_FILE_WRITE_DATA)
        static let appendData = Self(rawValue: SMB2_FILE_APPEND_DATA)
        static let execute = Self(rawValue: SMB2_FILE_EXECUTE)
        
        /* Access mask unique for directories */
        static let listDirectory = Self(rawValue: SMB2_FILE_LIST_DIRECTORY)
        static let addFile = Self(rawValue: SMB2_FILE_ADD_FILE)
        static let addSubdirectory = Self(rawValue: SMB2_FILE_ADD_SUBDIRECTORY)
        static let traverse = Self(rawValue: SMB2_FILE_TRAVERSE)
        
        static let read: Access = [.readData, .readAttributes]
        static let write: Access = [.writeData, .appendData, .fileWriteAttributes, .fileWriteEA, .readControl]
        static let executeList: Access = [.execute, .readAttributes]
        
        private static let readAttributes: Access = [.fileReadAttributes, .fileReadEA, .readControl]
    }
    
    struct ShareAccess: OptionSet, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        init(_ mode: FileDescriptor.AccessMode) {
            switch mode {
            case .readWrite:
                self = [.read, .write]
            case .writeOnly:
                self = [.write]
            default:
                self = [.read]
            }
        }
        
        static let read = Self(rawValue: SMB2_FILE_SHARE_READ)
        static let write = Self(rawValue: SMB2_FILE_SHARE_WRITE)
        static let delete = Self(rawValue: SMB2_FILE_SHARE_DELETE)
    }
    
    struct CreateDisposition: RawRepresentable, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        init(options: FileDescriptor.OpenOptions) {
            if options.contains(.create) {
                if options.contains(.exclusiveCreate) {
                    self = .create
                } else if options.contains(.truncate) {
                    self = .overwriteIfExists
                } else {
                    self = .openIfExists
                }
            } else {
                if options.contains(.truncate) {
                    self = .overwrite
                } else {
                    self = .open
                }
            }
        }
        
        /// If the file already exists, supersede it. Otherwise, create the file.
        /// This value SHOULD NOT be used for a printer object.
        static let supersede = Self(rawValue: SMB2_FILE_SUPERSEDE)
        
        /// If the file already exists, return success; otherwise, fail the operation.
        /// MUST NOT be used for a printer object.
        static let open = Self(rawValue: SMB2_FILE_OPEN)
        
        /// If the file already exists, fail the operation; otherwise, create the file.
        static let create = Self(rawValue: SMB2_FILE_CREATE)
        
        /// Open the file if it already exists; otherwise, create the file.
        /// This value SHOULD NOT be used for a printer object.
        static let openIfExists = Self(rawValue: SMB2_FILE_OPEN_IF)
        
        /// Overwrite the file if it already exists; otherwise, fail the operation.
        /// MUST NOT be used for a printer object.
        static let overwrite = Self(rawValue: SMB2_FILE_OVERWRITE)
        
        /// Overwrite the file if it already exists; otherwise, create the file.
        /// This value SHOULD NOT be used for a printer object.
        static let overwriteIfExists = Self(rawValue: SMB2_FILE_OVERWRITE_IF)
    }
    
    struct CreateOptions: OptionSet, Sendable {
        var rawValue: UInt32
        
        init(rawValue: UInt32) {
            self.rawValue = rawValue
        }
        
        init(options: FileDescriptor.OpenOptions) {
            self = []
            if options.contains(.directory) {
                insert(.directoryFile)
            }
            // FILE_NO_INTERMEDIATE_BUFFERING is invalid on directories
            // per MS-FSCC §2.1.5.1; Windows enforces this strictly and
            // rejects the CREATE with STATUS_INVALID_PARAMETER when
            // both FILE_DIRECTORY_FILE and FILE_NO_INTERMEDIATE_BUFFERING
            // are present on the same open. Suppress the buffering flag
            // when O_DIRECTORY is also set so callers don't have to
            // remember the constraint at every directory open site.
            if options.contains(.sync) && !options.contains(.directory) {
                insert(.noIntermediateBuffering)
            }
            if options.contains(.symlink) {
                insert(.openReparsePoint)
            }
        }
        
        static let directoryFile = Self(rawValue: SMB2_FILE_DIRECTORY_FILE)
        static let writeThrough = Self(rawValue: SMB2_FILE_WRITE_THROUGH)
        static let sequentialOnly = Self(rawValue: SMB2_FILE_SEQUENTIAL_ONLY)
        static let noIntermediateBuffering = Self(rawValue: SMB2_FILE_NO_INTERMEDIATE_BUFFERING)
        static let synchronousIOAlert = Self(rawValue: SMB2_FILE_SYNCHRONOUS_IO_ALERT)
        static let synchronousIONonAlert = Self(rawValue: SMB2_FILE_SYNCHRONOUS_IO_NONALERT)
        static let nonDirectoryFile = Self(rawValue: SMB2_FILE_NON_DIRECTORY_FILE)
        static let completeIfOplocked = Self(rawValue: SMB2_FILE_COMPLETE_IF_OPLOCKED)
        static let noEAKnowledge = Self(rawValue: SMB2_FILE_NO_EA_KNOWLEDGE)
        static let randomAccess = Self(rawValue: SMB2_FILE_RANDOM_ACCESS)
        static let deleteOnClose = Self(rawValue: SMB2_FILE_DELETE_ON_CLOSE)
        static let openByFileID = Self(rawValue: SMB2_FILE_OPEN_BY_FILE_ID)
        static let openForBackupIntent = Self(rawValue: SMB2_FILE_OPEN_FOR_BACKUP_INTENT)
        static let noCompression = Self(rawValue: SMB2_FILE_NO_COMPRESSION)
        static let openRemoteInstance = Self(rawValue: SMB2_FILE_OPEN_REMOTE_INSTANCE)
        static let openRequiringOplock = Self(rawValue: SMB2_FILE_OPEN_REQUIRING_OPLOCK)
        static let disallowExclusive = Self(rawValue: SMB2_FILE_DISALLOW_EXCLUSIVE)
        static let reserveOpfilter = Self(rawValue: SMB2_FILE_RESERVE_OPFILTER)
        static let openReparsePoint = Self(rawValue: SMB2_FILE_OPEN_REPARSE_POINT)
        static let openNoRecall = Self(rawValue: SMB2_FILE_OPEN_NO_RECALL)
        static let openForFreeSpaceQuery = Self(rawValue: SMB2_FILE_OPEN_FOR_FREE_SPACE_QUERY)
    }
    
    struct CreateLeaseContext: EncodableArgument {
        typealias Element = UInt8

        private static let headerLength = 24

        /// The create-context name is defined in network byte order
        /// ([MS-SMB2] 2.2.13.2), unlike every other SMB2 integer field.
        private static let name: [UInt8] = [0x52, 0x71, 0x4c, 0x73] // "RqLs"

        var state: LeaseState
        var key: UUID
        var parentKey: UUID?

        var regions: [Data] {
            // Without a parent key this is a plain V1 lease context
            // (DataLength 32); with one it is the V2 form (DataLength 52) —
            // the two share the "RqLs" name and are told apart only by
            // DataLength. V1 requires LeaseFlags to be 0.
            let isV2 = parentKey != nil
            let dataLength: UInt32 = isV2 ? 52 : UInt32(SMB2_CREATE_REQUEST_LEASE_SIZE)
            return [
                .init(value: 0 as UInt32), // chain offset
                .init(value: 16 as UInt16), // name offset
                .init(value: 4 as UInt16), // name length
                .init(value: 0 as UInt16), // reserved
                .init(value: UInt16(Self.headerLength)), // data offset
                .init(value: dataLength),
                .init(Self.name),
                .init(value: 0 as UInt32), // reserved
                .init(value: key),
                .init(value: state.rawValue),
                .init(value: isV2 ? 0x0000_0004 : 0 as UInt32), // LeaseFlags
                .init(value: 0 as UInt64), // LeaseDuration
            ] + (isV2 ? [
                .init(value: parentKey ?? .zero),
                .init(value: 4 as UInt16), // Epoch
                .init(value: 0 as UInt16), // Reserved
            ] : [])
        }

        init(state: LeaseState, key: UUID, parentKey: UUID? = nil) {
            self.state = state
            self.key = key
            self.parentKey = parentKey
        }
    }

    struct InfoType: RawRepresentable, Sendable {
        var rawValue: UInt8
        
        init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        static let file = Self(rawValue: SMB2_0_INFO_FILE)
        static let fileSystem = Self(rawValue: SMB2_0_INFO_FILESYSTEM)
        static let security = Self(rawValue: SMB2_0_INFO_SECURITY)
        static let quota = Self(rawValue: SMB2_0_INFO_QUOTA)
    }
    
    struct InfoClass: RawRepresentable, Sendable {
        var rawValue: UInt8
        
        init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        static let directory = Self(rawValue: SMB2_FILE_DIRECTORY_INFORMATION)
        static let fullDirectory = Self(rawValue: SMB2_FILE_FULL_DIRECTORY_INFORMATION)
        static let bothDirectory = Self(rawValue: SMB2_FILE_BOTH_DIRECTORY_INFORMATION)
        static let basic = Self(rawValue: SMB2_FILE_BASIC_INFORMATION)
        static let standard = Self(rawValue: SMB2_FILE_STANDARD_INFORMATION)
        static let `internal` = Self(rawValue: SMB2_FILE_INTERNAL_INFORMATION)
        static let extendedAttribute = Self(rawValue: SMB2_FILE_EA_INFORMATION)
        static let access = Self(rawValue: SMB2_FILE_ACCESS_INFORMATION)
        static let name = Self(rawValue: SMB2_FILE_NAME_INFORMATION)
        static let rename = Self(rawValue: SMB2_FILE_RENAME_INFORMATION)
        static let link = Self(rawValue: SMB2_FILE_LINK_INFORMATION)
        static let named = Self(rawValue: SMB2_FILE_NAMES_INFORMATION)
        static let disposition = Self(rawValue: SMB2_FILE_DISPOSITION_INFORMATION)
        static let position = Self(rawValue: SMB2_FILE_POSITION_INFORMATION)
        static let fullExtendedAttribute = Self(rawValue: SMB2_FILE_FULL_EA_INFORMATION)
        static let mode = Self(rawValue: SMB2_FILE_MODE_INFORMATION)
        static let alignment = Self(rawValue: SMB2_FILE_ALIGNMENT_INFORMATION)
        static let all = Self(rawValue: SMB2_FILE_ALL_INFORMATION)
        static let endOfFile = Self(rawValue: SMB2_FILE_END_OF_FILE_INFORMATION)
        static let alternativeName = Self(rawValue: SMB2_FILE_ALTERNATE_NAME_INFORMATION)
        static let objectID = Self(rawValue: SMB2_FILE_OBJECT_ID_INFORMATION)
        static let attributeTag = Self(rawValue: SMB2_FILE_ATTRIBUTE_TAG_INFORMATION)
        static let normalizedName = Self(rawValue: SMB2_FILE_NORMALIZED_NAME_INFORMATION)
        static let id = Self(rawValue: SMB2_FILE_ID_INFORMATION)
    }
}

extension RawRepresentable where RawValue == UInt32 {
    init(rawValue: Int32) {
        self.init(rawValue: .init(bitPattern: rawValue))!
    }
}

extension RawRepresentable where RawValue: BinaryInteger {
    init(rawValue: Int32) {
        self.init(rawValue: .init(truncatingIfNeeded: rawValue))!
    }
}

extension smb2_stat_64 {
    struct ResourceType: RawRepresentable, Hashable, Sendable {
        var rawValue: UInt32
        
        static let file = Self(rawValue: SMB2_TYPE_FILE)
        static let directory = Self(rawValue: SMB2_TYPE_DIRECTORY)
        static let link = Self(rawValue: SMB2_TYPE_LINK)
        
        var urlResourceType: URLFileResourceType {
            switch self {
            case .directory:
                .directory
            case .file:
                .regular
            case .link:
                .symbolicLink
            default:
                .unknown
            }
        }
    }
    
    var resourceType: ResourceType {
        .init(rawValue: smb2_type)
    }
    
    var isDirectory: Bool {
        resourceType == .directory
    }

    func populateResourceValue(_ dic: inout [URLResourceKey: any Sendable]) {
        dic.reserveCapacity(11 + dic.count)
        dic[.fileSizeKey] = NSNumber(value: smb2_size)
        dic[.linkCountKey] = NSNumber(value: smb2_nlink)
        dic[.documentIdentifierKey] = NSNumber(value: smb2_ino)
        dic[.fileResourceTypeKey] = resourceType.urlResourceType
        dic[.isDirectoryKey] = NSNumber(value: resourceType == .directory)
        dic[.isRegularFileKey] = NSNumber(value: resourceType == .file)
        dic[.isSymbolicLinkKey] = NSNumber(value: resourceType == .link)
        // Report the DOS flags setAttributes can change, so a round trip
        // through this API is observable (absent = flag not set).
        if smb2_attributes & UInt32(SMB2_FILE_ATTRIBUTE_READONLY) != 0 {
            dic[.isUserImmutableKey] = true
        }
        if smb2_attributes & UInt32(SMB2_FILE_ATTRIBUTE_SYSTEM) != 0 {
            dic[.isSystemImmutableKey] = true
        }
        if smb2_attributes & UInt32(SMB2_FILE_ATTRIBUTE_HIDDEN) != 0 {
            dic[.isHiddenKey] = true
        }

        dic[.contentModificationDateKey] = Date(smb2Seconds: smb2_mtime, nanoseconds: smb2_mtime_nsec)
        dic[.attributeModificationDateKey] = Date(smb2Seconds: smb2_ctime, nanoseconds: smb2_ctime_nsec)
        dic[.contentAccessDateKey] = Date(smb2Seconds: smb2_atime, nanoseconds: smb2_atime_nsec)
        dic[.creationDateKey] = Date(smb2Seconds: smb2_btime, nanoseconds: smb2_btime_nsec)
    }
}

extension UUID {
    static let zero = UUID(uuid: uuid_t(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
}
