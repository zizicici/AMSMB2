import Foundation

enum SMBFileTransfer {
    typealias ReadProgressHandler = SMB2FileOperations.ReadProgressHandler
    typealias WriteProgressHandler = SMB2FileOperations.WriteProgressHandler

    static func read(
        client: SMB2Client, path: String, range: Range<Int64> = 0..<Int64.max,
        to destination: SMB2DownloadDestination, progress: ReadProgressHandler
    ) throws {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? file.close() }
        let filesize = Int64(clamping: try file.fstat().smb2_size)
        // Both operands are non-negative here (int64Range clamps negative
        // lower bounds to 0), so the subtraction cannot overflow.
        let length = range.upperBound - range.lowerBound
        let size = min(length, filesize - range.lowerBound)

        if size > 0 { try file.seek(offset: range.lowerBound, from: .start) }
        try destination.copyContents(length: size, chunkSize: file.optimizedReadSize,
                                     read: file.read(length:), progress: progress)
    }

    static func uploadChunkSize(_ requested: Int = 0, client: SMB2Client) -> Int {
        min(requested > 0 ? requested : SMB2FileHandle.optimizedWriteSize(on: client), 16 << 20)
    }

    static func write(client: SMB2Client, data: Data, toPath: String, offset: Int64? = nil, progress: WriteProgressHandler) throws {
        let length = Self.uploadChunkSize(client: client)
        try write(client: client, toPath: toPath, offset: offset, progress: progress) { position in
            data.dropFirst(Int(position)).prefix(length)
        }
    }

    static func write(
        client: SMB2Client, toPath: String, offset: Int64? = nil, overwrite: Bool = false,
        progress: WriteProgressHandler, next: (UInt64) throws -> Data,
        atEnd: (UInt64) -> Bool = { _ in false }
    ) throws {
        // A first source error must leave an existing destination untouched.
        var chunk = try next(0)
        let file: SMB2FileHandle
        if offset != nil {
            file = try SMB2FileHandle(forWritingAtPath: toPath, on: client)
        } else if overwrite {
            file = try SMB2FileHandle(forWritingOrCreatingAtPath: toPath, on: client)
        } else {
            file = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        }
        defer { try? file.close() }
        if let offset { try file.resize(to: UInt64(offset)) }

        var totalWritten: UInt64 = 0
        var complete = true
        while !chunk.isEmpty {
            let written = try file.write(toAbsoluteOffset: UInt64(offset ?? 0) + totalWritten, data: chunk)
            totalWritten += UInt64(written)
            if progress?(Int64(totalWritten)) == false {
                complete = atEnd(totalWritten)
                break
            }
            chunk = Data()
            chunk = try next(totalWritten)
        }
        // An unwritten tail can also belong to the source through another name.
        if overwrite, complete {
            try file.resize(to: totalWritten)
        }
        try file.fsync()
        try file.close(requireAcknowledgement: true)
    }
}


/// The stream's serial queue owns the file handle, offset and terminal state.
final class SMB2StreamReadCursor: @unchecked Sendable {
    let session: SMBSessionLifetime?
    let path: String
    let upperBound: Int64
    var file: SMB2FileHandle?
    var offset: Int64
    var finished = false

    init(session: SMBSessionLifetime?, path: String, offset: Int64, upperBound: Int64) {
        self.session = session
        self.path = path
        self.offset = offset
        self.upperBound = upperBound
    }

    func finish() {
        finished = true
        let open = file
        file = nil
        try? open?.close()
    }

    deinit {
        // Bind cleanup to the same session before dropping the cursor. A graceful
        // close already in progress will release the remaining native handles.
        guard let file, let session, (try? session.begin()) != nil else { return }
        session.client.enqueueNative {
            defer { session.operations.leave() }
            try? file.close()
        }
    }

    func nextChunk() throws -> Data? {
        guard !finished, offset < upperBound else {
            finish()
            return nil
        }
        do {
            guard let session else { throw POSIXError(.ENOTCONN) }
            try session.begin()
            defer { session.operations.leave() }
            let client = session.client
            let handle: SMB2FileHandle
            if let file {
                handle = file
            } else {
                handle = try SMB2FileHandle(forReadingAtPath: path, includingAttributes: false, on: client)
                file = handle
                try handle.seek(offset: offset, from: .start)
            }
            // Read optimal read size, or less if less is remaining.
            let remainingLength = upperBound - offset
            let optimizedReadSize = handle.optimizedReadSize
            let length = remainingLength < optimizedReadSize ? Int(remainingLength) : optimizedReadSize
            let data = try handle.read(length: length)
            if data.isEmpty {
                finish()
                return nil
            }
            offset += Int64(data.count)
            if offset >= upperBound { finish() }
            return data
        } catch {
            finish()
            throw error
        }
    }
}
