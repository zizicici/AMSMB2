import Foundation

/// Tracks the byte range reported at OPEN across short reads and progress callbacks.
struct SMBTransferRange {
    var offset: Int64 = 0
    let end: Int64

    func nextLength(upTo limit: Int) -> Int {
        guard offset < end else { return 0 }
        return Int(min(end - offset, Int64(limit)))
    }

    mutating func read(upTo limit: Int, requireFullLength: Bool = false, using read: (Int) throws -> Data)
        throws -> (offset: Int64, data: Data)?
    {
        let length = nextLength(upTo: limit)
        guard length > 0 else { return nil }
        let data = try read(length)
        guard !data.isEmpty else {
            if requireFullLength {
                throw POSIXError(.ioError, description: "The remote file ended before its reported size.")
            }
            return nil
        }
        let start = offset
        offset += Int64(data.count)
        return (start, data)
    }
}

enum SMBFileTransfer {
    typealias ReadProgressHandler = SMB2FileOperations.ReadProgressHandler
    typealias WriteProgressHandler = SMB2FileOperations.WriteProgressHandler
    typealias DataInput = (data: Data, progress: WriteProgressHandler)

    static func read(
        client: SMB2Client, path: String, range: Range<Int64> = 0..<Int64.max,
        to destination: SMB2DownloadDestination, progress: () throws -> ReadProgressHandler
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
                                     read: file.read(length:), progress: progress())
    }

    static func uploadChunkSize(_ requested: Int = 0, client: SMB2Client) -> Int {
        min(requested > 0 ? requested : SMB2FileHandle.optimizedWriteSize(on: client), 16 << 20)
    }

    static func write(client: SMB2Client, input: () throws -> DataInput, toPath: String, offset: Int64? = nil) throws {
        let file = try offset == nil
            ? SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
            : SMB2FileHandle(forWritingAtPath: toPath, on: client)
        try withUploadFile(file) { file in
            // Keep the queued input cancellable until the remote OPEN has completed.
            let (data, progress) = try input()
            let length = uploadChunkSize(client: client)
            var chunk = data.prefix(length)
            if let offset { try file.resize(to: UInt64(offset)) }
            _ = try writeChunks(to: file, from: UInt64(offset ?? 0), chunk: &chunk, progress: progress) { written in
                data.dropFirst(Int(written)).prefix(length)
            }
        }
    }

    static func withUploadFile(_ file: SMB2FileHandle, write: (SMB2FileHandle) throws -> Void) throws {
        defer { try? file.close() }
        try write(file)
        try file.fsync()
        try file.close(requireAcknowledgement: true)
    }

    static func writeChunks(
        to file: SMB2FileHandle, from offset: UInt64 = 0, chunk: inout Data,
        progress: WriteProgressHandler, next: (UInt64) throws -> Data
    ) throws -> (bytes: UInt64, reachedEOF: Bool) {
        var written: UInt64 = 0
        while !chunk.isEmpty {
            written += UInt64(try file.write(toAbsoluteOffset: offset + written, data: chunk))
            if progress?(Int64(written)) == false { return (written, false) }
            // Drop the current slice before the source refills its buffer.
            chunk = Data()
            chunk = try next(written)
        }
        return (written, true)
    }
}


/// The stream's serial queue owns the file handle, offset and terminal state.
final class SMB2StreamReadCursor: @unchecked Sendable {
    let session: SMBSession?
    let path: String
    let upperBound: Int64
    var file: SMB2FileHandle?
    var offset: Int64
    var finished = false

    init(session: SMBSession?, path: String, offset: Int64, upperBound: Int64) {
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
