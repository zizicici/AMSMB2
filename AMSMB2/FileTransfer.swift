import Foundation

/// Advances through short reads up to a requested bound or a known file size.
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

    private static func prepareRead(_ file: SMB2FileHandle, range: Range<Int64>) throws -> Int64 {
        let filesize = Int64(clamping: try file.initialReadSize)
        // Both operands are non-negative here (int64Range clamps negative
        // lower bounds to 0), so the subtraction cannot overflow.
        let length = range.upperBound - range.lowerBound
        let size = min(length, filesize - range.lowerBound)

        if size > 0 { try file.seek(offset: range.lowerBound, from: .start) }
        return size
    }

    static func read(
        client: SMB2Client, path: String, range: Range<Int64> = 0..<Int64.max,
        to destination: SMB2DownloadDestination, progress: () throws -> ReadProgressHandler
    ) throws {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        defer { try? file.close() }
        let size = try prepareRead(file, range: range)
        try destination.copyContents(length: size, chunkSize: file.optimizedReadSize,
                                     read: file.read(length:), progress: progress())
    }

    // All accesses to this accumulator run on the session's native queue.
    private final class Contents: @unchecked Sendable {
        var data = Data()
        var range: SMBTransferRange
        init(length: Int64) { range = SMBTransferRange(end: length) }
    }

    static func collect(client: SMB2Client, path: String, range: Range<Int64>,
                        finish: @escaping @Sendable (Result<Data, any Error>) -> Void) throws {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        let contents: Contents
        do { contents = try Contents(length: prepareRead(file, range: range)) }
        catch {
            try? file.close()
            throw error
        }
        let chunkSize = file.optimizedReadSize
        let task = SMBTaskOperation.current
        @Sendable func readNext() {
            let result: Result<Data, any Error>
            do {
                if let chunk = try contents.range.read(upTo: chunkSize, using: file.read(length:)) {
                    if contents.data.isEmpty { contents.data = chunk.data } else { contents.data.append(chunk.data) }
                    if contents.range.offset < contents.range.end {
                        // Yield between chunks so large reads share the connection with other requests.
                        client.enqueueNative { SMBTaskOperation.$current.withValue(task) { readNext() } }
                        return
                    }
                }
                result = .success(contents.data)
            } catch { result = .failure(error) }
            try? file.close()
            finish(result)
        }
        readNext()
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
        try file.withAcknowledgedClose {
            try write(file)
            try file.fsync()
        }
    }

    // The writer holds the borrowed data across each awaited WRITE and releases it off the
    // native queue. A caller-supplied Data deallocator may itself perform SMB operations.
    private final class UploadBatch: @unchecked Sendable {
        var data: Data
        init(_ data: Data) { self.data = data }
    }

    static func writeStream<S>(_ input: SMBUploadSource<S>, to path: String, on client: SMB2Client, chunkSize: Int,
                               progress: () throws -> WriteProgressHandler, queue: DispatchQueue) async throws {
        let batch = try await UploadBatch(input.nextBatch(upTo: chunkSize))
        defer { batch.data = Data() }
        let file = try await client.performNative { try SMB2FileHandle(forCreatingIfNotExistsAtPath: path, on: client) }
        do {
            let report = try progress()
            var written: UInt64 = 0
            while !batch.data.isEmpty {
                let count = try await client.performNative { [written] in
                    try file.write(toAbsoluteOffset: written, data: batch.data)
                }
                written += UInt64(count)
                if let report {
                    let offset = Int64(written)
                    let more = await withCheckedContinuation { continuation in
                        queue.async { continuation.resume(returning: report(offset)) }
                    }
                    if !more { break }
                }
                batch.data = Data()
                batch.data = try await input.nextBatch(upTo: chunkSize)
            }
        } catch {
            try? await client.performNative { try file.close() }
            throw error
        }
        try await client.performNative { try file.withAcknowledgedClose { try file.fsync() } }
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
    // The native queue owns the speculative READ. Keep its error for the next
    // pull; the connection owns the bytes so teardown can release them.
    private final class ReadAhead: @unchecked Sendable {
        private let fileID: ObjectIdentifier
        private var failure: (any Error)?

        init(file: SMB2FileHandle, range: SMBTransferRange, on session: SMBSession) {
            fileID = ObjectIdentifier(file)
            let task = SMBTaskOperation.current
            session.client.enqueueNative { [weak self, weak session] in
                guard let self, let session, (try? session.begin()) != nil else { return }
                defer { session.operations.leave() }
                if let task, (try? task.check()) == nil { return }
                let length = range.nextLength(upTo: file.streamReadSize(at: range.offset))
                do {
                    let bytes = try file.read(length: length)
                    // A speculative EOF is checked again on demand in case the file grew.
                    session.client.prefetchedReads?[fileID] = bytes.isEmpty ? nil : bytes
                } catch { failure = error }
            }
        }

        func consume(on client: SMB2Client) throws -> Data? {
            try client.withLockedContext { _ in
                let bytes = client.prefetchedReads?.removeValue(forKey: fileID)
                guard bytes != nil || failure != nil else { return nil }
                // Commit delivery against cancellation just as a demanded READ would.
                try SMBTaskOperation.current?.submitting()
                if let failure { throw failure }
                try client.cancellation.check()
                return bytes
            }
        }
    }

    private var session: SMBSession?
    private let path: String
    private let reads = DispatchQueue(label: "AMSMB2.stream.read", target: .global())
    private var file: SMB2FileHandle?
    private var range: SMBTransferRange
    private var ahead: ReadAhead?

    init(session: SMBSession?, path: String, range: Range<Int64>) {
        self.session = range.isEmpty ? nil : session
        self.path = path
        self.range = SMBTransferRange(offset: range.lowerBound, end: range.upperBound)
    }

    func next() async throws -> Data? {
        try await SMBTaskOperation.run { completion in
            let task = SMBTaskOperation.caller
            reads.async { [self] in
                completion(Result {
                    try task?.check()
                    return try SMBTaskOperation.$current.withValue(task) { try nextChunk() }
                })
            }
        }
    }

    private func finish() -> SMB2FileHandle? {
        range.offset = range.end
        session = nil
        ahead = nil
        return file.take()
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

    private func nextChunk() throws -> Data? {
        guard range.offset < range.end else { return nil }
        guard let session, (try? session.begin()) != nil else {
            // A closing session releases its remaining handles. A rejected pull
            // must not queue CLOSE behind work that the session is draining.
            _ = finish()
            throw POSIXError(.ENOTCONN)
        }
        defer { session.operations.leave() }
        do {
            let client = session.client
            let handle: SMB2FileHandle
            if let file {
                handle = file
            } else {
                handle = try SMB2FileHandle(forReadingAtPath: path, on: client)
                file = handle
                try handle.seek(offset: range.offset, from: .start)
            }
            let buffered = try ahead.take()?.consume(on: client)
            let length = buffered?.count ?? handle.streamReadSize(at: range.offset)
            let data = try range.read(upTo: length) { try buffered ?? handle.read(length: $0) }?.data
            if data == nil || range.offset == range.end {
                try? finish()?.close()
            } else if handle.createEndOfFile != UInt64(range.offset) {
                // Leave the growth probe at the original EOF to the next pull.
                ahead = ReadAhead(file: handle, range: range, on: session)
            }
            return data
        } catch {
            try? finish()?.close()
            throw error
        }
    }
}
