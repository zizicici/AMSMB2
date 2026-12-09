import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Closing the write end wakes the native owner even during a timeout-free handshake.
final class SMBPollInterrupt: @unchecked Sendable {
    private(set) var readFD: Int32
    private let lock = NSLock()
    private var writeFD: Int32

    init() throws {
        var fds: [Int32] = [-1, -1]
        guard pipe(&fds) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        guard fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0, fcntl(fds[1], F_SETFD, FD_CLOEXEC) == 0 else {
            let error = errno
            _ = close(fds[0])
            _ = close(fds[1])
            throw POSIXError(POSIXErrorCode(rawValue: error) ?? .EIO)
        }
        readFD = fds[0]
        writeFD = fds[1]
    }

    func signal() {
        lock.withLock {
            if writeFD >= 0 {
                _ = close(writeFD)
                writeFD = -1
            }
        }
    }

    // Called on the native owner after poll has returned.
    func finish() {
        if readFD >= 0 {
            _ = close(readFD)
            readFD = -1
        }
    }

    deinit {
        signal()
        finish()
    }
}
