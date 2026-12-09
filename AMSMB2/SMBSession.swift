import Foundation

/// A connection to one share. Closing a session is terminal. Open another
/// session to reconnect or work with another share on the same server.
public final class SMBSession: SMB2FileOperations, @unchecked Sendable {
    override func selectedSession() -> SMBSession? { self }

    public var timeout: TimeInterval {
        get { client.timeout }
        set { client.timeout = newValue }
    }

    /// Graceful close drains admitted transfers including their final FLUSH and CLOSE.
    /// A forced close interrupts pending network waits and supersedes a graceful close.
    public func close(gracefully: Bool = true) async throws {
        try await close(gracefully: gracefully, allowAlreadyClosed: false)
    }

    let client: SMB2Client
    public let share: String
    let encrypted: Bool
    let operations = DispatchGroup()
    private let lock = NSLock()
    private enum Phase {
        case open, draining, aborting, closed((any Error)?)
    }
    private var phase: Phase = .open
    private var waiters: [(graceful: Bool, finish: @Sendable ((any Error)?) -> Void)] = []

    init(client: SMB2Client, share: String, encrypted: Bool, queue: DispatchQueue) {
        self.client = client
        self.share = share
        self.encrypted = encrypted
        super.init(queue: queue)
    }

    func begin() throws {
        try lock.withLock {
            guard case .open = phase else { throw POSIXError(.ENOTCONN) }
            operations.enter()
        }
    }

    func close(gracefully: Bool, allowAlreadyClosed: Bool) async throws {
        try await withCheckedThrowingContinuation { continuation in
            close(gracefully: gracefully, allowAlreadyClosed: allowAlreadyClosed, finish: asyncHandler(continuation))
        }
    }

    private func close(gracefully: Bool, allowAlreadyClosed: Bool, finish: @escaping @Sendable ((any Error)?) -> Void) {
        lock.lock()
        if case let .closed(error) = phase {
            lock.unlock()
            finish(gracefully ? error : nil)
            return
        }
        waiters.append((gracefully, finish))
        switch (phase, gracefully) {
        case (.open, true):
            phase = .draining
            lock.unlock()
            operations.notify(queue: .global()) { [self] in
                guard lock.withLock({ if case .draining = phase { true } else { false } }) else { return }
                do {
                    try client.disconnect(allowAlreadyClosed: allowAlreadyClosed)
                    complete(error: nil, forced: false)
                } catch { complete(error: error, forced: false) }
            }
        case (.open, false), (.draining, false):
            phase = .aborting
            lock.unlock()
            client.cancellation.cancel(on: .global())
            DispatchQueue.global().async { [self] in
                client.destroyContext()
                complete(error: nil, forced: true)
            }
        default:
            lock.unlock()
        }
    }

    private func complete(error: (any Error)?, forced: Bool) {
        lock.lock()
        if case .aborting = phase, !forced {
            lock.unlock()
            return
        }
        if case .closed = phase {
            lock.unlock()
            return
        }
        let gracefulError = forced ? POSIXError(.ECANCELED) : error
        phase = .closed(gracefulError)
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        for waiter in pending {
            waiter.finish(waiter.graceful ? gracefulError : nil)
        }
    }
}
