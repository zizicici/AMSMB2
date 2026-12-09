import Foundation

/// Bridges Swift task cancellation across the GCD and C callback boundaries.
/// Only the caller waiting for its first submission can be released early.
/// Once submitted, the native owner delivers the result and retains all buffers.
final class SMBTaskOperation: @unchecked Sendable {
    // Only the synchronous handoff from an async overload to its callback API
    // supplies a caller. A request started by user progress gets its own lifetime.
    @TaskLocal static var caller: SMBTaskOperation?
    @TaskLocal static var current: SMBTaskOperation?
    private let lock = NSLock()
    private var cancelled = false
    private weak var privateClient: SMB2Client?
    private enum Phase {
        // Only a queued operation can complete its continuation directly on cancellation.
        case noEarlyCompletion, queued(@Sendable () -> Void), complete
    }
    private var phase: Phase = .noEarlyCompletion

    private func enqueue(onCancel: @escaping @Sendable () -> Void) -> Bool {
        lock.withLock {
            guard !cancelled else { return false }
            phase = .queued(onCancel)
            return true
        }
    }

    // A queued worker can outlive its cancelled task while another request occupies the connection.
    private final class Pending<Input: Sendable>: @unchecked Sendable {
        private var input: Input?
        init(_ input: Input) { self.input = input }
        // Accessed only with the operation lock held.
        func take() -> Input? {
            defer { input = nil }
            return input
        }
    }

    static func queuedInput<Input: Sendable>(_ input: Input) -> @Sendable () throws -> Input {
        guard let caller else { return { input } }
        return caller.lock.withLock {
            guard !caller.cancelled else { return { throw CancellationError() } }
            guard case let .queued(finish) = caller.phase else { return { input } }
            let pending = Pending(input)
            // Only the worker owns the slot. Retiring a phase holds the lock.
            caller.phase = .queued { [weak pending, lock = caller.lock] in
                let discarded = lock.withLock { pending?.take() }
                // A caller-provided Data deallocator may reenter the library.
                withExtendedLifetime(discarded) {}
                finish()
            }
            return {
                try caller.lock.withLock {
                    guard !caller.cancelled, let input = pending.take() else { throw CancellationError() }
                    return input
                }
            }
        }
    }

    func check() throws {
        if lock.withLock({ cancelled }) { throw CancellationError() }
    }

    /// A new transport belongs only to this task until it is ready to publish.
    /// IPC$ stays private through the last enumeration reply.
    static func withPrivateClient<T>(_ client: SMB2Client, _ body: () throws -> T) throws -> T {
        guard let task = current else { return try body() }
        try task.lock.withLock {
            guard !task.cancelled else { throw CancellationError() }
            task.privateClient = client
        }
        let result = Result { try body() }
        try task.lock.withLock {
            task.privateClient = nil
            guard !task.cancelled else { throw CancellationError() }
        }
        return try result.get()
    }

    func submitting() throws {
        try lock.withLock {
            guard !cancelled else { throw CancellationError() }
            phase = .noEarlyCompletion
        }
    }

    private func cancel() {
        let finish: (@Sendable () -> Void)? = lock.withLock {
            cancelled = true
            privateClient?.interruptWait()
            guard case let .queued(finish) = phase else { return nil }
            phase = .complete
            return finish
        }
        finish?()
    }

    private func finish() -> Bool {
        lock.withLock {
            if case .complete = phase { return false }
            phase = .complete
            return true
        }
    }

    static func run<Value: Sendable>(
        _ submit: (@escaping @Sendable (Result<Value, any Error>) -> Void) -> Void
    ) async throws -> Value {
        let operation = SMBTaskOperation()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard operation.enqueue(onCancel: { continuation.resume(throwing: CancellationError()) }) else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                $caller.withValue(operation) {
                    submit { result in
                        if operation.finish() { continuation.resume(with: result) }
                    }
                }
            }
        } onCancel: { operation.cancel() }
    }

    static func run(_ submit: (@escaping @Sendable ((any Error)?) -> Void) -> Void) async throws {
        try await run { (finish: @escaping @Sendable (Result<Void, any Error>) -> Void) in
            submit { error in finish(error.map { .failure($0) } ?? .success(())) }
        }
    }
}
