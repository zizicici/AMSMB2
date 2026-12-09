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
    private enum Phase {
        case waiting, queued(@Sendable () -> Void), submitted, complete
    }
    private var phase: Phase = .waiting

    private func enqueue(onCancel: @escaping @Sendable () -> Void) -> Bool {
        lock.withLock {
            guard !cancelled else { return false }
            phase = .queued(onCancel)
            return true
        }
    }

    func check() throws {
        if lock.withLock({ cancelled }) { throw CancellationError() }
    }

    func submitting() throws {
        try lock.withLock {
            guard !cancelled else { throw CancellationError() }
            phase = .submitted
        }
    }

    private func cancel() {
        let finish: (@Sendable () -> Void)? = lock.withLock {
            cancelled = true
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
