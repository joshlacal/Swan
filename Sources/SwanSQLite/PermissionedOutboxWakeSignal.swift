import Foundation

/// An in-process nudge from an account database to its outbox workers.
///
/// The durable queues stay the source of truth: a worker still polls SQLite
/// on its idle interval, so a lost or early wake costs nothing but one empty
/// lease query. The signal only removes the idle-poll wait between a commit
/// that enqueues a notification and the first delivery attempt.
///
/// Each worker registers one stream buffered to the newest element, so a wake
/// that arrives while the worker is busy is kept and seen on its next wait —
/// there is no window in which a signal can be missed.
public final class PermissionedOutboxWakeSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var subscribers: [UUID: AsyncStream<Void>.Continuation] = [:]

    public init() {}

    /// Wakes every registered worker. Safe to call inside a transaction: a
    /// woken worker's lease query waits on the same connection gate, so it
    /// runs after the enqueuing transaction commits or rolls back.
    public func signal() {
        lock.lock()
        let continuations = Array(subscribers.values)
        lock.unlock()
        for continuation in continuations {
            continuation.yield()
        }
    }

    /// Waits until the next ``signal()`` or until `timeout` elapses, whichever
    /// comes first. Returns promptly on task cancellation.
    public struct Waiter: Sendable {
        fileprivate let signal: PermissionedOutboxWakeSignal
        fileprivate let id: UUID
        fileprivate let stream: AsyncStream<Void>
        fileprivate let continuation: AsyncStream<Void>.Continuation

        public func wait(timeout: TimeInterval) async {
            let continuation = continuation
            let nanoseconds = UInt64((max(0, timeout) * 1_000_000_000).rounded(.up))
            let timer = Task {
                try? await Task.sleep(nanoseconds: nanoseconds)
                continuation.yield()
            }
            defer { timer.cancel() }
            for await _ in stream {
                return
            }
        }

        public func cancel() {
            signal.remove(id)
        }
    }

    public func makeWaiter() -> Waiter {
        let (stream, continuation) = AsyncStream<Void>.makeStream(
            bufferingPolicy: .bufferingNewest(1)
        )
        let id = UUID()
        lock.lock()
        subscribers[id] = continuation
        lock.unlock()
        return Waiter(signal: self, id: id, stream: stream, continuation: continuation)
    }

    var subscriberCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return subscribers.count
    }

    private func remove(_ id: UUID) {
        lock.lock()
        let continuation = subscribers.removeValue(forKey: id)
        lock.unlock()
        continuation?.finish()
    }
}
