import Foundation

/// A module did not finish within its time budget.
public struct ModuleTimeoutError: Error, LocalizedError {
    public let moduleId: String
    public let seconds: Double

    public var errorDescription: String? {
        "module \(moduleId) exceeded its \(Int(seconds.rounded()))s budget"
    }
}

/// Runs one module's collection under a wall-clock budget.
public enum ModuleRunner {

    /// Returns the operation's result, or throws `ModuleTimeoutError` once the
    /// budget is spent, after ending the processes the module started.
    ///
    /// The operation runs in an unstructured task on purpose: a task group waits
    /// for every child before it returns, so it cannot give up on one that is
    /// stuck. The budget does not count time the computer spends asleep.
    public static func run<Value: Sendable>(
        moduleId: String,
        budget: TimeInterval,
        _ operation: @escaping @Sendable () async throws -> Value
    ) async throws -> Value {
        let scope = ModuleProcessScope()
        let claim = Claim()

        return try await withCheckedThrowingContinuation { continuation in
            let work = Task {
                do {
                    let value = try await ModuleProcessScope.$current.withValue(scope) {
                        try await operation()
                    }
                    if claim.take() { continuation.resume(returning: value) }
                } catch {
                    if claim.take() { continuation.resume(throwing: error) }
                }
            }

            DispatchQueue.global().asyncAfter(deadline: .now() + budget) {
                guard claim.take() else { return }
                scope.cancel()
                work.cancel()
                continuation.resume(throwing: ModuleTimeoutError(moduleId: moduleId, seconds: budget))
            }
        }
    }

    /// Lets exactly one of completion and timeout resume the caller.
    private final class Claim: @unchecked Sendable {
        private let lock = NSLock()
        private var taken = false

        func take() -> Bool {
            lock.lock(); defer { lock.unlock() }
            if taken { return false }
            taken = true
            return true
        }
    }
}
