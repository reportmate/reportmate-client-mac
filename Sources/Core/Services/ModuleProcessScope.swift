import Darwin
import Foundation

/// The processes one module has started, so that a module over its time budget
/// can have them ended. Only these processes, their descendants and the members
/// of their process groups are ever signalled.
public final class ModuleProcessScope: @unchecked Sendable {
    /// The scope of the module this task is collecting, if any.
    @TaskLocal public static var current: ModuleProcessScope?

    private struct Child {
        let pid: pid_t
        let started: ProcessTable.StartTime?
    }

    private let lock = NSLock()
    private var children: [Child] = []
    private var cancelled = false

    public init() {}

    public var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    /// Starts `process` and records it. A cancelled scope starts nothing, so a
    /// module that was given up on cannot go on to launch its next command.
    static func launch(_ process: Process, in scope: ModuleProcessScope? = current) throws {
        guard let scope else { return try process.run() }
        scope.lock.lock(); defer { scope.lock.unlock() }
        if scope.cancelled { throw CancellationError() }
        try process.run()
        let pid = process.processIdentifier
        scope.children.append(Child(pid: pid, started: ProcessTable.startTime(of: pid)))
    }

    /// Ends everything this scope started: SIGTERM, then SIGKILL for whatever is
    /// still there after `grace` seconds. Blocks for up to that long.
    public func cancel(grace: TimeInterval = 2) {
        lock.lock()
        cancelled = true
        let children = self.children
        lock.unlock()

        var targets = Self.targets(of: children, known: [:])
        for pid in targets.keys { kill(pid, SIGTERM) }

        let deadline = Date().addingTimeInterval(grace)
        while Date() < deadline {
            targets = Self.targets(of: children, known: targets)
            if targets.isEmpty { return }
            usleep(50_000)
        }
        for pid in Self.targets(of: children, known: targets).keys { kill(pid, SIGKILL) }
    }

    /// The live processes belonging to `children`, with their start times.
    /// `known` keeps a descendant in view after its parent has gone, and the
    /// start time stops a reused process id from being taken for it.
    private static func targets(
        of children: [Child],
        known: [pid_t: ProcessTable.StartTime]
    ) -> [pid_t: ProcessTable.StartTime] {
        let table = ProcessTable.snapshot()
        let byPid = Dictionary(table.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
        let ownGroup = getpgrp()
        let ownPid = getpid()

        var found: Set<pid_t> = []
        for (pid, started) in known where byPid[pid]?.started == started {
            found.insert(pid)
        }
        for child in children {
            // A different process now holding the id means the child and its
            // group are long gone.
            if let now = byPid[child.pid], now.started != child.started { continue }
            if byPid[child.pid] != nil { found.insert(child.pid) }
            if child.pid != ownGroup {
                found.formUnion(table.filter { $0.group == child.pid }.map(\.pid))
            }
        }
        var grew = true
        while grew {
            let more = table.filter { found.contains($0.parent) && !found.contains($0.pid) }
            grew = !more.isEmpty
            found.formUnion(more.map(\.pid))
        }

        var result: [pid_t: ProcessTable.StartTime] = [:]
        for pid in found where pid > 1 && pid != ownPid {
            if let entry = byPid[pid], !entry.isZombie { result[pid] = entry.started }
        }
        return result
    }
}

/// A read of the kernel's process table.
enum ProcessTable {
    struct StartTime: Equatable {
        let seconds: Int
        let microseconds: Int32
    }

    struct Entry {
        let pid: pid_t
        let parent: pid_t
        let group: pid_t
        let started: StartTime
        let isZombie: Bool
    }

    static func snapshot() -> [Entry] {
        read([CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0])
    }

    static func startTime(of pid: pid_t) -> StartTime? {
        read([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]).first?.started
    }

    private static func read(_ request: [Int32]) -> [Entry] {
        var mib = request
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }

        // Room for processes started between the two calls.
        let stride = MemoryLayout<kinfo_proc>.stride
        var processes = [kinfo_proc](repeating: kinfo_proc(), count: size / stride + 32)
        size = processes.count * stride
        guard sysctl(&mib, u_int(mib.count), &processes, &size, nil, 0) == 0 else { return [] }

        return processes.prefix(size / stride).map { info in
            let started = info.kp_proc.p_un.__p_starttime
            return Entry(
                pid: info.kp_proc.p_pid,
                parent: info.kp_eproc.e_ppid,
                group: info.kp_eproc.e_pgid,
                started: StartTime(seconds: Int(started.tv_sec), microseconds: started.tv_usec),
                isZombie: Int32(info.kp_proc.p_stat) == SZOMB
            )
        }
    }
}
