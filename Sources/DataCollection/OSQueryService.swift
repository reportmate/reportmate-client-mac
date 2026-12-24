import Foundation

/// OSQuery service for macOS
/// Manages osquery execution with macadmins extension support and fallbacks to bash and Python
public class OSQueryService {
    private let configuration: ReportMateConfiguration
    private let osqueryPath: String
    /// False when no candidate passed `BinaryTrust`; nothing at `osqueryPath` is ever run then.
    private let osqueryTrusted: Bool
    /// Arguments that put the binary in shell mode. Empty for an `osqueryi` path; `-S` when the
    /// resolver fell back to the `osqueryd` inside the app bundle, which is the same binary.
    private let shellArgs: [String]
    private let extensionPath: String?
    private var extensionAvailable: Bool = false
    private var extensionTablesChecked: Bool = false
    private var availableTables: Set<String> = []
    
    /// Known extension tables from macadmins osquery extension
    /// These tables require the extension to be loaded, which takes 3-4 seconds
    /// For performance, queries to these tables should use bash fallbacks
    private static let extensionTables: Set<String> = [
        "network_quality", "wifi_network", "mdm", "macos_profiles",
        "filevault_users", "pending_apple_updates", "munki_info", 
        "munki_installs", "sofa_security_release_info", "sofa_unpatched_cves",
        "authdb", "alt_system_info", "macadmins_unified_log", "macos_rsr",
        "crowdstrike_falcon", "puppet_info", "puppet_logs", "puppet_state",
        "puppet_facts", "google_chrome_profiles", "file_lines"
    ]
    
    public convenience init(configuration: ReportMateConfiguration) {
        self.init(configuration: configuration, osqueryTrust: BinaryTrust.trustedOsquery, extensionTrust: BinaryTrust.trustedExtension)
    }

    /// Each trust function maps a candidate path to the real path that may be executed, or
    /// `nil` when it must not be. Tests substitute ones that skip the signature check.
    init(
        configuration: ReportMateConfiguration,
        osqueryTrust: (String) -> String?,
        extensionTrust: (String) -> String?
    ) {
        self.configuration = configuration
        let binary = Self.resolveOsqueryBinary(configured: configuration.osqueryPath, trust: osqueryTrust)
        self.osqueryPath = binary.path
        self.shellArgs = binary.shellArgs
        self.osqueryTrusted = binary.trusted

        // Extension support - load macadmins extension for additional tables
        if configuration.extensionEnabled {
            self.extensionPath = Self.resolveExtensionPath(configured: configuration.osqueryExtensionPath, trust: extensionTrust)
            if let path = self.extensionPath {
                ConsoleFormatter.writeDebug("OSQuery extension enabled: \(path)")
            } else {
                ConsoleFormatter.writeDebug("OSQuery extension enabled but not found")
            }
        } else {
            self.extensionPath = nil
            ConsoleFormatter.writeDebug("OSQuery extension disabled")
        }
    }
    
    /// Check if a query uses extension tables
    /// Extension tables require 3-4 second startup overhead
    public static func queryUsesExtensionTables(_ query: String) -> Bool {
        let queryLower = query.lowercased()
        for table in extensionTables {
            // Check for "FROM table" or "JOIN table" patterns
            if queryLower.contains("from \(table)") || 
               queryLower.contains("join \(table)") ||
               queryLower.contains("from \(table);") {
                return true
            }
        }
        return false
    }
    
    /// Seconds `osquery --version` gets before the binary counts as unusable.
    static let availabilityProbeTimeout: TimeInterval = 10

    /// Check if osquery is available.
    ///
    /// osquery is the primary source but never a requirement: when this returns false every
    /// module goes straight to its bash fallback. The probe is bounded, because a binary that
    /// hangs here would otherwise spend the module's whole budget before any fallback runs,
    /// and its answer is kept for the rest of the run so a broken install is probed only once.
    public func isAvailable() async -> Bool {
        guard osqueryTrusted else { return false }
        let key = ([osqueryPath] + shellArgs).joined(separator: " ")
        if let known = Self.availability.value(for: key) {
            return known
        }

        let osqueryPath = self.osqueryPath
        let shellArgs = self.shellArgs
        let scope = ModuleProcessScope.current
        let available = await Task.detached(priority: .userInitiated) { @Sendable () -> Bool in
            OSQueryService.probeVersion(osqueryPath: osqueryPath, shellArgs: shellArgs, scope: scope)
        }.value
        // A probe cut short by a module's budget says nothing about osquery.
        if scope?.isCancelled == true { return false }

        if !available {
            Self.warnOnce("osquery at \(osqueryPath) did not answer --version; using bash collection only")
        }
        Self.availability.set(available, for: key)
        return available
    }

    /// Runs `--version` and waits at most `availabilityProbeTimeout`, killing the process if it hangs.
    private static func probeVersion(osqueryPath: String, shellArgs: [String], scope: ModuleProcessScope?) -> Bool {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: osqueryPath)
        task.arguments = shellArgs + ["--version"]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice

        let exited = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in exited.signal() }
        do {
            try ModuleProcessScope.launch(task, in: scope)
        } catch {
            return false
        }
        if exited.wait(timeout: .now() + availabilityProbeTimeout) == .timedOut {
            task.terminate()
            if exited.wait(timeout: .now() + 2) == .timedOut {
                kill(task.processIdentifier, SIGKILL)
            }
            return false
        }
        return task.terminationStatus == 0
    }

    /// Per-run cache of availability probes, keyed by the command line that was probed.
    private final class AvailabilityCache: @unchecked Sendable {
        private let lock = NSLock()
        private var results: [String: Bool] = [:]
        func value(for key: String) -> Bool? { lock.lock(); defer { lock.unlock() }; return results[key] }
        func set(_ value: Bool, for key: String) { lock.lock(); results[key] = value; lock.unlock() }
    }
    private static let availability = AvailabilityCache()
    
    /// Check if a specific osquery extension table is available
    public func isTableAvailable(_ tableName: String) async -> Bool {
        // Check cache first
        if extensionTablesChecked && availableTables.contains(tableName) {
            return true
        }
        
        // Query to check table existence
        let checkQuery = ".tables \(tableName)"
        do {
            let result = try await executeQuery(checkQuery)
            let found = !result.isEmpty
            if found {
                availableTables.insert(tableName)
            }
            return found
        } catch {
            return false
        }
    }
    
    /// Where the osquery pkg means to put the real binary. `/usr/local/bin/osqueryi` is only a
    /// symlink into this bundle, and the bundle does not always land here: when an earlier
    /// osquery.app with the same bundle ID exists elsewhere, Installer relocates the new one
    /// on top of it and the link is left pointing at nothing.
    static let bundledOsquerydPath = "/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd"

    /// Pick an osquery binary that can actually run.
    ///
    /// Tried in order: the configured path, the standard link, the pkg's intended location,
    /// then any osquery.app found under `searchRoot` — which is where a relocated install ends
    /// up. A candidate counts only when `trust` accepts it, and the path returned is the real
    /// path `trust` checked, never the link: the runner is root, so a dangling link, a binary
    /// in a directory someone else can write, or one not signed by osquery is skipped rather
    /// than run. The app bundle's `osqueryd` needs `-S`, since that binary only acts as a shell
    /// when invoked by the `osqueryi` name.
    static func resolveOsqueryBinary(
        configured: String,
        fallbacks: [String] = ["/usr/local/bin/osqueryi", bundledOsquerydPath],
        searchRoot: String = "/opt",
        trust: (String) -> String? = BinaryTrust.trustedOsquery,
        fileManager: FileManager = .default
    ) -> (path: String, shellArgs: [String], trusted: Bool) {
        let listed = [configured] + fallbacks
        if let candidate = trust(configured) {
            return (candidate, shellArgs(for: candidate), true)
        }
        let found = fallbacks.lazy.compactMap(trust).first
            ?? discovered.value(for: searchRoot) { discoverOsqueryBinaries(under: searchRoot, fileManager: fileManager) }
                .lazy.compactMap(trust).first

        guard let candidate = found else {
            warnOnce("No trusted osquery found (tried \(listed.joined(separator: ", ")) and \(searchRoot)); using bash collection only")
            return (configured, [], false)
        }
        warnOnce("osquery at \(configured) is missing or failed ownership or signature checks; using \(candidate)")
        return (candidate, shellArgs(for: candidate), true)
    }

    private static func shellArgs(for candidate: String) -> [String] {
        let isShellName = (candidate as NSString).lastPathComponent == "osqueryi"
        return isShellName ? [] : ["-S"]
    }

    /// Discovery results per search root, so a device needing the search pays for it once a run
    /// rather than once for every service built.
    private final class DiscoveryCache: @unchecked Sendable {
        private let lock = NSLock()
        private var results: [String: [String]] = [:]
        func value(for root: String, compute: () -> [String]) -> [String] {
            lock.lock(); defer { lock.unlock() }
            if let known = results[root] { return known }
            let found = compute()
            results[root] = found
            return found
        }
    }
    private static let discovered = DiscoveryCache()

    /// Top-level `/opt` directories owned by package managers, never by an osquery install.
    static let skippedSearchDirectories: Set<String> = ["homebrew", "local", "MacPorts"]

    /// Every `osquery.app/Contents/MacOS/osqueryd` under `root`, searched a few levels deep,
    /// without descending into app bundles or package-manager trees. Homebrew alone puts tens
    /// of thousands of directories under `/opt`, which turns a sub-second walk into half a minute.
    static func discoverOsqueryBinaries(under root: String, fileManager: FileManager = .default) -> [String] {
        let rootURL = URL(fileURLWithPath: root)
        guard let walker = fileManager.enumerator(
            at: rootURL,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles, .skipsPackageDescendants]
        ) else { return [] }

        var found: [String] = []
        let topLevel = rootURL.pathComponents.count + 1
        let maxDepth = rootURL.pathComponents.count + 7
        for case let url as URL in walker {
            if url.pathComponents.count > maxDepth
                || (url.pathComponents.count == topLevel && Self.skippedSearchDirectories.contains(url.lastPathComponent)) {
                walker.skipDescendants()
                continue
            }
            if url.lastPathComponent == "osquery.app" {
                found.append(url.appendingPathComponent("Contents/MacOS/osqueryd").path)
            }
        }
        return found.sorted()
    }

    /// A service is built per module query, so a broken path would otherwise log the same
    /// warning dozens of times a run.
    private static let warnedLock = NSLock()
    nonisolated(unsafe) private static var warned: Set<String> = []

    private static func warnOnce(_ message: String) {
        warnedLock.lock()
        let isNew = warned.insert(message).inserted
        warnedLock.unlock()
        if isNew { ConsoleFormatter.writeWarning(message) }
    }

    /// Resolve the extension from configuration or the installed and bundled locations.
    ///
    /// osquery runs the extension as its own child, so it gets the same trust bar as osquery:
    /// the first candidate `trust` accepts wins, as the real path it checked. There is no
    /// working-directory lookup; a root process must not run code from wherever it was started.
    private static func resolveExtensionPath(configured: String?, trust: (String) -> String?) -> String? {
        var candidates: [String] = []
        if let configured = configured, !configured.isEmpty {
            candidates.append(configured)
        }
        // Installed by the pkg, root-owned, which osquery itself requires when running as root.
        candidates.append("/usr/local/reportmate/macadmins_extension.ext")
        // Development builds: the SPM resource bundle, found directly or beside the executable.
        if let bundlePath = Bundle.main.resourcePath {
            candidates.append("\(bundlePath)/extensions/macadmins_extension.ext")
        }
        if let executablePath = Bundle.main.executablePath {
            let executableDir = (executablePath as NSString).deletingLastPathComponent
            candidates.append("\(executableDir)/ReportMate_ReportMate.bundle/Resources/extensions/macadmins_extension.ext")
        }

        for candidate in candidates where FileManager.default.fileExists(atPath: candidate) {
            if let trusted = trust(candidate) {
                return trusted
            }
            warnOnce("osquery extension at \(candidate) failed ownership or signature checks; skipping it")
        }
        return nil
    }
    
    /// Execute an osquery SQL query
    /// For extension tables, uses the --extension flag which starts extension as a child process
    /// The extension takes ~3 seconds to register, so for extension tables we use a two-phase approach
    /// Built-in table queries always use the fast path (no extension loading)
    ///
    /// Both code paths are wrapped in a hard timeout: if osqueryi does not return
    /// within the configured budget, the child process is killed (SIGTERM, then
    /// SIGKILL after a 2s grace period) and `OSQueryError.timeout` is thrown. This
    /// prevents a single misbehaving table — most commonly extension tables that
    /// do online I/O like `sofa_unpatched_cves` fetching the SOFA feed — from
    /// blocking the rest of a module's collection indefinitely.
    public func executeQuery(_ query: String) async throws -> [[String: Any]] {
        guard osqueryTrusted else { throw OSQueryError.untrustedBinary(osqueryPath) }
        let useExtension = extensionPath != nil && Self.queryUsesExtensionTables(query)
        let timeout = useExtension
            ? configuration.extensionQueryTimeoutSeconds
            : configuration.queryTimeoutSeconds

        // Snapshot the values the detached query runner needs so the task
        // closures don't capture `self` (avoids Swift 6 sending-closure data
        // race diagnostics for this non-Sendable class).
        let osqueryPath = self.osqueryPath
        let shellArgs = self.shellArgs
        let extensionPath = self.extensionPath

        return try await withThrowingTaskGroup(of: QueryRunResult.self) { group in
            let processBox = ProcessBox()

            group.addTask {
                let rows: [[String: Any]]
                if useExtension, let extensionPath = extensionPath {
                    rows = try await Self.runExtensionQuery(
                        query,
                        osqueryPath: osqueryPath,
                        shellArgs: shellArgs,
                        extensionPath: extensionPath,
                        processBox: processBox
                    )
                } else {
                    rows = try await Self.runSimpleQuery(
                        query,
                        osqueryPath: osqueryPath,
                        shellArgs: shellArgs,
                        processBox: processBox
                    )
                }
                return .completed(rows)
            }

            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                return .timedOut
            }

            defer { group.cancelAll() }

            while let outcome = try await group.next() {
                switch outcome {
                case .completed(let rows):
                    return rows
                case .timedOut:
                    processBox.terminate()
                    // Grace period, then SIGKILL if still alive.
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    processBox.forceKill()
                    throw OSQueryError.timeout(timeout)
                }
            }
            return []
        }
    }

    /// Outcome of one query race participant.
    /// `@unchecked Sendable` is sound here because each case payload is
    /// produced inside a single Task and only read after that Task ends;
    /// there is no concurrent mutation of the dictionary contents.
    private enum QueryRunResult: @unchecked Sendable {
        case completed([[String: Any]])
        case timedOut
    }

    /// Sendable wrapper for the JSON rows crossing Task boundaries. Same
    /// soundness argument as `QueryRunResult`: the rows are produced in one
    /// Task, never shared concurrently.
    private struct QueryRows: @unchecked Sendable {
        let rows: [[String: Any]]
    }

    /// Drains stdout and stderr concurrently.
    ///
    /// Reading one stream to EOF before starting the other lets a large write to the idle
    /// stream fill its 64KB pipe buffer and block the child, which in turn stalls the read
    /// already in progress. osquery writes extension registration and table warnings to
    /// stderr, so a query producing enough of it would hang until the surrounding timeout
    /// fired — turning "this query is noisy" into "this query timed out" and losing the rows
    /// it had already produced on stdout.
    private static func drainConcurrently(stdout: FileHandle, stderr: FileHandle) -> (Data, Data) {
        final class ErrorBox: @unchecked Sendable {
            private let lock = NSLock()
            private var data = Data()
            func set(_ value: Data) { lock.lock(); data = value; lock.unlock() }
            func get() -> Data { lock.lock(); defer { lock.unlock() }; return data }
        }

        let box = ErrorBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .utility).async {
            box.set(stderr.readDataToEndOfFile())
            group.leave()
        }

        let outputData = stdout.readDataToEndOfFile()
        group.wait()
        return (outputData, box.get())
    }

    /// Shared handle to the running osqueryi/bash Process so the timeout watcher
    /// can kill it from outside the running Task. Process itself is not Sendable
    /// across Swift Concurrency boundaries; we wrap it in a small class with
    /// just terminate/kill so the timeout path is self-contained.
    private final class ProcessBox: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?

        func attach(_ process: Process) {
            lock.lock(); defer { lock.unlock() }
            self.process = process
        }

        func terminate() {
            lock.lock(); defer { lock.unlock() }
            guard let process = process, process.isRunning else { return }
            process.terminate()
        }

        func forceKill() {
            lock.lock(); defer { lock.unlock() }
            guard let process = process, process.isRunning else { return }
            kill(process.processIdentifier, SIGKILL)
        }
    }
    
    /// Execute a simple osquery query without extension support.
    /// Runs on a detached Task so the blocking pipe reads release the cooperative
    /// thread pool; on timeout, the parent will terminate the Process and the
    /// pipe will EOF, unblocking the read here.
    private static func runSimpleQuery(_ query: String, osqueryPath: String, shellArgs: [String], processBox: ProcessBox) async throws -> [[String: Any]] {
        let scope = ModuleProcessScope.current
        let box = try await Task.detached(priority: .userInitiated) { () throws -> QueryRows in
            let task = Process()
            task.executableURL = URL(fileURLWithPath: osqueryPath)
            task.arguments = shellArgs + ["--json", query]

            let outputPipe = Pipe()
            let errorPipe = Pipe()
            task.standardOutput = outputPipe
            task.standardError = errorPipe

            do {
                try ModuleProcessScope.launch(task, in: scope)
            } catch {
                throw OSQueryError.processLaunchFailed(error)
            }
            processBox.attach(task)

            let (outputData, errorData) = Self.drainConcurrently(
                stdout: outputPipe.fileHandleForReading,
                stderr: errorPipe.fileHandleForReading
            )
            task.waitUntilExit()

            // If the process was killed (e.g. timeout), surface a clean error so
            // the parent's race resolution stays deterministic. The parent has
            // already thrown OSQueryError.timeout in that case; this throw just
            // unblocks the group cleanly.
            if task.terminationReason == .uncaughtSignal {
                throw OSQueryError.executionFailed("osqueryi terminated by signal")
            }

            if task.terminationStatus != 0 {
                let errorMessage = String(data: errorData, encoding: .utf8) ?? "Unknown error"
                throw OSQueryError.executionFailed(errorMessage)
            }

            guard let jsonString = String(data: outputData, encoding: .utf8),
                  let jsonData = jsonString.data(using: .utf8) else {
                throw OSQueryError.invalidOutput("Could not decode output as UTF-8")
            }

            do {
                if let jsonArray = try JSONSerialization.jsonObject(with: jsonData) as? [[String: Any]] {
                    return QueryRows(rows: jsonArray)
                } else {
                    throw OSQueryError.invalidOutput("Output is not a JSON array")
                }
            } catch let error as OSQueryError {
                throw error
            } catch {
                throw OSQueryError.jsonDecodingFailed(error)
            }
        }.value
        return box.rows
    }
    
    /// Seconds the macadmins extension gets to register its tables before the query is sent.
    static let extensionRegistrationDelay: TimeInterval = 7

    /// Execute an osquery query with extension support.
    /// osquery is launched directly with an argument array — no shell, so no path or query
    /// text is ever parsed as a command. The query reaches it on stdin only after
    /// `extensionRegistrationDelay`, giving the macadmins extension time to register its
    /// tables. On timeout osquery itself is killed, which closes the pipes read here.
    private static func runExtensionQuery(_ query: String, osqueryPath: String, shellArgs: [String], extensionPath: String, processBox: ProcessBox) async throws -> [[String: Any]] {
        let scope = ModuleProcessScope.current
        let box = try await Task.detached(priority: .userInitiated) { () throws -> QueryRows in
            let task = Process()
            task.executableURL = URL(fileURLWithPath: osqueryPath)
            task.arguments = shellArgs + ["--json", "--extension", extensionPath, "--extensions_timeout", "15"]

            let inputPipe = Pipe()
            let outputPipe = Pipe()
            let errorPipe = Pipe()
            task.standardInput = inputPipe
            task.standardOutput = outputPipe
            task.standardError = errorPipe

            // A query sent after osquery has already died must fail the write, not raise
            // SIGPIPE and take the whole runner down with it.
            _ = fcntl(inputPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)

            do {
                try ModuleProcessScope.launch(task, in: scope)
            } catch {
                throw OSQueryError.processLaunchFailed(error)
            }
            processBox.attach(task)

            let input = inputPipe.fileHandleForWriting
            let script = Data("\(query)\n.exit\n".utf8)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + extensionRegistrationDelay) {
                try? input.write(contentsOf: script)
                try? input.close()
            }

            let (outputData, errorData) = Self.drainConcurrently(
                stdout: outputPipe.fileHandleForReading,
                stderr: errorPipe.fileHandleForReading
            )
            task.waitUntilExit()

            guard let outputString = String(data: outputData, encoding: .utf8) else {
                throw OSQueryError.invalidOutput("Could not decode output as UTF-8")
            }

            let errorString = String(data: errorData, encoding: .utf8) ?? ""

            if task.terminationReason == .uncaughtSignal {
                throw OSQueryError.executionFailed("osqueryi (extension) terminated by signal")
            }

            if ConsoleFormatter.verboseLevel >= 3 {
                if !errorString.isEmpty && (errorString.contains("error") || errorString.contains("Error")) {
                    ConsoleFormatter.writeDebug("OSQuery stderr: \(errorString.prefix(200))...")
                }
            }
            ConsoleFormatter.writeDebug("OSQuery output length: \(outputString.count) chars")

            if let jsonStart = outputString.firstIndex(of: "["),
               let jsonEnd = outputString.lastIndex(of: "]") {
                let jsonString = String(outputString[jsonStart...jsonEnd])

                if let jsonData = jsonString.data(using: .utf8),
                   let jsonArray = (try? JSONSerialization.jsonObject(with: jsonData)) as? [[String: Any]] {
                    return QueryRows(rows: jsonArray)
                }
            }

            if outputString.contains("no such table") || errorString.contains("no such table") {
                throw OSQueryError.executionFailed("no such table")
            }

            if task.terminationStatus != 0 {
                let errorMessage = errorString.isEmpty ? "osquery exited with code \(task.terminationStatus)" : errorString
                throw OSQueryError.executionFailed(errorMessage)
            }

            if outputString.isEmpty {
                let errorMessage = errorString.isEmpty ? "No output from osquery" : errorString
                throw OSQueryError.executionFailed(errorMessage)
            }

            return QueryRows(rows: [])
        }.value
        return box.rows
    }
    
    /// Execute multiple queries from a module configuration with progress display.
    /// Each query emits started / ok / timeout lines under -v so a hung table is
    /// self-diagnosing. A timed-out or failed query yields an empty result and
    /// the module continues with the remaining queries — never let one bad
    /// table take down the whole module's transmit.
    public func executeModuleQueries(_ queries: [String: String], showProgress: Bool = true) async -> [String: [[String: Any]]] {
        var results: [String: [[String: Any]]] = [:]

        let queryArray = Array(queries)
        let totalQueries = queryArray.count

        if showProgress && totalQueries > 0 && ConsoleFormatter.isVerbose {
            ConsoleFormatter.writeInfo("Executing \(totalQueries) osquery queries")
        }

        for (index, (key, query)) in queryArray.enumerated() {
            if showProgress {
                ConsoleFormatter.writeQueryProgress(queryName: key, current: index + 1, total: totalQueries)
            }

            ConsoleFormatter.writeInfo("query \(key) status=started")
            let start = Date()

            do {
                let result = try await executeQuery(query)
                let elapsed = Date().timeIntervalSince(start)
                ConsoleFormatter.writeInfo("query \(key) status=ok rows=\(result.count) elapsed=\(String(format: "%.1fs", elapsed))")
                results[key] = result
            } catch let OSQueryError.timeout(seconds) {
                let elapsed = Date().timeIntervalSince(start)
                ConsoleFormatter.writeWarning("query \(key) status=timeout budget=\(String(format: "%.0fs", seconds)) elapsed=\(String(format: "%.1fs", elapsed)) -- skipping")
                results[key] = []
            } catch {
                let elapsed = Date().timeIntervalSince(start)
                ConsoleFormatter.writeWarning("query \(key) status=failed elapsed=\(String(format: "%.1fs", elapsed)) error=\(error)")
                results[key] = []
            }
        }

        return results
    }
    
    /// Get osquery version
    public func getVersion() async throws -> String {
        guard osqueryTrusted else { throw OSQueryError.untrustedBinary(osqueryPath) }
        return try await withCheckedThrowingContinuation { continuation in
            let task = Process()
            task.executableURL = URL(fileURLWithPath: osqueryPath)
            task.arguments = shellArgs + ["--version"]
            
            let outputPipe = Pipe()
            task.standardOutput = outputPipe
            task.standardError = Pipe()
            
            do {
                try ModuleProcessScope.launch(task)
                
                let outputData = outputPipe.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                
                if task.terminationStatus != 0 {
                    continuation.resume(throwing: OSQueryError.executionFailed("Failed to get version"))
                    return
                }
                
                let versionOutput = String(data: outputData, encoding: .utf8) ?? ""
                let version = versionOutput.trimmingCharacters(in: .whitespacesAndNewlines)
                continuation.resume(returning: version)
                
            } catch {
                continuation.resume(throwing: OSQueryError.processLaunchFailed(error))
            }
        }
    }
}

// MARK: - Error Types

public enum OSQueryError: Error, LocalizedError {
    case executionFailed(String)
    case processLaunchFailed(Error)
    case invalidOutput(String)
    case jsonDecodingFailed(Error)
    case timeout(TimeInterval)
    case untrustedBinary(String)

    public var errorDescription: String? {
        switch self {
        case .executionFailed(let message):
            return "OSQuery execution failed: \(message)"
        case .processLaunchFailed(let error):
            return "Failed to launch osquery process: \(error.localizedDescription)"
        case .invalidOutput(let message):
            return "Invalid osquery output: \(message)"
        case .jsonDecodingFailed(let error):
            return "Failed to decode JSON output: \(error.localizedDescription)"
        case .timeout(let seconds):
            return "OSQuery exceeded timeout of \(String(format: "%.0fs", seconds))"
        case .untrustedBinary(let path):
            return "No trusted osquery binary (refusing to run \(path))"
        }
    }
}
