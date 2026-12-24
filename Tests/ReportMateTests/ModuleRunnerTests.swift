import Darwin
import Foundation
import XCTest
@testable import ReportMate

/// Real child processes that hang: a module over its budget must return, and
/// only what it started may be ended.
final class ModuleRunnerTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("module-runner-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    /// The pids a script wrote, one per line.
    private func pids(_ file: String) throws -> [pid_t] {
        try String(contentsOf: directory.appendingPathComponent(file), encoding: .utf8)
            .split(separator: "\n").compactMap { pid_t($0) }
    }

    private func isAlive(_ pid: pid_t) -> Bool {
        ProcessTable.snapshot().contains { $0.pid == pid && !$0.isZombie }
    }

    private func assertGone(_ pids: [pid_t], line: UInt = #line) async throws {
        for _ in 0..<40 where pids.contains(where: isAlive) {
            try await Task.sleep(for: .milliseconds(100))
        }
        for pid in pids {
            XCTAssertFalse(isAlive(pid), "process \(pid) survived", line: line)
        }
    }

    private func runHung(_ script: String, line: UInt = #line) async {
        let path = directory.path
        let start = Date()
        do {
            _ = try await ModuleRunner.run(moduleId: "system", budget: 1.5) {
                try await ProcessRunner.bash("cd '\(path)'; \(script)", timeout: 120).standardOutput
            }
            XCTFail("expected a timeout", line: line)
        } catch let error as ModuleTimeoutError {
            XCTAssertEqual(error.moduleId, "system", line: line)
        } catch {
            XCTFail("unexpected error \(error)", line: line)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 10, line: line)
    }

    func testHungChildAndGrandchildAreEnded() async throws {
        let bystander = Process()
        bystander.executableURL = URL(fileURLWithPath: "/bin/sleep")
        bystander.arguments = ["60"]
        try bystander.run()
        defer { bystander.terminate() }

        await runHung("echo $$ > pids; /bin/sleep 60 & echo $! >> pids; wait")

        let started = try pids("pids")
        XCTAssertEqual(started.count, 2)
        try await assertGone(started)
        XCTAssertTrue(bystander.isRunning, "a process the module did not start was ended")
    }

    func testChildThatIgnoresSigtermIsKilled() async throws {
        await runHung("trap '' TERM; echo $$ > pids; /bin/sleep 60 & echo $! >> pids; wait")
        try await assertGone(try pids("pids"))
    }

    func testGrandchildLeftBehindByAnExitedShellIsEnded() async throws {
        // The shell exits at once; the sleep keeps the pipes open.
        await runHung("/bin/sleep 60 & echo $! > pids")
        try await assertGone(try pids("pids"))
    }

    func testNothingMoreStartsAfterTheBudgetIsSpent() async throws {
        let path = directory.path
        await runHung("/bin/sleep 60")
        let scope = ModuleProcessScope()
        scope.cancel()
        await ModuleProcessScope.$current.withValue(scope) {
            do {
                _ = try await ProcessRunner.bash("touch '\(path)/late'")
                XCTFail("a cancelled scope started a process")
            } catch {}
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: "\(path)/late"))
    }

    func testModuleWithinBudgetReturnsItsResult() async throws {
        let output = try await ModuleRunner.run(moduleId: "system", budget: 30) {
            try await ProcessRunner.bash("echo done").standardOutput
        }
        XCTAssertEqual(output, "done\n")
    }

    func testModuleThatBlocksWithoutAChildIsAlsoLeftBehind() async {
        let start = Date()
        do {
            try await ModuleRunner.run(moduleId: "system", budget: 0.5) {
                usleep(4_000_000)
            }
            XCTFail("expected a timeout")
        } catch {
            XCTAssertTrue(error is ModuleTimeoutError)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
    }

    func testBudgets() {
        var config = ReportMateConfiguration()
        XCTAssertEqual(config.moduleBudget(for: "network"), 900)
        XCTAssertEqual(config.moduleBudget(for: "applications"), 1800)
        XCTAssertEqual(config.moduleBudget(for: "hardware"), 3600)
        config.merge(with: ["ModuleTimeoutSeconds": 45])
        XCTAssertEqual(config.moduleBudget(for: "hardware"), 45)
        config.merge(with: ["ModuleTimeoutSeconds": 0])
        XCTAssertEqual(config.moduleBudget(for: "hardware"), 3600)
    }
}
