import XCTest
@testable import App

/// The schedules card against the launchd plists build.sh really writes.
final class CollectionScheduleTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        let repository = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let build = try String(contentsOf: repository.appendingPathComponent("build.sh"), encoding: .utf8)
        let start = try XCTUnwrap(build.range(of: "    write_daemon_plist() {"))
        let end = try XCTUnwrap(build.range(of: "    log_success \"LaunchDaemon plists created"))
        let script = """
        set -e
        APP_LAUNCHDAEMONS='\(directory.path)'
        PRODUCT_NAME=managedreportsrunner
        BUNDLE_ID=com.github.reportmate
        \(build[start.lowerBound..<end.lowerBound])
        """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = ["-c", script]
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    func testCardListsWhatEachScheduleRuns() {
        let schedules = CollectionSchedule.load(directory: directory.path)
        XCTAssertEqual(schedules.map(\.title), ["Hourly", "Fourhourly", "Daily", "Full", "Installs"])
        XCTAssertEqual(schedules.map(\.timing), [
            "Every hour", "Every 4 hours", "Daily between 09:00 and 09:59",
            "Daily between 04:00 and 06:00", "After each Munki run",
        ])
        XCTAssertEqual(schedules.map(\.modules), [
            ["security", "network", "management", "hardware"],
            ["applications", "inventory", "system", "identity", "peripherals"],
            ["hardware"],
            nil,
            ["installs"],
        ])
        XCTAssertEqual(schedules.map(\.plistPath), ["hourly", "fourhourly", "daily", "allmodules", "installs"].map {
            directory.appendingPathComponent("com.github.reportmate.\($0).plist").path
        })
    }

    func testModuleLineLeavesOutDisabledModules() throws {
        let schedules = CollectionSchedule.load(directory: directory.path)
        let hourly = try XCTUnwrap(schedules.first)
        XCTAssertEqual(hourly.moduleSummary(enabled: ["security", "hardware"]), "security, hardware")
        XCTAssertEqual(hourly.moduleSummary(enabled: ["installs"]), "Nothing: its modules are turned off")
        XCTAssertEqual(schedules[3].moduleSummary(enabled: ["installs"]), "All enabled modules")
    }
}
