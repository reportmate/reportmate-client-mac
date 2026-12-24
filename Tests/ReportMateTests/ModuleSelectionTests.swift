import Foundation
import XCTest
@testable import ReportMate

final class ModuleSelectionTests: XCTestCase {
    func testNamedModulesOutsideEnabledModulesAreSkipped() {
        let plan = ModuleSelection.plan(
            requested: ["applications", "inventory", "system", "identity", "peripherals"],
            enabled: ["system", "inventory", "printers"]
        )
        XCTAssertEqual(plan.run, ["inventory", "system", "peripherals"])
        XCTAssertEqual(plan.skipped, ["applications", "identity"])
    }

    func testUnsetEnabledModulesMeansEverything() {
        let all = ReportMateConfiguration().enabledModules
        let plan = ModuleSelection.plan(requested: all + ["displays", "Network"], enabled: all)
        XCTAssertEqual(plan.skipped, [])
    }

    func testEmptyEnabledModulesCollectsNothingButUnknownNamesAreStillReported() {
        let plan = ModuleSelection.plan(requested: ["network", "nonsense"], enabled: [])
        XCTAssertEqual(plan.run, ["nonsense"])
        XCTAssertEqual(plan.skipped, ["network"])
    }

    private let cached: [String: Any] = [
        "metadata": ["enabledModules": ["system", "identity"]],
        "events": [["moduleId": "identity"], ["moduleId": "collection"], ["moduleId": "system"]],
        "system": ["a": 1],
        "identity": ["user": "someone"],
    ]

    func testCachedPayloadLosesDisabledModules() throws {
        let payload = try XCTUnwrap(ModuleSelection.filter(payload: cached, enabled: ["system"]))
        XCTAssertNil(payload["identity"])
        XCTAssertNotNil(payload["system"])
        let metadata = try XCTUnwrap(payload["metadata"] as? [String: Any])
        XCTAssertEqual(metadata["enabledModules"] as? [String], ["system"])
        let events = try XCTUnwrap(payload["events"] as? [[String: Any]])
        XCTAssertEqual(events.compactMap { $0["moduleId"] as? String }, ["system"])
    }

    func testCachedPayloadWithOnlyDisabledModulesIsNotSent() {
        XCTAssertNil(ModuleSelection.filter(payload: cached, enabled: ["network"]))
        XCTAssertNotNil(ModuleSelection.filter(payload: cached, enabled: ["system", "identity"]))
    }

    func testBandwidthTestIsNotRunWhenTurnedOff() async throws {
        var config = ReportMateConfiguration()
        config.merge(with: ["NetworkQualityEnabled": false])
        let processor = NetworkModuleProcessor(configuration: config)
        let start = Date()
        let result = try await processor.networkQualityIfEnabled()
        XCTAssertNil(result)
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
    }
}
