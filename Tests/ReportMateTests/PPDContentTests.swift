import XCTest
@testable import ReportMate

final class PPDContentTests: XCTestCase {
    private var directory: URL!
    private let text = "*Manufacturer: \"HP\"\n*ModelName: \"HP LaserJet\"\n"

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    func testReadsPlainPPD() throws {
        let path = directory.appendingPathComponent("plain.ppd")
        try text.write(to: path, atomically: true, encoding: .utf8)
        XCTAssertEqual(try PeripheralsModuleProcessor.readPPDContent(atPath: path.path), text)
    }

    func testReadsGzippedPPD() throws {
        let plain = directory.appendingPathComponent("printer")
        try text.write(to: plain, atomically: true, encoding: .utf8)
        let gzip = Process()
        gzip.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        gzip.arguments = [plain.path]
        try gzip.run()
        gzip.waitUntilExit()
        let path = directory.appendingPathComponent("printer.gz")
        XCTAssertEqual(try PeripheralsModuleProcessor.readPPDContent(atPath: path.path), text)
    }

    func testRejectsDecompressedOutputOverTheLimit() throws {
        let plain = directory.appendingPathComponent("large")
        try Data(repeating: 0x41, count: 4096).write(to: plain)
        let gzip = Process()
        gzip.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        gzip.arguments = [plain.path]
        try gzip.run()
        gzip.waitUntilExit()
        let path = directory.appendingPathComponent("large.gz")
        XCTAssertThrowsError(try PeripheralsModuleProcessor.readPPDContent(atPath: path.path, maxBytes: 1024))
    }

    func testRejectsTruncatedGzip() throws {
        let plain = directory.appendingPathComponent("short")
        try String(repeating: "*Manufacturer: \"HP\"\n", count: 200).write(to: plain, atomically: true, encoding: .utf8)
        let gzip = Process()
        gzip.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        gzip.arguments = [plain.path]
        try gzip.run()
        gzip.waitUntilExit()
        let whole = try Data(contentsOf: directory.appendingPathComponent("short.gz"))
        let path = directory.appendingPathComponent("truncated.gz")
        try whole.prefix(whole.count - 12).write(to: path)
        XCTAssertThrowsError(try PeripheralsModuleProcessor.readPPDContent(atPath: path.path))
    }

    func testReadsLatin1PPD() throws {
        let path = directory.appendingPathComponent("latin.ppd")
        try Data([0x2A, 0x4E, 0xE9]).write(to: path)
        XCTAssertEqual(try PeripheralsModuleProcessor.readPPDContent(atPath: path.path), "*Né")
    }
}
