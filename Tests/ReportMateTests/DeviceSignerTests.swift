import CryptoKit
import Foundation
import XCTest
@testable import ReportMate

final class DeviceSignerTests: XCTestCase {
    private var directory: URL!
    private var keyPath: String { directory.appendingPathComponent("device-identity.key").path }

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("signer-\(UUID().uuidString)")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    /// The same vector the API's tests assert.
    func testSignedTextMatchesTheServer() {
        let text = DeviceSigner.signedText(
            body: Data("report".utf8), serial: " abc123 ", timestamp: "1790000000",
            nonce: "00112233445566778899aabbccddeeff", server: "Reports.Example.org",
            key: Data("primary".utf8), backupKey: Data("backup".utf8), contentEncoding: "GZIP",
            idempotencyKey: "key-1", problem: "untrusted_key_replaced")
        XCTAssertEqual(String(decoding: text, as: UTF8.self), """
            ReportMate-Signature-v3
            POST
            /api/v1/events
            845e91831319e89c4d656bdb80c278ac09a7230d61e5dfd2e1b1fbb436ac8917
            gzip
            key-1
            ABC123
            1790000000
            00112233445566778899aabbccddeeff
            reports.example.org
            986a1b7135f4986150aa5fa0028feeaa66cdaf3ed6a00a355dd86e042f7fb494
            54d00d867758cef816bc4685f58e327b949712b07ebd17c3485f3ffc9e9f5133
            untrusted_key_replaced
            """)
        let alone = DeviceSigner.signedText(
            body: Data(), serial: "A", timestamp: "1", nonce: "n", server: "s", key: Data())
        XCTAssertTrue(String(decoding: alone, as: UTF8.self).hasSuffix("\nnone"))
        XCTAssertTrue(String(decoding: alone, as: UTF8.self).contains("\nidentity\n\n"))
    }

    func testTheSecondKeyIsNamedOnlyWhenItSigns() throws {
        let own = try XCTUnwrap(DeviceSigner.ownKey(at: keyPath))
        let private_ = P256.Signing.PrivateKey()
        let first = DeviceSigner.Key(header: "Certificate", value: Data("certificate".utf8)) {
            try? private_.signature(for: $0).derRepresentation
        }
        let mute = DeviceSigner.Key(header: "Key", value: own.value) { _ in nil }
        for (backup, named) in [(own, true), (mute, false)] {
            let body = Data("report".utf8)
            let headers = DeviceSigner(primary: first, backup: backup).headers(
                body: body, serial: "ABC123", server: "s", contentEncoding: "gzip", idempotencyKey: "k")
            XCTAssertEqual(headers["X-Device-Backup-Key"] != nil, named)
            let text = DeviceSigner.signedText(
                body: body, serial: "ABC123", timestamp: try XCTUnwrap(headers["X-Device-Timestamp"]),
                nonce: try XCTUnwrap(headers["X-Device-Nonce"]), server: "s", key: first.value,
                backupKey: named ? own.value : nil, contentEncoding: "gzip", idempotencyKey: "k")
            let signature = try P256.Signing.ECDSASignature(
                derRepresentation: XCTUnwrap(Data(base64Encoded: XCTUnwrap(headers["X-Device-Signature"]))))
            XCTAssertTrue(private_.publicKey.isValidSignature(signature, for: text))
        }
    }

    func testOffByDefault() {
        XCTAssertNil(DeviceSigner(setting: nil, keyPath: keyPath))
        XCTAssertNil(DeviceSigner(setting: "Off", keyPath: keyPath))
        XCTAssertFalse(FileManager.default.fileExists(atPath: keyPath))
        XCTAssertNil(ReportMateConfiguration().deviceIdentity)
    }

    func testOwnKeyIsPrivateKeptAndSignsWhatIsSent() throws {
        let signer = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        let permissions = try FileManager.default.attributesOfItem(atPath: keyPath)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)

        let body = Data("report".utf8)
        let headers = signer.headers(body: body, serial: "ABC123", server: "Reports.example.org")
        let publicKey = try P256.Signing.PublicKey(
            derRepresentation: XCTUnwrap(Data(base64Encoded: XCTUnwrap(headers["X-Device-Key"]))))
        let signature = try P256.Signing.ECDSASignature(
            derRepresentation: XCTUnwrap(Data(base64Encoded: XCTUnwrap(headers["X-Device-Signature"]))))
        let text = DeviceSigner.signedText(
            body: body, serial: "ABC123", timestamp: try XCTUnwrap(headers["X-Device-Timestamp"]),
            nonce: try XCTUnwrap(headers["X-Device-Nonce"]), server: "reports.example.org",
            key: signer.primary.value)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: text))

        let again = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertEqual(again.primary.value, signer.primary.value)
        XCTAssertNotEqual(again.headers(body: body, serial: "ABC123", server: "reports.example.org")["X-Device-Nonce"],
                          headers["X-Device-Nonce"])
    }

    private var movedAside: [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? [])
            .filter { $0.hasPrefix("device-identity.key.rejected-") }
    }

    func testAPlantedKeyFileIsMovedAsideAndReported() throws {
        let original = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertNil(original.problem)
        let files = FileManager.default
        let elsewhere = directory.appendingPathComponent("elsewhere.key").path
        try files.copyItem(atPath: keyPath, toPath: elsewhere)

        let plants: [() throws -> Void] = [
            { try files.setAttributes([.posixPermissions: 0o644], ofItemAtPath: self.keyPath) },
            { try files.removeItem(atPath: self.keyPath)
              try files.createSymbolicLink(atPath: self.keyPath, withDestinationPath: elsewhere) },
            { try Data("not a key".utf8).write(to: URL(fileURLWithPath: self.keyPath)) },
            { try files.removeItem(atPath: self.keyPath)
              try files.createDirectory(atPath: self.keyPath + "/inside", withIntermediateDirectories: true) },
        ]
        for (index, plant) in plants.enumerated() {
            try plant()
            let signer = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
            XCTAssertNotEqual(signer.primary.value, original.primary.value)
            XCTAssertEqual(signer.problem, DeviceSigner.replacedKey)
            XCTAssertEqual(signer.headers(body: Data(), serial: "A", server: "s")["X-Device-Problem"],
                           "untrusted_key_replaced")
            XCTAssertEqual(try files.attributesOfItem(atPath: keyPath)[.posixPermissions] as? Int, 0o600)
            XCTAssertEqual(movedAside.count, index + 1, "nothing is deleted")
            DeviceSigner.replacementReported(keyPath: keyPath)
        }
        XCTAssertTrue(files.fileExists(atPath: elsewhere), "the link's target is left alone")
        XCTAssertEqual(try files.attributesOfItem(atPath: elsewhere)[.posixPermissions] as? Int, 0o600)
    }

    func testAReplacedKeyIsReportedUntilAReportSayingSoIsAccepted() throws {
        _ = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        try Data("not a key".utf8).write(to: URL(fileURLWithPath: keyPath))
        var request = URLRequest(url: URL(string: "https://reports.example.org/api/v1/events")!)
        request.httpBody = Data("report".utf8)
        request.setValue("ABC123", forHTTPHeaderField: "X-Device-Serial")

        let first = APIClient.signed(request, by: DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertEqual(first.value(forHTTPHeaderField: "X-Device-Problem"), "untrusted_key_replaced")
        APIClient.noteReported(first, result: .failure(.httpError(503, "")), keyPath: keyPath)

        // A later run still says it.
        let second = APIClient.signed(request, by: DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertEqual(second.value(forHTTPHeaderField: "X-Device-Problem"), "untrusted_key_replaced")

        // Success that does not say the label was kept leaves it to be said again.
        let api = #"{"success": true, "message": "stored"}"#
        let kept = ["X-Device-Problem-Recorded": "untrusted_key_replaced"]
        for (body, headers) in [
            ("<html>Sign in to the network</html>", [:]),
            ("{}", [:]),
            ("<html>Sign in</html>", kept),
            (api, [:]),
            (#"{"success": false}"#, kept),
        ] {
            APIClient.noteReported(second, result: answer(body, headers), keyPath: keyPath)
            XCTAssertTrue(DeviceSigner.replacementUnreported(keyPath: keyPath), "\(body) \(headers)")
        }
        APIClient.noteReported(request, result: answer(api, kept), keyPath: keyPath)
        XCTAssertTrue(DeviceSigner.replacementUnreported(keyPath: keyPath), "that request did not carry it")
        APIClient.noteReported(second, result: answer(api, kept), keyPath: keyPath)
        XCTAssertNil(try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath)).problem)
    }

    private func answer(_ body: String, _ headers: [String: String]) -> Result<TransmissionResponse, APIError> {
        APIClient.interpret(Data(body.utf8), HTTPURLResponse(
            url: URL(string: "https://reports.example.org/api/v1/events")!,
            statusCode: 200, httpVersion: nil, headerFields: headers)!)
    }

    func testAKeyThatCannotBeReadIsKept() throws {
        try XCTSkipIf(geteuid() == 0, "root reads any file")
        let original = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        let files = FileManager.default
        try files.setAttributes([.posixPermissions: 0o000], ofItemAtPath: keyPath)

        guard case .unreadable = DeviceSigner.readKey(at: keyPath) else { return XCTFail("not a read error") }
        XCTAssertNil(DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertEqual(movedAside, [])
        XCTAssertFalse(DeviceSigner.replacementUnreported(keyPath: keyPath))

        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyPath)
        let again = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        XCTAssertEqual(again.primary.value, original.primary.value)
    }

    func testAReportThatCannotBeSignedSaysSo() throws {
        var request = URLRequest(url: URL(string: "https://reports.example.org/api/v1/events")!)
        request.httpBody = Data("report".utf8)
        request.setValue("ABC123", forHTTPHeaderField: "X-Device-Serial")
        XCTAssertEqual(APIClient.signed(request, by: nil, expected: true).value(forHTTPHeaderField: "X-Device-Problem"),
                       "no_key")
        XCTAssertNil(APIClient.signed(request, by: nil).value(forHTTPHeaderField: "X-Device-Problem"))
        XCTAssertFalse(DeviceSigner.isOn(" off "))
        XCTAssertTrue(DeviceSigner.isOn("key"))

        let mute = DeviceSigner.Key(header: "Key", value: Data("key".utf8)) { _ in nil }
        XCTAssertEqual(DeviceSigner(primary: mute, backup: nil).headers(body: Data(), serial: "A", server: "s"),
                       ["X-Device-Problem": "signing_failed"])
    }

    func testAMissingCertificateFallsBackToTheOwnKey() throws {
        let signer = try XCTUnwrap(DeviceSigner(setting: "No Such Issuer \(UUID().uuidString)", keyPath: keyPath))
        XCTAssertEqual(signer.primary.header, "Key")
        XCTAssertNil(signer.backup)
    }

    func testEachSendOfARequestIsSignedAfresh() throws {
        let signer = try XCTUnwrap(DeviceSigner(setting: "key", keyPath: keyPath))
        var request = URLRequest(url: URL(string: "https://reports.example.org/api/v1/events")!)
        request.httpBody = Data("report".utf8)
        XCTAssertNil(APIClient.signed(request, by: signer).value(forHTTPHeaderField: "X-Device-Signature"),
                     "no serial number to sign for")
        request.setValue("ABC123", forHTTPHeaderField: "X-Device-Serial")
        let first = APIClient.signed(request, by: signer).value(forHTTPHeaderField: "X-Device-Nonce")
        let second = APIClient.signed(request, by: signer).value(forHTTPHeaderField: "X-Device-Nonce")
        XCTAssertNotNil(first)
        XCTAssertNotEqual(first, second)
        XCTAssertNil(APIClient.signed(request, by: nil).value(forHTTPHeaderField: "X-Device-Signature"))
    }
}
