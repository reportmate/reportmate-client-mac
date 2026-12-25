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
            idempotencyKey: "key-1")
        XCTAssertEqual(String(decoding: text, as: UTF8.self), """
            ReportMate-Signature-v2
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

    func testAKeyOthersCanReadIsNotUsed() throws {
        _ = DeviceSigner(setting: "key", keyPath: keyPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: keyPath)
        XCTAssertNil(DeviceSigner(setting: "key", keyPath: keyPath))
    }

    func testASymbolicLinkIsNotUsed() throws {
        _ = DeviceSigner(setting: "key", keyPath: keyPath)
        let link = directory.appendingPathComponent("link.key").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: keyPath)
        XCTAssertNil(DeviceSigner(setting: "key", keyPath: link))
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
