import CryptoKit
import Foundation
import Logging
import Security

/// Signs each report with a key only this device holds, so the server can tell
/// which device sent it. Off unless the DeviceIdentity setting says otherwise:
///
///   off (default)   nothing is added to the report
///   key             a key the client makes for itself and keeps readable by root only
///   <issuer name>   the certificate identity in the keychain issued by a CA of that
///                   common name, falling back to the client's own key when there is
///                   none or it cannot be used
///
/// The headers and the signed text are described in the API's
/// wiki/Device-Credentials.md.
struct DeviceSigner {
    static let signatureVersion = "ReportMate-Signature-v3"
    static let signedPath = "/api/v1/events"
    static let defaultKeyPath = "/Library/Managed Reports/device-identity.key"

    /// One way of signing: a certificate, or a bare public key.
    struct Key {
        let header: String  // "Certificate" or "Key"
        let value: Data     // DER
        let sign: (Data) -> Data?
    }

    /// A label sent when signing did not go as set up, so the server can show it.
    static let problemHeader = "X-Device-Problem"
    /// The server's answer that it kept the label it was sent.
    static let recordedHeader = "X-Device-Problem-Recorded"
    static let noKey = "no_key"
    static let signingFailed = "signing_failed"
    static let replacedKey = "untrusted_key_replaced"

    static func isOn(_ setting: String?) -> Bool {
        let identity = (setting ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return !identity.isEmpty && identity.lowercased() != "off"
    }

    let primary: Key
    /// Set while a replaced key file has not been reported to the server.
    var problem: String?
    /// The client's own key, sent beside a certificate so the server already
    /// trusts it if the certificate goes away.
    let backup: Key?

    private static let logger = Logger(label: "reportmate.identity")

    init(primary: Key, backup: Key?) {
        self.primary = primary
        self.backup = backup
    }

    /// nil when signing is off, or no key can be used. An unsigned report is then
    /// still sent; with signing on it carries the no_key label.
    init?(setting: String?, keyPath: String = DeviceSigner.defaultKeyPath) {
        let identity = (setting ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isOn(identity) else { return nil }

        let own = Self.ownKey(at: keyPath)
        problem = Self.replacementUnreported(keyPath: keyPath) ? Self.replacedKey : nil
        var certificate: Key?
        if identity.lowercased() != "key" {
            certificate = Self.certificateKey(issuer: identity)
            if certificate == nil {
                Self.logger.warning("No usable certificate from issuer '\(identity)'; signing with the client's own key")
            }
        }

        if let certificate {
            primary = certificate
            backup = own
        } else if let own {
            primary = own
            backup = nil
        } else {
            Self.logger.warning("No key could be used; the report will be sent unsigned")
            return nil
        }
    }

    /// What both keys sign. It covers the certificate or key that signs and the
    /// second key, so neither can be swapped, added or taken away on the way, the
    /// other headers the server acts on, and the problem label.
    static func signedText(
        body: Data, serial: String, timestamp: String, nonce: String, server: String,
        key: Data, backupKey: Data? = nil, contentEncoding: String = "", idempotencyKey: String = "",
        problem: String? = nil
    ) -> Data {
        func digest(_ data: Data) -> String {
            SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
        let encoding = contentEncoding.trimmingCharacters(in: .whitespaces).lowercased()
        return Data([
            signatureVersion,
            "POST",
            signedPath,
            digest(body),
            encoding.isEmpty ? "identity" : encoding,
            idempotencyKey.trimmingCharacters(in: .whitespaces),
            serial.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
            timestamp,
            nonce,
            server.lowercased(),
            digest(key),
            backupKey.map(digest) ?? "none",
            problem ?? "none",
        ].joined(separator: "\n").utf8)
    }

    /// The headers for one attempt at sending `body`, which must be the bytes that
    /// go on the wire. Each call has its own time and nonce, since the server
    /// accepts a signature once.
    func headers(
        body: Data, serial: String, server: String, contentEncoding: String = "",
        idempotencyKey: String = "", now: Date = Date()
    ) -> [String: String] {
        let timestamp = String(Int(now.timeIntervalSince1970))
        var generator = SystemRandomNumberGenerator()
        let nonce = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &generator)) }.joined()
        func text(backupKey: Data?) -> Data {
            Self.signedText(
                body: body, serial: serial, timestamp: timestamp, nonce: nonce, server: server,
                key: primary.value, backupKey: backupKey, contentEncoding: contentEncoding,
                idempotencyKey: idempotencyKey, problem: problem)
        }

        // The second key signs first: the text names it only if it can.
        var signed = text(backupKey: backup?.value)
        let second = backup?.sign(signed)
        if backup != nil, second == nil { signed = text(backupKey: nil) }

        guard let signature = primary.sign(signed) else {
            Self.logger.warning("Signing failed; the report is sent unsigned")
            return [Self.problemHeader: Self.signingFailed]
        }
        var headers = [
            "X-Device-Timestamp": timestamp,
            "X-Device-Nonce": nonce,
            "X-Device-Server": server.lowercased(),
            "X-Device-\(primary.header)": primary.value.base64EncodedString(),
            "X-Device-Signature": signature.base64EncodedString(),
        ]
        if let backup, let second {
            headers["X-Device-Backup-Key"] = backup.value.base64EncodedString()
            headers["X-Device-Backup-Signature"] = second.base64EncodedString()
        }
        if let problem { headers[Self.problemHeader] = problem }
        return headers
    }

    // MARK: - The client's own key

    /// What is at the key's path.
    enum StoredKey {
        case key(P256.Signing.PrivateKey)
        case missing
        /// Not a file only this user owns and reads, so somebody else could have
        /// made it.
        case untrusted
        /// Such a file, holding something that is not a key.
        case invalid
        /// It could not be looked at or read. It may well be the key, so it is kept.
        case unreadable
    }

    /// A P-256 key in a file only this user (root, in the service) can read. Not the
    /// Secure Enclave: a launch daemon cannot use it.
    ///
    /// A file at the path that is untrusted or not a key is moved aside and a new
    /// key made, so that planting a file cannot stop the signing.
    static func ownKey(at path: String) -> Key? {
        var stored = readKey(at: path)
        switch stored {
        case .untrusted, .invalid:
            if mayReplace(path), moveAside(path) { stored = readKey(at: path) }
        case .key, .missing, .unreadable:
            break
        }
        if case .missing = stored {
            createKey(at: path)
            stored = readKey(at: path)
        }

        guard case .key(let key) = stored else {
            logger.warning("No key at \(path): it cannot be read, or is not a file only this user owns and reads")
            return nil
        }
        return Key(header: "Key", value: key.publicKey.derRepresentation) { text in
            try? key.signature(for: text).derRepresentation
        }
    }

    static func readKey(at path: String) -> StoredKey {
        var status = stat()
        guard lstat(path, &status) == 0 else { return errno == ENOENT ? .missing : .unreadable }
        guard isOwnPrivateFile(status) else { return .untrusted }

        // Checked again on what was opened, which is what gets read.
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { return .unreadable }
        defer { close(descriptor) }
        guard fstat(descriptor, &status) == 0 else { return .unreadable }
        guard isOwnPrivateFile(status) else { return .untrusted }

        var buffer = [UInt8](repeating: 0, count: 64)
        let length = read(descriptor, &buffer, buffer.count)
        guard length >= 0 else { return .unreadable }
        guard let key = try? P256.Signing.PrivateKey(rawRepresentation: Data(buffer.prefix(length))) else {
            return .invalid
        }
        return .key(key)
    }

    private static func isOwnPrivateFile(_ status: stat) -> Bool {
        status.st_mode & S_IFMT == S_IFREG && status.st_uid == geteuid() && status.st_mode & 0o077 == 0
    }

    // MARK: - Telling the server a key was replaced

    private static func marker(_ keyPath: String) -> String { keyPath + ".replaced" }

    /// Whether a key was replaced and no accepted report has said so yet.
    static func replacementUnreported(keyPath: String) -> Bool {
        var status = stat()
        return lstat(marker(keyPath), &status) == 0
    }

    /// Call only after the server accepted a report that carried the label.
    static func replacementReported(keyPath: String) {
        do {
            try FileManager.default.removeItem(atPath: marker(keyPath))
        } catch {
            logger.warning("\(marker(keyPath)) could not be removed: \(error.localizedDescription)")
        }
    }

    /// The marker is written first, so the file is never gone without it.
    private static func moveAside(_ path: String) -> Bool {
        let descriptor = open(marker(path), O_WRONLY | O_CREAT | O_NOFOLLOW, 0o600)
        if descriptor >= 0 { close(descriptor) }
        guard replacementUnreported(keyPath: path) else {
            logger.warning("\(path) is not this client's key, and \(marker(path)) cannot be written; leaving it")
            return false
        }

        let aside = "\(path).rejected-\(UUID().uuidString)"
        logger.warning("\(path) is not this client's key; moving it to \(aside)")
        // A file flag would keep it in place.
        _ = lchflags(path, 0)
        guard rename(path, aside) == 0 else {
            logger.warning("\(path) could not be moved: \(String(cString: strerror(errno)))")
            return false
        }
        // It may be the key, made readable to others. Only a file that is this
        // user's alone: a hard link would change somebody else's file.
        var status = stat()
        if lstat(aside, &status) == 0, status.st_mode & S_IFMT == S_IFREG, status.st_uid == geteuid(),
           status.st_nlink == 1 {
            _ = chmod(aside, 0o400)
        }
        return true
    }

    /// Root, or the owner of the folder. Anybody else running the client by hand
    /// must not remove the service's key.
    private static func mayReplace(_ path: String) -> Bool {
        if geteuid() == 0 { return true }
        var status = stat()
        return stat((path as NSString).deletingLastPathComponent, &status) == 0 && status.st_uid == geteuid()
    }

    /// Written to a private temporary file and then linked into place, so a half
    /// written or already existing key is never replaced.
    private static func createKey(at path: String) {
        let directory = (path as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)

        let temporary = "\(path).\(UUID().uuidString)"
        let descriptor = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { return }
        defer { unlink(temporary) }

        let raw = P256.Signing.PrivateKey().rawRepresentation
        let written = raw.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
        fsync(descriptor)
        close(descriptor)
        if written == raw.count { _ = link(temporary, path) }
    }

    // MARK: - A certificate identity from the keychain

    /// The newest valid identity from the named issuer that signs without asking
    /// anybody. A key that would show a prompt is treated as unusable.
    static func certificateKey(issuer: String) -> Key? {
        // The keychains are file based (System keychain), where only this call
        // stops macOS from asking the user.
        var wasAllowed: DarwinBoolean = true
        SecKeychainGetUserInteractionAllowed(&wasAllowed)
        SecKeychainSetUserInteractionAllowed(false)
        defer { SecKeychainSetUserInteractionAllowed(wasAllowed.boolValue) }

        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let identities = result as? [SecIdentity] else { return nil }

        let now = Date().timeIntervalSinceReferenceDate
        var candidates: [(notBefore: Double, identity: SecIdentity, certificate: SecCertificate)] = []
        for identity in identities {
            var found: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &found) == errSecSuccess, let certificate = found,
                  let fields = certificateFields(certificate),
                  fields.issuer.caseInsensitiveCompare(issuer) == .orderedSame,
                  fields.notBefore <= now, now <= fields.notAfter else { continue }
            candidates.append((fields.notBefore, identity, certificate))
        }

        for candidate in candidates.sorted(by: { $0.notBefore > $1.notBefore }) {
            var found: SecKey?
            guard SecIdentityCopyPrivateKey(candidate.identity, &found) == errSecSuccess, let privateKey = found,
                  let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any] else { continue }
            let isRSA = (attributes[kSecAttrKeyType as String] as? String) == (kSecAttrKeyTypeRSA as String)
            let algorithm: SecKeyAlgorithm = isRSA
                ? .rsaSignatureMessagePKCS1v15SHA256
                : .ecdsaSignatureMessageX962SHA256
            let sign: (Data) -> Data? = { text in
                var allowed: DarwinBoolean = true
                SecKeychainGetUserInteractionAllowed(&allowed)
                SecKeychainSetUserInteractionAllowed(false)
                defer { SecKeychainSetUserInteractionAllowed(allowed.boolValue) }
                return SecKeyCreateSignature(privateKey, algorithm, text as CFData, nil) as Data?
            }
            // Prove it can be used before offering it.
            guard sign(Data("ReportMate".utf8)) != nil else {
                logger.warning("A certificate from '\(issuer)' is present but its key cannot be used")
                continue
            }
            return Key(header: "Certificate", value: SecCertificateCopyData(candidate.certificate) as Data, sign: sign)
        }
        return nil
    }

    private static func certificateFields(_ certificate: SecCertificate)
        -> (issuer: String, notBefore: Double, notAfter: Double)? {
        let wanted = [kSecOIDX509V1IssuerName, kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter]
        guard let values = SecCertificateCopyValues(certificate, wanted as CFArray, nil) as? [String: Any],
              let name = (values[kSecOIDX509V1IssuerName as String] as? [String: Any])?[kSecPropertyKeyValue as String]
                as? [[String: Any]],
              let notBefore = (values[kSecOIDX509V1ValidityNotBefore as String] as? [String: Any])?[kSecPropertyKeyValue as String]
                as? Double,
              let notAfter = (values[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any])?[kSecPropertyKeyValue as String]
                as? Double,
              let issuer = name.first(where: { ($0[kSecPropertyKeyLabel as String] as? String) == "2.5.4.3" })?[kSecPropertyKeyValue as String]
                as? String else { return nil }
        return (issuer, notBefore, notAfter)
    }
}
