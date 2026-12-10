import Foundation
import CryptoKit
import Security
import LocalAuthentication

public enum MacKeyStoreError: Error, LocalizedError {
    case keychainFailure(OSStatus)
    case biometryFailed(String)
    case noPrivateKey
    case secureEnclaveUnavailable(String)

    public var errorDescription: String? {
        switch self {
        case .keychainFailure(let status): return "Keychain error (\(status))"
        case .biometryFailed(let msg): return "Touch ID verification failed: \(msg)"
        case .noPrivateKey: return "No Mac approval key found"
        case .secureEnclaveUnavailable(let msg): return "Mac Secure Enclave unavailable: \(msg)"
        }
    }
}

/// Manages macOS Touch ID–gated P-256 approval keys,
/// Keychain-backed `sessionToken` storage, and `0600` permissions on `~/.glassgate/*`.
public final class MacCryptoStore: @unchecked Sendable {
    private let keyTag = "com.glassgate.macos.approval.p256.key"
    private let directKeyTag = "com.glassgate.macos.approval.p256.direct"
    private let sessionAccountPrefix = "com.glassgate.macos.session.token"
    private let enrolledKeyAccountPrefix = "com.glassgate.macos.approval.enrolled"
    private let cacheLock = NSLock()
    private var cachedKeyData: [String: Data] = [:]
    private var cachedTokens: [String: String] = [:]

    public init() {}

    public var usesSecureEnclave: Bool {
        if (try? loadKeyData(account: keyTag + ".se")) != nil {
            return true
        }
        return SecureEnclave.isAvailable
    }

    public func ensureApprovalKey(requireBiometrics: Bool = true) throws -> (publicKeyPEM: String, fingerprint: String) {
        if !requireBiometrics {
            if let direct = try? loadSoftwareKey(account: directKeyTag) {
                return formatPublicKey(direct.publicKey)
            }
            let directKey = P256.Signing.PrivateKey()
            try saveKeyData(directKey.rawRepresentation, account: directKeyTag)
            return formatPublicKey(directKey.publicKey)
        }

        if let seData = try? loadKeyData(account: keyTag + ".se"),
           let seKey = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: seData) {
            return formatPublicKey(seKey.publicKey)
        }

        if let existing = try? loadSoftwareKey(account: keyTag) {
            return formatPublicKey(existing.publicKey)
        }

        if SecureEnclave.isAvailable {
            let flags: SecAccessControlCreateFlags = Self.canEvaluateBiometry()
                ? [.privateKeyUsage, .biometryCurrentSet]
                : [.privateKeyUsage, .userPresence]
            var cfErr: Unmanaged<CFError>?
            if let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags,
                &cfErr
            ),
               let enclaveKey = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) {
                try saveKeyData(enclaveKey.dataRepresentation, account: keyTag + ".se")
                return formatPublicKey(enclaveKey.publicKey)
            }
        }

        let softwareKey = P256.Signing.PrivateKey()
        try saveKeyData(softwareKey.rawRepresentation, account: keyTag)
        return formatPublicKey(softwareKey.publicKey)
    }

    public func signChallenge(
        _ canonicalChallenge: String,
        requireBiometrics: Bool = true,
        reason: String = "Approve action in glassgate"
    ) async throws -> String {
        let messageData = Data(canonicalChallenge.utf8)

        if !requireBiometrics {
            _ = try ensureApprovalKey(requireBiometrics: false)
            guard let directKey = try loadSoftwareKey(account: directKeyTag) else {
                throw MacKeyStoreError.noPrivateKey
            }
            let sig = try directKey.signature(for: messageData)
            return sig.derRepresentation.base64EncodedString()
        }

        if let seData = try? loadKeyData(account: keyTag + ".se") {
            return try await Task.detached(priority: .userInitiated) {
                let context = LAContext()
                context.localizedReason = reason
                do {
                    let seKey = try SecureEnclave.P256.Signing.PrivateKey(
                        dataRepresentation: seData,
                        authenticationContext: context
                    )
                    let sig = try seKey.signature(for: messageData)
                    return sig.derRepresentation.base64EncodedString()
                } catch let laErr as LAError where laErr.code == .userCancel || laErr.code == .appCancel || laErr.code == .systemCancel {
                    throw MacKeyStoreError.biometryFailed("Touch ID cancelled")
                } catch {
                    let nsErr = error as NSError
                    if nsErr.domain == LAErrorDomain,
                       nsErr.code == LAError.userCancel.rawValue || nsErr.code == LAError.appCancel.rawValue {
                        throw MacKeyStoreError.biometryFailed("Touch ID cancelled")
                    }
                    throw error
                }
            }.value
        }

        try await authenticateUser(reason: reason)

        guard let swKey = try loadSoftwareKey(account: keyTag) else {
            throw MacKeyStoreError.noPrivateKey
        }
        let sig = try swKey.signature(for: messageData)
        return sig.derRepresentation.base64EncodedString()
    }

    public func formatPublicKey(_ publicKey: P256.Signing.PublicKey) -> (publicKeyPEM: String, fingerprint: String) {
        let spkiHeader = Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
            0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
            0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
            0x42, 0x00
        ])
        let spkiDER = spkiHeader + publicKey.x963Representation
        let b64 = spkiDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let pem = "-----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----"

        let digest = SHA256.hash(data: spkiDER)
        let fp = "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return (pem, fp)
    }

    // MARK: - Keychain Session Token Storage & Config Migration

    public func saveSessionToken(_ token: String, deviceId: String) throws {
        try saveKeyData(Data(token.utf8), account: "\(sessionAccountPrefix).\(deviceId)")
        cacheLock.lock()
        cachedTokens[deviceId] = token
        cacheLock.unlock()
    }

    public func loadSessionToken(deviceId: String) -> String? {
        cacheLock.lock()
        if let hit = cachedTokens[deviceId] {
            cacheLock.unlock()
            return hit
        }
        cacheLock.unlock()

        guard let data = try? loadKeyData(account: "\(sessionAccountPrefix).\(deviceId)"),
              let token = String(data: data, encoding: .utf8) else {
            return nil
        }
        cacheLock.lock()
        cachedTokens[deviceId] = token
        cacheLock.unlock()
        return token
    }

    public func deleteSessionToken(deviceId: String) {
        cacheLock.lock()
        cachedTokens.removeValue(forKey: deviceId)
        cachedKeyData.removeValue(forKey: "\(sessionAccountPrefix).\(deviceId)")
        cacheLock.unlock()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "\(sessionAccountPrefix).\(deviceId)"
        ]
        SecItemDelete(query as CFDictionary)
    }

    public func markApprovalKeyEnrolled(deviceId: String, fingerprint: String) {
        UserDefaults.standard.set(fingerprint, forKey: "\(enrolledKeyAccountPrefix).\(deviceId)")
    }

    public func enrolledApprovalKeyFingerprint(deviceId: String) -> String? {
        UserDefaults.standard.string(forKey: "\(enrolledKeyAccountPrefix).\(deviceId)")
    }

    /// Migrates any plaintext `sessionToken` out of `~/.glassgate/node.json` into macOS Keychain
    /// and enforces `0600` file permissions on `~/.glassgate/*`.
    public func migrateNodeConfigDirectory(_ dir: URL) -> (config: StoredMacConfig?, sessionToken: String?) {
        let fm = FileManager.default
        if fm.fileExists(atPath: dir.path) {
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            if let files = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                for file in files {
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: file.path, isDirectory: &isDir), !isDir.boolValue {
                        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
                    }
                }
            }
        }

        let macosURL = dir.appendingPathComponent("macos.json")
        let legacyNodeURL = dir.appendingPathComponent("node.json")
        let cfgURL = fm.fileExists(atPath: macosURL.path) ? macosURL : legacyNodeURL
        guard let data = try? Data(contentsOf: cfgURL),
              var cfg = try? JSONDecoder().decode(StoredMacConfig.self, from: data) else {
            return (nil, nil)
        }

        var token = loadSessionToken(deviceId: cfg.deviceId)
        if let legacyToken = cfg.sessionToken, !legacyToken.isEmpty {
            if token == nil || token != legacyToken {
                try? saveSessionToken(legacyToken, deviceId: cfg.deviceId)
                token = legacyToken
            }
            cfg.sessionToken = nil
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let stripped = try? encoder.encode(cfg) {
                try? stripped.write(to: cfgURL, options: .atomic)
                try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cfgURL.path)
            }
        }
        return (cfg, token)
    }

    public func saveMacConfig(_ cfg: StoredMacConfig, to dir: URL) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } else {
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }
        var cleanCfg = cfg
        cleanCfg.sessionToken = nil
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(cleanCfg)
        let macosURL = dir.appendingPathComponent("macos.json")
        try data.write(to: macosURL, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: macosURL.path)
    }

    // MARK: - Helpers

    private static func canEvaluateBiometry() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    private func authenticateUser(reason: String) async throws {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return
        }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            if !ok {
                throw MacKeyStoreError.biometryFailed("Touch ID cancelled")
            }
        } catch let laErr as LAError where laErr.code == .userCancel || laErr.code == .appCancel || laErr.code == .systemCancel {
            throw MacKeyStoreError.biometryFailed("Touch ID cancelled")
        }
    }

    private func loadSoftwareKey(account: String) throws -> P256.Signing.PrivateKey? {
        guard let raw = try loadKeyData(account: account) else { return nil }
        return try P256.Signing.PrivateKey(rawRepresentation: raw)
    }

    private func saveKeyData(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.glassgate.macos",
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(deleteQuery as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw MacKeyStoreError.keychainFailure(status)
        }
        cacheLock.lock()
        cachedKeyData[account] = data
        cacheLock.unlock()
    }

    private func loadKeyData(account: String) throws -> Data? {
        cacheLock.lock()
        if let hit = cachedKeyData[account] {
            cacheLock.unlock()
            return hit
        }
        cacheLock.unlock()

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw MacKeyStoreError.keychainFailure(status)
        }
        cacheLock.lock()
        cachedKeyData[account] = data
        cacheLock.unlock()
        return data
    }
}
