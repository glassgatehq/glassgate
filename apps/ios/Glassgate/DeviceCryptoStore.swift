import Foundation
import CryptoKit
import Security
import LocalAuthentication

public enum KeyStoreError: Error, LocalizedError {
    case keychainFailure(OSStatus)
    case biometryFailed(String)
    case noPrivateKey
    case secureEnclaveRequired(String)

    public var errorDescription: String? {
        switch self {
        case .keychainFailure(let status): return "Keychain error (\(status))"
        case .biometryFailed(let msg): return "Face ID verification failed: \(msg)"
        case .noPrivateKey: return "No approval key found on this iPhone"
        case .secureEnclaveRequired(let msg): return "Secure Enclave hardware key required: \(msg)"
        }
    }
}

/// Manages the device-bound P-256 approval key (Secure Enclave on physical hardware,
/// Keychain-backed P-256 fallback on iOS Simulator) and session tokens in Keychain.
public final class DeviceCryptoStore: @unchecked Sendable {
    private let keyTag = "com.glassgate.companion.approval.p256.key"
    private let sessionAccount = "com.glassgate.companion.session.token"

    public init() {}

    /// Generates or loads a P-256 signing key and returns its standard SPKI PEM public key.
    /// On physical hardware with Secure Enclave, fails closed rather than downgrading to a software key.
    public func ensureApprovalKey() throws -> (publicKeyPEM: String, fingerprint: String) {
        #if !targetEnvironment(simulator)
        if SecureEnclave.isAvailable {
            if let seData = try loadKeyData(account: keyTag + ".se") {
                do {
                    let seKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: seData)
                    return formatPublicKey(seKey.publicKey)
                } catch {
                    throw KeyStoreError.secureEnclaveRequired(error.localizedDescription)
                }
            }
            var cfErr: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet],
                &cfErr
            ) else {
                throw KeyStoreError.secureEnclaveRequired(
                    cfErr?.takeRetainedValue().localizedDescription ?? "Access control creation failed"
                )
            }
            let enclaveKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            try saveKeyData(enclaveKey.dataRepresentation, account: keyTag + ".se")
            return formatPublicKey(enclaveKey.publicKey)
        }
        #endif

        if let existing = try loadSoftwareKey() {
            return formatPublicKey(existing.publicKey)
        }

        let softwareKey = P256.Signing.PrivateKey()
        try saveKeyData(softwareKey.rawRepresentation, account: keyTag)
        return formatPublicKey(softwareKey.publicKey)
    }

    public var usesSecureEnclave: Bool {
        #if !targetEnvironment(simulator)
        return (try? loadKeyData(account: keyTag + ".se")) != nil || SecureEnclave.isAvailable
        #else
        return false
        #endif
    }

    public func signChallenge(
        _ canonicalChallenge: String,
        requireBiometrics: Bool = true,
        reason: String = "Approve action in glassgate"
    ) async throws -> String {
        let messageData = Data(canonicalChallenge.utf8)

        #if !targetEnvironment(simulator)
        if let seData = try loadKeyData(account: keyTag + ".se") {
            // The Secure Enclave key is protected with `.biometryCurrentSet`, so signing
            // with an LAContext prompts Face ID exactly once and cryptographically binds
            // the biometric verification to the signature. Do not pre-evaluate LAContext
            // separately or iOS will prompt Face ID twice.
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
                    throw KeyStoreError.biometryFailed("Face ID cancelled")
                } catch {
                    let nsErr = error as NSError
                    if nsErr.domain == LAErrorDomain,
                       nsErr.code == LAError.userCancel.rawValue || nsErr.code == LAError.appCancel.rawValue {
                        throw KeyStoreError.biometryFailed("Face ID cancelled")
                    }
                    throw error
                }
            }.value
        }
        #endif

        if requireBiometrics {
            try await authenticateUser(reason: reason)
        }

        guard let swKey = try loadSoftwareKey() else {
            throw KeyStoreError.noPrivateKey
        }
        let sig = try swKey.signature(for: messageData)
        return sig.derRepresentation.base64EncodedString()
    }

    public func formatPublicKey(_ publicKey: P256.Signing.PublicKey) -> (publicKeyPEM: String, fingerprint: String) {
        // Prepend ASN.1 SPKI header for P-256 (prime256v1) to x963Representation (65 bytes)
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

    public func saveSessionToken(_ token: String, profileID: String) throws {
        try saveKeyData(Data(token.utf8), account: "\(sessionAccount).\(profileID)")
    }

    public func loadSessionToken(profileID: String) -> String? {
        guard let data = try? loadKeyData(account: "\(sessionAccount).\(profileID)") else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func deleteSessionToken(profileID: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "\(sessionAccount).\(profileID)"
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func loadSoftwareKey() throws -> P256.Signing.PrivateKey? {
        guard let raw = try loadKeyData(account: keyTag) else { return nil }
        return try P256.Signing.PrivateKey(rawRepresentation: raw)
    }

    /// Verifies the device owner with Face ID / Touch ID (or device passcode) once
    /// before revealing sensitive keys or performing destructive/security actions.
    public func authenticateOwner(reason: String) async throws {
        try await authenticateUser(reason: reason)
    }

    private func authenticateUser(reason: String) async throws {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            #if targetEnvironment(simulator)
            return
            #else
            throw KeyStoreError.biometryFailed(error?.localizedDescription ?? "Face ID unavailable")
            #endif
        }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            if !ok {
                throw KeyStoreError.biometryFailed("Face ID cancelled")
            }
        } catch let laErr as LAError where laErr.code == .userCancel || laErr.code == .appCancel || laErr.code == .systemCancel {
            throw KeyStoreError.biometryFailed("Face ID cancelled")
        }
    }

    private func saveKeyData(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeyStoreError.keychainFailure(status)
        }
    }

    private func loadKeyData(account: String) throws -> Data? {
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
            throw KeyStoreError.keychainFailure(status)
        }
        return data
    }
}
