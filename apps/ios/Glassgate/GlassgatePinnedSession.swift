import Foundation
import CryptoKit
import OSLog
import Security

public struct PinnedTLSRecord: Codable, Equatable, Sendable {
    public var host: String
    public var leafPin: String
    public var intermediatePin: String?
    public var explicitPins: [String]
    public var strictLeafMode: Bool
    public var updatedAt: String

    public init(
        host: String,
        leafPin: String,
        intermediatePin: String? = nil,
        explicitPins: [String] = [],
        strictLeafMode: Bool = false,
        updatedAt: String = ISO8601DateFormatter().string(from: Date())
    ) {
        self.host = host
        self.leafPin = leafPin
        self.intermediatePin = intermediatePin
        self.explicitPins = explicitPins
        self.strictLeafMode = strictLeafMode
        self.updatedAt = updatedAt
    }
}

public struct TlsPinMismatchInfo: Error, Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let host: String
    public let expectedPins: [String]
    public let receivedLeafPin: String
    public let receivedIntermediatePin: String?

    public init(
        host: String,
        expectedPins: [String],
        receivedLeafPin: String,
        receivedIntermediatePin: String?
    ) {
        self.host = host
        self.expectedPins = expectedPins
        self.receivedLeafPin = receivedLeafPin
        self.receivedIntermediatePin = receivedIntermediatePin
    }
}

public struct TlsTrustFailure: Equatable, Sendable {
    public let host: String
    public let message: String
    public let isPinMismatch: Bool

    public init(host: String, message: String, isPinMismatch: Bool) {
        self.host = host
        self.message = message
        self.isPinMismatch = isPinMismatch
    }
}

public enum GlassgateSPKI {
    public static func isLoopbackHost(_ host: String?) -> Bool {
        guard let raw = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty else {
            return false
        }
        let clean = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return clean == "localhost" || clean == "127.0.0.1" || clean == "::1"
    }

    public static func isPrivateOrLocalHost(_ host: String?) -> Bool {
        guard let raw = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty else {
            return false
        }
        if isLoopbackHost(raw) || raw.hasSuffix(".local") {
            return true
        }
        let parts = raw.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        if parts[0] == 10 { return true }
        if parts[0] == 192 && parts[1] == 168 { return true }
        if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
        return false
    }

    public static func normalizeServerURL(_ raw: String) -> String? {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty else { return nil }

        if !trimmed.contains("://") {
            let hostPart = trimmed.split(separator: "/", maxSplits: 1).first.map(String.init) ?? trimmed
            let hostOnly = hostPart.hasPrefix("[")
                ? (hostPart.split(separator: "]").first.map { String($0.dropFirst()) } ?? hostPart)
                : (hostPart.split(separator: ":").first.map(String.init) ?? hostPart)
            let scheme = isLoopbackHost(hostOnly) ? "http" : "https"
            trimmed = "\(scheme)://\(trimmed)"
        }

        guard var comps = URLComponents(string: trimmed),
              let host = comps.host,
              !host.isEmpty else {
            return nil
        }

        if comps.scheme?.lowercased() == "http" && !isPrivateOrLocalHost(host) {
            comps.scheme = "https"
        }

        guard let normalized = comps.url?.absoluteString else { return nil }
        return normalized.hasSuffix("/") ? String(normalized.dropLast()) : normalized
    }

    public static func normalizePin(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return trimmed.hasPrefix("sha256/") ? trimmed : "sha256/\(trimmed)"
    }

    public static func pinForCertificate(_ certificate: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(certificate),
              let spki = subjectPublicKeyInfoDER(for: key) else {
            return nil
        }
        let digest = SHA256.hash(data: spki)
        return "sha256/" + Data(digest).base64EncodedString()
    }

    public static func subjectPublicKeyInfoDER(for key: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        guard let rawData = SecKeyCopyExternalRepresentation(key, &error) as Data?,
              let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              let keyType = attrs[kSecAttrKeyType as String] as? String else {
            return nil
        }
        let keySize = (attrs[kSecAttrKeySizeInBits as String] as? Int) ?? 0

        if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            if keySize == 256 {
                let header = Data([
                    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
                    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
                    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
                    0x42, 0x00
                ])
                return header + rawData
            } else if keySize == 384 {
                let header = Data([
                    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86,
                    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B,
                    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00
                ])
                return header + rawData
            }
        } else if keyType == (kSecAttrKeyTypeRSA as String) {
            let rsaAlgId = Data([
                0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
                0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00
            ])
            var bitStringContent = Data([0x00])
            bitStringContent.append(rawData)
            let bitString = asn1TLV(tag: 0x03, value: bitStringContent)
            return asn1TLV(tag: 0x30, value: rsaAlgId + bitString)
        }
        return rawData
    }

    private static func asn1TLV(tag: UInt8, value: Data) -> Data {
        var out = Data([tag])
        let len = value.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len <= 0xFF {
            out.append(0x81)
            out.append(UInt8(len))
        } else {
            out.append(0x82)
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        }
        out.append(value)
        return out
    }
}

public final class GlassgatePinStore: @unchecked Sendable {
    private let accountPrefix = "com.glassgate.companion.tls.pin.v1."
    private let lock = NSLock()

    public init() {}

    private func accountKey(profileID: String, host: String) -> String {
        "\(accountPrefix)\(profileID).\(host.lowercased())"
    }

    public func loadRecord(profileID: String, host: String) -> PinnedTLSRecord? {
        lock.lock()
        defer { lock.unlock() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: accountKey(profileID: profileID, host: host),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(PinnedTLSRecord.self, from: data)
    }

    public func saveRecord(_ record: PinnedTLSRecord, profileID: String) {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? JSONEncoder().encode(record) else { return }
        let account = accountKey(profileID: profileID, host: record.host)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        SecItemDelete(query as CFDictionary)
        _ = SecItemAdd(query as CFDictionary, nil)
    }

    public func deleteRecord(profileID: String, host: String) {
        lock.lock()
        defer { lock.unlock() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: accountKey(profileID: profileID, host: host)
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Clears a non-strict TOFU pin when the user explicitly initiates a fresh QR/token pairing
    /// without explicit pins, so CA rotations (e.g. Cloudflare/Let's Encrypt) do not block re-pairing.
    public func clearNonStrictTofuPin(profileID: String, host: String) {
        guard let existing = loadRecord(profileID: profileID, host: host) else { return }
        guard existing.explicitPins.isEmpty && !existing.strictLeafMode else { return }
        deleteRecord(profileID: profileID, host: host)
    }

    public func seedExplicitPins(_ pins: [String], profileID: String, host: String) {
        let normalized = pins.compactMap(GlassgateSPKI.normalizePin)
        guard !normalized.isEmpty else { return }
        let existing = loadRecord(profileID: profileID, host: host)
        let record = PinnedTLSRecord(
            host: host.lowercased(),
            leafPin: existing?.leafPin ?? normalized[0],
            intermediatePin: existing?.intermediatePin,
            explicitPins: normalized,
            strictLeafMode: existing?.strictLeafMode ?? false
        )
        saveRecord(record, profileID: profileID)
    }

    public func setStrictLeafMode(_ strict: Bool, profileID: String, host: String) {
        guard var rec = loadRecord(profileID: profileID, host: host) else { return }
        rec.strictLeafMode = strict
        rec.updatedAt = ISO8601DateFormatter().string(from: Date())
        saveRecord(rec, profileID: profileID)
    }

    /// Evaluates a verified certificate chain's SPKI pins against stored pin state (or TOFU-pins on first valid handshake).
    public func evaluatePins(
        profileID: String,
        host: String,
        leafPin: String,
        intermediatePin: String?
    ) -> Result<PinnedTLSRecord, TlsPinMismatchInfo> {
        let lowerHost = host.lowercased()
        if var existing = loadRecord(profileID: profileID, host: lowerHost) {
            if !existing.explicitPins.isEmpty {
                let matchesLeaf = existing.explicitPins.contains(leafPin)
                let matchesIntermediate = !existing.strictLeafMode && (intermediatePin.map { existing.explicitPins.contains($0) } ?? false)
                if matchesLeaf || matchesIntermediate {
                    if existing.leafPin != leafPin {
                        existing.leafPin = leafPin
                        existing.intermediatePin = intermediatePin ?? existing.intermediatePin
                        existing.updatedAt = ISO8601DateFormatter().string(from: Date())
                        saveRecord(existing, profileID: profileID)
                    }
                    return .success(existing)
                }
                return .failure(TlsPinMismatchInfo(
                    host: lowerHost,
                    expectedPins: existing.explicitPins,
                    receivedLeafPin: leafPin,
                    receivedIntermediatePin: intermediatePin
                ))
            }

            if existing.strictLeafMode {
                if leafPin == existing.leafPin {
                    return .success(existing)
                }
                return .failure(TlsPinMismatchInfo(
                    host: lowerHost,
                    expectedPins: [existing.leafPin],
                    receivedLeafPin: leafPin,
                    receivedIntermediatePin: intermediatePin
                ))
            }

            // Default Leaf + Intermediate mode (rotation-safe for 60-90 day Let's Encrypt / Caddy renewals)
            if leafPin == existing.leafPin {
                return .success(existing)
            }
            if let pinnedInter = existing.intermediatePin, let recvInter = intermediatePin, pinnedInter == recvInter {
                existing.leafPin = leafPin
                existing.updatedAt = ISO8601DateFormatter().string(from: Date())
                saveRecord(existing, profileID: profileID)
                return .success(existing)
            }

            var expected = [existing.leafPin]
            if let inter = existing.intermediatePin { expected.append(inter) }
            return .failure(TlsPinMismatchInfo(
                host: lowerHost,
                expectedPins: expected,
                receivedLeafPin: leafPin,
                receivedIntermediatePin: intermediatePin
            ))
        }

        // Rotation-safe TOFU fallback on first system-trusted HTTPS handshake
        let tofu = PinnedTLSRecord(
            host: lowerHost,
            leafPin: leafPin,
            intermediatePin: intermediatePin
        )
        saveRecord(tofu, profileID: profileID)
        return .success(tofu)
    }
}

public final class GlassgatePinnedSessionDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.glassgate.companion", category: "tls")
    private let pinStore: GlassgatePinStore
    private let profileIDProvider: @Sendable () -> String
    private let onMismatch: @Sendable (TlsPinMismatchInfo) -> Void
    private let failureLock = NSLock()
    private var lastFailure: TlsTrustFailure?

    public init(
        pinStore: GlassgatePinStore,
        profileIDProvider: @escaping @Sendable () -> String,
        onMismatch: @escaping @Sendable (TlsPinMismatchInfo) -> Void
    ) {
        self.pinStore = pinStore
        self.profileIDProvider = profileIDProvider
        self.onMismatch = onMismatch
    }

    public func consumeLastFailure(forHost host: String? = nil) -> TlsTrustFailure? {
        failureLock.lock()
        defer { failureLock.unlock() }
        guard let current = lastFailure else { return nil }
        if let host, !host.isEmpty, current.host.lowercased() != host.lowercased() {
            return nil
        }
        lastFailure = nil
        return current
    }

    public func clearLastFailure() {
        failureLock.lock()
        defer { failureLock.unlock() }
        lastFailure = nil
    }

    private func recordFailure(_ failure: TlsTrustFailure) {
        failureLock.lock()
        defer { failureLock.unlock() }
        lastFailure = failure
    }

    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let host = challenge.protectionSpace.host
        if GlassgateSPKI.isLoopbackHost(host) {
            clearLastFailure()
            completionHandler(.performDefaultHandling, nil)
            return
        }

        // 1. Always enforce standard Apple system trust evaluation first (pinning only tightens trust).
        var trustError: CFError?
        guard SecTrustEvaluateWithError(serverTrust, &trustError) else {
            let desc = (trustError as Error?)?.localizedDescription ?? "Untrusted TLS certificate"
            Self.logger.error("SecTrustEvaluateWithError failed host=\(host, privacy: .public) reason=\(desc, privacy: .public)")
            recordFailure(TlsTrustFailure(
                host: host,
                message: "TLS verification failed for \(host): \(desc)",
                isPinMismatch: false
            ))
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        // 2. Extract leaf + intermediate SPKI SHA-256 pins
        guard let chain = SecTrustCopyCertificateChain(serverTrust) as? [SecCertificate],
              let leafCert = chain.first,
              let leafPin = GlassgateSPKI.pinForCertificate(leafCert) else {
            Self.logger.error("SPKI extraction failed host=\(host, privacy: .public)")
            recordFailure(TlsTrustFailure(
                host: host,
                message: "Could not inspect TLS certificate chain for \(host).",
                isPinMismatch: false
            ))
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let intermediatePin = chain.count > 1 ? GlassgateSPKI.pinForCertificate(chain[1]) : nil

        let profileID = profileIDProvider()
        switch pinStore.evaluatePins(
            profileID: profileID,
            host: host,
            leafPin: leafPin,
            intermediatePin: intermediatePin
        ) {
        case .success:
            Self.logger.info("TLS pin check passed host=\(host, privacy: .public)")
            clearLastFailure()
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        case .failure(let mismatch):
            Self.logger.error("TLS pin mismatch host=\(host, privacy: .public)")
            recordFailure(TlsTrustFailure(
                host: host,
                message: "TLS certificate changed for \(host). Verify the new certificate with Face ID to continue.",
                isPinMismatch: true
            ))
            onMismatch(mismatch)
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let origURL = task.originalRequest?.url, let nextURL = request.url else {
            completionHandler(nil)
            return
        }
        // Refuse cross-host HTTP redirects and HTTPS -> HTTP downgrades
        if origURL.host?.lowercased() != nextURL.host?.lowercased() {
            completionHandler(nil)
            return
        }
        if origURL.scheme?.lowercased() == "https" && nextURL.scheme?.lowercased() != "https" {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

public enum GlassgateSessionFactory {
    public static func makeHardenedSession(
        delegate: GlassgatePinnedSessionDelegate,
        requestTimeout: TimeInterval = 20,
        resourceTimeout: TimeInterval = 60
    ) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        cfg.timeoutIntervalForRequest = requestTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        return URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }
}
