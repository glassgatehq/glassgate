import Foundation
import CryptoKit
import Security

public struct MacPinnedTLSRecord: Codable, Equatable, Sendable {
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

public struct MacTlsPinMismatchInfo: Error, Identifiable, Equatable, Sendable {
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

public enum MacGlassgateSPKI {
    public static func isLoopbackHost(_ host: String?) -> Bool {
        guard let raw = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty else {
            return false
        }
        let clean = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return clean == "localhost" || clean == "127.0.0.1" || clean == "::1"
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

public final class MacGlassgatePinStore: @unchecked Sendable {
    private let fileURL: URL
    private let lock = NSLock()
    private var cache: [String: MacPinnedTLSRecord]?

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            self.fileURL = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".glassgate")
                .appendingPathComponent("tls_pins.json")
        }
    }

    private func accountKey(profileID: String, host: String) -> String {
        "\(profileID).\(host.lowercased())"
    }

    private func loadAllLocked() -> [String: MacPinnedTLSRecord] {
        if let cache { return cache }
        guard let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode([String: MacPinnedTLSRecord].self, from: data) else {
            cache = [:]
            return [:]
        }
        cache = decoded
        return decoded
    }

    private func persistAllLocked(_ map: [String: MacPinnedTLSRecord]) {
        cache = map
        let fm = FileManager.default
        let dir = fileURL.deletingLastPathComponent()
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(map) {
            try? data.write(to: fileURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        }
    }

    public func loadRecord(profileID: String, host: String) -> MacPinnedTLSRecord? {
        lock.lock()
        defer { lock.unlock() }
        return loadAllLocked()[accountKey(profileID: profileID, host: host)]
    }

    public func saveRecord(_ record: MacPinnedTLSRecord, profileID: String) {
        lock.lock()
        defer { lock.unlock() }
        var map = loadAllLocked()
        map[accountKey(profileID: profileID, host: record.host)] = record
        persistAllLocked(map)
    }

    public func deleteRecord(profileID: String, host: String) {
        lock.lock()
        defer { lock.unlock() }
        var map = loadAllLocked()
        map.removeValue(forKey: accountKey(profileID: profileID, host: host))
        persistAllLocked(map)
    }

    public func seedExplicitPins(_ pins: [String], profileID: String, host: String) {
        let normalized = pins.compactMap(MacGlassgateSPKI.normalizePin)
        guard !normalized.isEmpty else { return }
        let existing = loadRecord(profileID: profileID, host: host)
        let record = MacPinnedTLSRecord(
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

    public func evaluatePins(
        profileID: String,
        host: String,
        leafPin: String,
        intermediatePin: String?
    ) -> Result<MacPinnedTLSRecord, MacTlsPinMismatchInfo> {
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
                return .failure(MacTlsPinMismatchInfo(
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
                return .failure(MacTlsPinMismatchInfo(
                    host: lowerHost,
                    expectedPins: [existing.leafPin],
                    receivedLeafPin: leafPin,
                    receivedIntermediatePin: intermediatePin
                ))
            }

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
            return .failure(MacTlsPinMismatchInfo(
                host: lowerHost,
                expectedPins: expected,
                receivedLeafPin: leafPin,
                receivedIntermediatePin: intermediatePin
            ))
        }

        let tofu = MacPinnedTLSRecord(
            host: lowerHost,
            leafPin: leafPin,
            intermediatePin: intermediatePin
        )
        saveRecord(tofu, profileID: profileID)
        return .success(tofu)
    }
}

public final class GlassgatePinnedSessionDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    private let pinStore: MacGlassgatePinStore
    private let profileIDProvider: @Sendable () -> String
    private let onMismatch: @Sendable (MacTlsPinMismatchInfo) -> Void

    public init(
        pinStore: MacGlassgatePinStore,
        profileIDProvider: @escaping @Sendable () -> String,
        onMismatch: @escaping @Sendable (MacTlsPinMismatchInfo) -> Void
    ) {
        self.pinStore = pinStore
        self.profileIDProvider = profileIDProvider
        self.onMismatch = onMismatch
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
        if MacGlassgateSPKI.isLoopbackHost(host) {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        var trustError: CFError?
        guard SecTrustEvaluateWithError(serverTrust, &trustError) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        guard let chain = SecTrustCopyCertificateChain(serverTrust) as? [SecCertificate],
              let leafCert = chain.first,
              let leafPin = MacGlassgateSPKI.pinForCertificate(leafCert) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let intermediatePin = chain.count > 1 ? MacGlassgateSPKI.pinForCertificate(chain[1]) : nil

        switch pinStore.evaluatePins(
            profileID: profileIDProvider(),
            host: host,
            leafPin: leafPin,
            intermediatePin: intermediatePin
        ) {
        case .success:
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        case .failure(let mismatch):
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

public enum MacGlassgateSessionFactory {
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
