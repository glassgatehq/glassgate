import Foundation

public struct MacTelemetryRemoteConfig: Decodable, Sendable {
    public let enabled: Bool
    public let optedOut: Bool
    public let posthogKey: String?
    public let posthogHost: String?
}

public final class MacGlassgateTelemetry: @unchecked Sendable {
    public static let shared = MacGlassgateTelemetry()

    private static let optOutDefaultsKey = "com.glassgate.macos.telemetry.optOut"
    private static let anonIDDefaultsKey = "com.glassgate.macos.telemetry.anonID"
    private static let defaultHost = "https://eu.i.posthog.com"
    private static let defaultAPIKey = "phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ"

    private static let allowedKeys: Set<String> = [
        "service",
        "version",
        "platform",
        "decision",
        "grant_mode",
        "outcome",
        "locked_down",
        "tls_pinned",
    ]

    private let lock = NSLock()
    private var remoteConfig: MacTelemetryRemoteConfig?

    public init() {}

    public var localOptOut: Bool {
        get { UserDefaults.standard.bool(forKey: Self.optOutDefaultsKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.optOutDefaultsKey) }
    }

    public static func isEnvOptedOut(_ env: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
        if env["XCTestConfigurationFilePath"] != nil { return true }
        if isFalsy(env["GLASSGATE_TELEMETRY"]) { return true }
        if isFalsy(env["GLASSGATE_TELEMETRY_ENABLED"]) { return true }
        if isTruthy(env["GLASSGATE_TELEMETRY_DISABLED"]) { return true }
        if isTruthy(env["DO_NOT_TRACK"]) { return true }
        return false
    }

    public func updateRemoteConfig(_ cfg: MacTelemetryRemoteConfig?) {
        lock.lock()
        defer { lock.unlock() }
        self.remoteConfig = cfg
    }

    public func currentDistinctID() -> String {
        if let existing = UserDefaults.standard.string(forKey: Self.anonIDDefaultsKey),
           existing.hasPrefix("gg_mac_") {
            return existing
        }
        let fresh = "gg_mac_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(24).lowercased()
        UserDefaults.standard.set(fresh, forKey: Self.anonIDDefaultsKey)
        return fresh
    }

    public static func sanitizeProperties(_ raw: [String: Any]) -> [String: Any] {
        let appVersion = MacAppVersion.current
        var out: [String: Any] = [
            "$process_person_profile": false,
            "$geoip_disable": true,
            "$lib": "glassgate-telemetry-swift",
            "$lib_version": appVersion,
            "service": "glassgate-macos",
            "version": appVersion,
            "platform": "macos",
        ]
        for (k, v) in raw {
            guard allowedKeys.contains(k) else { continue }
            if let b = v as? Bool {
                out[k] = b
            } else if let i = v as? Int {
                out[k] = i
            } else if let d = v as? Double, d.isFinite {
                out[k] = d
            } else if let s = v as? String {
                let trimmed = String(s.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
                if !trimmed.isEmpty && !isSensitiveString(trimmed) {
                    out[k] = trimmed
                }
            }
        }
        return out
    }

    public func capture(_ event: String, properties: [String: Any] = [:]) {
        guard !localOptOut, !Self.isEnvOptedOut() else { return }

        let env = ProcessInfo.processInfo.environment
        lock.lock()
        let remote = self.remoteConfig
        lock.unlock()

        if let remote, (remote.optedOut || !remote.enabled) {
            return
        }

        let apiKey = (
            remote?.posthogKey
            ?? env["GLASSGATE_POSTHOG_KEY"]
            ?? env["POSTHOG_API_KEY"]
            ?? Self.defaultAPIKey
        ).trimmingCharacters(in: .whitespacesAndNewlines)

        guard !apiKey.isEmpty else { return }

        let host = Self.normalizeHost(
            remote?.posthogHost
            ?? env["GLASSGATE_POSTHOG_HOST"]
            ?? env["POSTHOG_HOST"]
            ?? Self.defaultHost
        )
        guard let url = URL(string: "\(host)/capture/") else { return }

        let cleanEvent = String(event.trimmingCharacters(in: .whitespacesAndNewlines).prefix(80))
        guard !cleanEvent.isEmpty else { return }

        let payload: [String: Any] = [
            "api_key": apiKey,
            "event": cleanEvent,
            "distinct_id": currentDistinctID(),
            "properties": Self.sanitizeProperties(properties),
            "timestamp": ISO8601DateFormatter().string(from: Date()),
        ]
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else { return }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 3)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = body

        URLSession.shared.dataTask(with: req) { _, _, _ in }.resume()
    }

    private static func isTruthy(_ v: String?) -> Bool {
        guard let v else { return false }
        return ["1", "true", "yes", "on"].contains(v.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    private static func isFalsy(_ v: String?) -> Bool {
        guard let v else { return false }
        return ["0", "false", "no", "off"].contains(v.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    private static func normalizeHost(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: trimmed),
              let scheme = u.scheme?.lowercased(),
              (scheme == "https" || scheme == "http"),
              u.host != nil else {
            return defaultHost
        }
        return trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    private static func isSensitiveString(_ s: String) -> Bool {
        let lower = s.lowercased()
        if lower.contains("http://") || lower.contains("https://") { return true }
        if lower.contains("@") && lower.contains(".") { return true }
        if lower.contains("/users/") || lower.contains("/home/") { return true }
        if s.contains("-----BEGIN") || s.contains("ghp_") || s.contains("sk-") || s.contains("gg_") {
            return true
        }
        return false
    }
}
