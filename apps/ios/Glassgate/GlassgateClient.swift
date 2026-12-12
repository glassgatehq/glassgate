import Foundation
import OSLog
import UIKit
import UserNotifications

private extension KeyedDecodingContainer {
    func decodeFlexibleInt(forKey key: Key) throws -> Int {
        if let intVal = try? decode(Int.self, forKey: key) {
            return intVal
        }
        if let strVal = try? decode(String.self, forKey: key),
           let parsed = Int(strVal.trimmingCharacters(in: .whitespacesAndNewlines)) {
            return parsed
        }
        if let doubleVal = try? decode(Double.self, forKey: key) {
            return Int(doubleVal)
        }
        throw DecodingError.typeMismatch(
            Int.self,
            DecodingError.Context(
                codingPath: codingPath + [key],
                debugDescription: "Expected Int or numeric String for key \(key.stringValue)"
            )
        )
    }

    func decodeFlexibleIntIfPresent(forKey key: Key) -> Int? {
        guard contains(key) else { return nil }
        if (try? decodeNil(forKey: key)) == true { return nil }
        if let intVal = try? decode(Int.self, forKey: key) {
            return intVal
        }
        if let strVal = try? decode(String.self, forKey: key),
           let parsed = Int(strVal.trimmingCharacters(in: .whitespacesAndNewlines)) {
            return parsed
        }
        if let doubleVal = try? decode(Double.self, forKey: key) {
            return Int(doubleVal)
        }
        return nil
    }
}

public struct InstanceProfile: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public var name: String
    public var baseURL: String
    public var workspaceID: String
    public var deviceID: String?
    public var userDeviceID: String?

    public init(
        id: String = UUID().uuidString,
        name: String,
        baseURL: String,
        workspaceID: String,
        deviceID: String? = nil,
        userDeviceID: String? = nil
    ) {
        self.id = id
        self.name = name
        self.baseURL = baseURL
        self.workspaceID = workspaceID
        self.deviceID = deviceID
        self.userDeviceID = userDeviceID
    }
}

public struct PairingPayload: Equatable, Sendable {
    public let pairingToken: String
    public let instanceURL: String
    public let workspaceID: String
    public let tlsSpkiPins: [String]

    public static func parse(
        _ raw: String,
        defaultBaseURL: String = "http://localhost:4100",
        defaultWorkspaceID: String = ""
    ) -> PairingPayload? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if let url = URL(string: trimmed),
           let scheme = url.scheme?.lowercased(),
           (scheme == "glassgate" || scheme == "https" || scheme == "http"),
           let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
           let token = comps.queryItems?.first(where: { $0.name == "token" })?.value,
           !token.isEmpty {
            let rawResolved = comps.queryItems?.first(where: { $0.name == "url" })?.value ?? defaultBaseURL
            let resolvedURL = GlassgateSPKI.normalizeServerURL(rawResolved) ?? rawResolved
            let resolvedWS = comps.queryItems?.first(where: { $0.name == "ws" })?.value ?? defaultWorkspaceID
            let rawPins = comps.queryItems?.first(where: { $0.name == "pins" })?.value ?? ""
            let pins = rawPins
                .split(separator: ",")
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return PairingPayload(
                pairingToken: token,
                instanceURL: resolvedURL,
                workspaceID: resolvedWS,
                tlsSpkiPins: pins
            )
        }

        let normalizedDefault = GlassgateSPKI.normalizeServerURL(defaultBaseURL) ?? defaultBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return PairingPayload(
            pairingToken: trimmed,
            instanceURL: normalizedDefault,
            workspaceID: defaultWorkspaceID,
            tlsSpkiPins: []
        )
    }
}

public enum GrantMode: String, Codable, CaseIterable, Sendable {
    case once
    case leaseCalls5 = "lease_calls_5"
    case lease15m = "lease_15m"
    case lease1h = "lease_1h"
    case agentAlways = "agent_always"
    case profileAlways = "profile_always"
    case toolAlways = "tool_always"
    case trustConnection = "trust_connection"

    public var label: String {
        label(for: nil, appName: nil)
    }

    public func label(for accessMode: String?, appName: String? = nil) -> String {
        let isRead = accessMode == "read"
        switch self {
        case .once: return "Once only"
        case .leaseCalls5: return "Next 5 calls"
        case .lease15m: return isRead ? "Reads · 15 min" : "Allow · 15 min"
        case .lease1h: return isRead ? "Reads · 1 hour" : "Allow · 1 hour"
        case .agentAlways: return isRead ? "Always (this agent)" : "Always (this app · agent)"
        case .profileAlways: return "Always (Profile)"
        case .toolAlways: return "Always (this tool)"
        case .trustConnection:
            if let appName, !appName.isEmpty {
                return "Always · Trust \(appName)"
            }
            return "Always · Mark Private"
        }
    }
}

public struct ApprovalGrantPolicy: Codable, Sendable {
    public let category: String
    public let permittedGrantModes: [String]
    public let defaultGrantMode: String
    public let recoverableWhenExpired: Bool
    public let accessMode: String?
}

public struct ApprovalTrustedFacts: Codable, Sendable {
    public let service: String?
    public let provider: String?
    public let tool: String?
    public let toolId: String?
    public let firewallStatus: String?
    public let accessLevel: String?
    public let plainImpacts: [String]?
    public let repo: String?
    public let title: String?
    public let repoSlug: String?
    public let branch: String?
    public let messagePreview: String?
}

public struct ApprovalItem: Codable, Identifiable, Sendable {
    public let id: String
    public let workspace_id: String?
    public let workspace_name: String?
    public let workspace_slug: String?
    public let subject_id: String?
    public let agent_name: String?
    public let agent_client_type: String?
    public let action: String
    public let resource_summary: String
    public let destination: String
    public let key_fingerprint: String?
    public let operation_digest: String
    public let policy_revision: Int
    public let security_epoch: Int
    public let status: String
    public let grant_mode: String?
    public let grant_scope: String?
    public let profile_id: String?
    public let profile_name: String?
    public let profile_agents_count: Int?
    public let grant_policy: ApprovalGrantPolicy?
    public let trusted_facts: ApprovalTrustedFacts?
    public let agent_reported_reason: String?
    public let expires_at: String
    public let decided_at: String?
    public let created_at: String?

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, workspace_slug, subject_id, agent_name, agent_client_type
        case action, resource_summary, destination, key_fingerprint, operation_digest
        case policy_revision, security_epoch, status, grant_mode, grant_scope
        case profile_id, profile_name, profile_agents_count, grant_policy
        case trusted_facts, agent_reported_reason, expires_at, decided_at, created_at
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try? c.decodeIfPresent(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        workspace_slug = try? c.decodeIfPresent(String.self, forKey: .workspace_slug)
        subject_id = try? c.decodeIfPresent(String.self, forKey: .subject_id)
        agent_name = try? c.decodeIfPresent(String.self, forKey: .agent_name)
        agent_client_type = try? c.decodeIfPresent(String.self, forKey: .agent_client_type)
        action = try c.decode(String.self, forKey: .action)
        resource_summary = try c.decode(String.self, forKey: .resource_summary)
        destination = try c.decode(String.self, forKey: .destination)
        key_fingerprint = try? c.decodeIfPresent(String.self, forKey: .key_fingerprint)
        operation_digest = try c.decode(String.self, forKey: .operation_digest)
        policy_revision = c.decodeFlexibleIntIfPresent(forKey: .policy_revision) ?? 0
        security_epoch = c.decodeFlexibleIntIfPresent(forKey: .security_epoch) ?? 1
        status = try c.decode(String.self, forKey: .status)
        grant_mode = try? c.decodeIfPresent(String.self, forKey: .grant_mode)
        grant_scope = try? c.decodeIfPresent(String.self, forKey: .grant_scope)
        profile_id = try? c.decodeIfPresent(String.self, forKey: .profile_id)
        profile_name = try? c.decodeIfPresent(String.self, forKey: .profile_name)
        profile_agents_count = c.decodeFlexibleIntIfPresent(forKey: .profile_agents_count)
        grant_policy = try? c.decodeIfPresent(ApprovalGrantPolicy.self, forKey: .grant_policy)
        trusted_facts = try? c.decodeIfPresent(ApprovalTrustedFacts.self, forKey: .trusted_facts)
        agent_reported_reason = try? c.decodeIfPresent(String.self, forKey: .agent_reported_reason)
        expires_at = try c.decode(String.self, forKey: .expires_at)
        decided_at = try? c.decodeIfPresent(String.self, forKey: .decided_at)
        created_at = try? c.decodeIfPresent(String.self, forKey: .created_at)
    }
}

public struct FeatureFlags: Codable, Equatable, Sendable {
    public let enableDiagnostics: Bool

    public init(enableDiagnostics: Bool = false) {
        self.enableDiagnostics = enableDiagnostics
    }

    enum CodingKeys: String, CodingKey {
        case enableDiagnostics
        case diagnostics
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enableDiagnostics =
            (try? c.decode(Bool.self, forKey: .enableDiagnostics)) ??
            (try? c.decode(Bool.self, forKey: .diagnostics)) ??
            false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(enableDiagnostics, forKey: .enableDiagnostics)
    }
}

public struct ApprovalChallengeResponse: Codable, Sendable {
    public struct Challenge: Codable, Sendable {
        public let nonce: String
    }
    public let challenge: Challenge
    public let canonicalChallenge: String
    public let revision: Int

    enum CodingKeys: String, CodingKey {
        case challenge, canonicalChallenge, revision
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        challenge = try c.decode(Challenge.self, forKey: .challenge)
        canonicalChallenge = try c.decode(String.self, forKey: .canonicalChallenge)
        revision = try c.decodeFlexibleInt(forKey: .revision)
    }
}

public struct ReceiptResourceItem: Codable, Sendable, Hashable {
    public let resourceType: String
    public let resourceId: String
    public let displayLabel: String
    public let accessKind: String
}

public struct ReceiptItem: Codable, Identifiable, Sendable {
    public let id: String
    public let workspace_id: String?
    public let workspace_name: String?
    public let workspace_slug: String?
    public let agent_name: String?
    public let agent_client_type: String?
    public let adapter: String
    public let action: String
    public let stage: String
    public let plain_summary: String
    public let destination: String?
    public let result_status: String?
    public let trace_id: String?
    public let policy_revision: Int?
    public let agent_reported_reason: String?
    public let resources: [ReceiptResourceItem]?
    public let created_at: String

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, workspace_slug, agent_name, agent_client_type
        case adapter, action, stage, plain_summary, destination, result_status, trace_id
        case policy_revision, agent_reported_reason, resources, created_at
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try? c.decodeIfPresent(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        workspace_slug = try? c.decodeIfPresent(String.self, forKey: .workspace_slug)
        agent_name = try? c.decodeIfPresent(String.self, forKey: .agent_name)
        agent_client_type = try? c.decodeIfPresent(String.self, forKey: .agent_client_type)
        adapter = try c.decode(String.self, forKey: .adapter)
        action = try c.decode(String.self, forKey: .action)
        stage = try c.decode(String.self, forKey: .stage)
        plain_summary = try c.decode(String.self, forKey: .plain_summary)
        destination = try? c.decodeIfPresent(String.self, forKey: .destination)
        result_status = try? c.decodeIfPresent(String.self, forKey: .result_status)
        trace_id = try? c.decodeIfPresent(String.self, forKey: .trace_id)
        policy_revision = c.decodeFlexibleIntIfPresent(forKey: .policy_revision)
        agent_reported_reason = try? c.decodeIfPresent(String.self, forKey: .agent_reported_reason)
        resources = try? c.decodeIfPresent([ReceiptResourceItem].self, forKey: .resources)
        created_at = try c.decode(String.self, forKey: .created_at)
    }
}

public struct WorkspaceProfileSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let base_preset: String?
}

public struct WorkspaceSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let slug: String
    public let safety_ceiling: String
    public let suspended: Bool
    public let connectionsCount: Int
    public let profiles: [WorkspaceProfileSummary]
    public let role: String?

    /// A missing `role` (older servers) is treated as owner; the server still enforces owner-only actions.
    public var isOwner: Bool { role == nil || role == "owner" }

    enum CodingKeys: String, CodingKey {
        case id, name, slug, safety_ceiling, suspended, connectionsCount, profiles, role
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        slug = try c.decode(String.self, forKey: .slug)
        safety_ceiling = (try? c.decode(String.self, forKey: .safety_ceiling)) ?? "none"
        suspended = (try? c.decode(Bool.self, forKey: .suspended)) ?? false
        connectionsCount = c.decodeFlexibleIntIfPresent(forKey: .connectionsCount) ?? 0
        profiles = (try? c.decode([WorkspaceProfileSummary].self, forKey: .profiles)) ?? []
        role = try? c.decodeIfPresent(String.self, forKey: .role)
    }
}

public struct HarnessBindingSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let workspace_id: String
    public let workspace_name: String?
    public let agent_id: String
    public let profile_id: String?
    public let profile_name: String?
    public let preset: String
    public let enabled: Bool

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, agent_id, profile_id, profile_name, preset, enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try c.decode(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        agent_id = try c.decode(String.self, forKey: .agent_id)
        profile_id = try? c.decodeIfPresent(String.self, forKey: .profile_id)
        profile_name = try? c.decodeIfPresent(String.self, forKey: .profile_name)
        preset = (try? c.decode(String.self, forKey: .preset)) ?? "balanced"
        enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? true
    }
}

public struct HarnessSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let client_type: String
    public let routing_mode: String
    public let active_workspace_id: String?
    public let status: String
    public let effective_workspace_id: String?
    public let effective_workspace_name: String?
    public let effective_binding: HarnessBindingSummary?
    public let last_seen_at: String?
    public let bindings: [HarnessBindingSummary]

    enum CodingKeys: String, CodingKey {
        case id, name, client_type, routing_mode, active_workspace_id, status
        case effective_workspace_id, effective_workspace_name
        case effective_binding, last_seen_at, bindings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        client_type = (try? c.decode(String.self, forKey: .client_type)) ?? "cli"
        routing_mode = (try? c.decode(String.self, forKey: .routing_mode)) ?? "follow_user"
        active_workspace_id = try? c.decodeIfPresent(String.self, forKey: .active_workspace_id)
        status = (try? c.decode(String.self, forKey: .status)) ?? "active"
        effective_workspace_id = try? c.decodeIfPresent(String.self, forKey: .effective_workspace_id)
        effective_workspace_name = try? c.decodeIfPresent(String.self, forKey: .effective_workspace_name)
        effective_binding = try? c.decodeIfPresent(HarnessBindingSummary.self, forKey: .effective_binding)
        last_seen_at = try? c.decodeIfPresent(String.self, forKey: .last_seen_at)
        bindings = (try? c.decode([HarnessBindingSummary].self, forKey: .bindings)) ?? []
    }
}

public struct UserDeviceBinding: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let workspace_id: String
    public let workspace_name: String
    public let user_device_id: String
    public let device_id: String
    public let enabled: Bool
    public let device_status: String
    public let acknowledged_epoch: Int?
    public let has_push: Bool

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, user_device_id, device_id, enabled
        case device_status, acknowledged_epoch, has_push
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try c.decode(String.self, forKey: .workspace_id)
        workspace_name = try c.decode(String.self, forKey: .workspace_name)
        user_device_id = try c.decode(String.self, forKey: .user_device_id)
        device_id = try c.decode(String.self, forKey: .device_id)
        enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? true
        device_status = (try? c.decode(String.self, forKey: .device_status)) ?? "active"
        acknowledged_epoch = c.decodeFlexibleIntIfPresent(forKey: .acknowledged_epoch)
        has_push = (try? c.decode(Bool.self, forKey: .has_push)) ?? false
    }
}

public struct UserDeviceSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let platform: String
    public let status: String
    public let assign_mode: String
    public let capabilities: [String]?
    public let purpose: String
    public let algorithm: String
    public let fingerprint: String
    public let has_push: Bool
    public let apns_environment: String?
    public let last_seen_at: String?
    public let created_at: String
    public let bindings: [UserDeviceBinding]

    enum CodingKeys: String, CodingKey {
        case id, name, platform, status, assign_mode, capabilities, purpose
        case algorithm, fingerprint, has_push, apns_environment, last_seen_at, created_at, bindings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        platform = try c.decode(String.self, forKey: .platform)
        status = try c.decode(String.self, forKey: .status)
        assign_mode = (try? c.decode(String.self, forKey: .assign_mode)) ?? "all_spaces"
        capabilities = try? c.decodeIfPresent([String].self, forKey: .capabilities)
        purpose = (try? c.decode(String.self, forKey: .purpose)) ?? "approval"
        algorithm = (try? c.decode(String.self, forKey: .algorithm)) ?? "ecdsa-p256-sha256"
        fingerprint = (try? c.decode(String.self, forKey: .fingerprint)) ?? ""
        has_push = (try? c.decode(Bool.self, forKey: .has_push)) ?? false
        apns_environment = try? c.decodeIfPresent(String.self, forKey: .apns_environment)
        last_seen_at = try? c.decodeIfPresent(String.self, forKey: .last_seen_at)
        created_at = (try? c.decode(String.self, forKey: .created_at)) ?? ""
        bindings = (try? c.decodeIfPresent([UserDeviceBinding].self, forKey: .bindings)) ?? []
    }
}

public struct SecurityStatus: Codable, Sendable {
    public let securityEpoch: Int
    public let lockedDown: Bool
    public let reason: String?
    public let instanceId: String?
    /// Instance-wide lockdown is only offered to the instance owner of a self-hosted server.
    public let instanceLockdownAvailable: Bool?
    public let instanceRestoreAvailable: Bool?

    enum CodingKeys: String, CodingKey {
        case securityEpoch, lockedDown, reason, instanceId, instanceLockdownAvailable, instanceRestoreAvailable
    }

    public init(
        securityEpoch: Int,
        lockedDown: Bool,
        reason: String?,
        instanceId: String? = nil,
        instanceLockdownAvailable: Bool? = nil,
        instanceRestoreAvailable: Bool? = nil
    ) {
        self.securityEpoch = securityEpoch
        self.lockedDown = lockedDown
        self.reason = reason
        self.instanceId = instanceId
        self.instanceLockdownAvailable = instanceLockdownAvailable
        self.instanceRestoreAvailable = instanceRestoreAvailable
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        securityEpoch = c.decodeFlexibleIntIfPresent(forKey: .securityEpoch) ?? 1
        lockedDown = (try? c.decode(Bool.self, forKey: .lockedDown)) ?? false
        reason = try? c.decodeIfPresent(String.self, forKey: .reason)
        instanceId = try? c.decodeIfPresent(String.self, forKey: .instanceId)
        instanceLockdownAvailable = try? c.decodeIfPresent(Bool.self, forKey: .instanceLockdownAvailable)
        instanceRestoreAvailable = try? c.decodeIfPresent(Bool.self, forKey: .instanceRestoreAvailable)
    }
}

public struct ApnsJobSummary: Codable, Equatable, Sendable {
    public let status: String
    public let last_error: String?
    public let updated_at: String
}

public struct ServerPushStatus: Codable, Equatable, Sendable {
    public let apnsConfigured: Bool
    public let apnsBundleId: String?
    public let apnsSandboxDefault: Bool?
    public let thisDeviceHasPush: Bool
    public let thisDeviceEnvironment: String?
    public let pushSubscriptionsCount: Int
    public let lastApnsJob: ApnsJobSummary?

    enum CodingKeys: String, CodingKey {
        case apnsConfigured, apnsBundleId, apnsSandboxDefault
        case thisDeviceHasPush, thisDeviceEnvironment, pushSubscriptionsCount, lastApnsJob
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        apnsConfigured = (try? c.decode(Bool.self, forKey: .apnsConfigured)) ?? false
        apnsBundleId = try? c.decodeIfPresent(String.self, forKey: .apnsBundleId)
        apnsSandboxDefault = try? c.decodeIfPresent(Bool.self, forKey: .apnsSandboxDefault)
        thisDeviceHasPush = (try? c.decode(Bool.self, forKey: .thisDeviceHasPush)) ?? false
        thisDeviceEnvironment = try? c.decodeIfPresent(String.self, forKey: .thisDeviceEnvironment)
        pushSubscriptionsCount = c.decodeFlexibleIntIfPresent(forKey: .pushSubscriptionsCount) ?? 0
        lastApnsJob = try? c.decodeIfPresent(ApnsJobSummary.self, forKey: .lastApnsJob)
    }
}

public struct FirewallEnginesStatus: Codable, Equatable, Sendable {
    public let heuristic: Bool
    public let sidecarConfigured: Bool
    public let sidecarReachable: Bool
    public let sidecarModel: String?
    public let cloudflareClef: Bool
    public let typesafeJev: Bool

    public init(
        heuristic: Bool = true,
        sidecarConfigured: Bool = false,
        sidecarReachable: Bool = false,
        sidecarModel: String? = nil,
        cloudflareClef: Bool = false,
        typesafeJev: Bool = false
    ) {
        self.heuristic = heuristic
        self.sidecarConfigured = sidecarConfigured
        self.sidecarReachable = sidecarReachable
        self.sidecarModel = sidecarModel
        self.cloudflareClef = cloudflareClef
        self.typesafeJev = typesafeJev
    }
}

public struct FirewallSummaryStats: Codable, Equatable, Sendable {
    public let totalCalls: Int
    public let blockedCount: Int
    public let approvalCount: Int
    public let redactedCount: Int
    public let avgLatencyMs: Int

    public init(
        totalCalls: Int = 0,
        blockedCount: Int = 0,
        approvalCount: Int = 0,
        redactedCount: Int = 0,
        avgLatencyMs: Int = 0
    ) {
        self.totalCalls = totalCalls
        self.blockedCount = blockedCount
        self.approvalCount = approvalCount
        self.redactedCount = redactedCount
        self.avgLatencyMs = avgLatencyMs
    }

    enum CodingKeys: String, CodingKey {
        case totalCalls, blockedCount, approvalCount, redactedCount, avgLatencyMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        totalCalls = c.decodeFlexibleIntIfPresent(forKey: .totalCalls) ?? 0
        blockedCount = c.decodeFlexibleIntIfPresent(forKey: .blockedCount) ?? 0
        approvalCount = c.decodeFlexibleIntIfPresent(forKey: .approvalCount) ?? 0
        redactedCount = c.decodeFlexibleIntIfPresent(forKey: .redactedCount) ?? 0
        avgLatencyMs = c.decodeFlexibleIntIfPresent(forKey: .avgLatencyMs) ?? 0
    }
}

public struct FirewallCoverageStats: Codable, Equatable, Sendable {
    public let activeConnectionsCount: Int
    public let cleanToolsCount: Int
    public let flaggedToolsCount: Int

    public init(activeConnectionsCount: Int = 0, cleanToolsCount: Int = 0, flaggedToolsCount: Int = 0) {
        self.activeConnectionsCount = activeConnectionsCount
        self.cleanToolsCount = cleanToolsCount
        self.flaggedToolsCount = flaggedToolsCount
    }

    enum CodingKeys: String, CodingKey {
        case activeConnectionsCount, cleanToolsCount, flaggedToolsCount
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        activeConnectionsCount = c.decodeFlexibleIntIfPresent(forKey: .activeConnectionsCount) ?? 0
        cleanToolsCount = c.decodeFlexibleIntIfPresent(forKey: .cleanToolsCount) ?? 0
        flaggedToolsCount = c.decodeFlexibleIntIfPresent(forKey: .flaggedToolsCount) ?? 0
    }
}

public struct FirewallToolFinding: Codable, Equatable, Sendable {
    public let severity: String?
    public let code: String?
    public let detail: String?
}

public struct FirewallFlaggedTool: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let workspace_id: String?
    public let workspace_name: String?
    public let name: String
    public let description: String?
    public let provider: String
    public let connection_name: String?
    public let firewall_status: String
    public let firewall_findings: [FirewallToolFinding]?

    public var displayName: String {
        let stripped = name.contains(":") ? String(name.split(separator: ":", maxSplits: 1).last ?? Substring(name)) : name
        return stripped.replacingOccurrences(of: "_", with: " ").capitalized
    }

    public var rawToolName: String {
        name.contains(":") ? String(name.split(separator: ":", maxSplits: 1).last ?? Substring(name)) : name
    }

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, name, description, provider, connection_name, firewall_status, firewall_findings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try? c.decodeIfPresent(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        name = try c.decode(String.self, forKey: .name)
        description = try? c.decodeIfPresent(String.self, forKey: .description)
        provider = (try? c.decode(String.self, forKey: .provider)) ?? "remote_mcp"
        connection_name = try? c.decodeIfPresent(String.self, forKey: .connection_name)
        firewall_status = (try? c.decode(String.self, forKey: .firewall_status)) ?? "poisoning_suspected"
        firewall_findings = try? c.decodeIfPresent([FirewallToolFinding].self, forKey: .firewall_findings)
    }
}

public struct FirewallEventItem: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let workspace_id: String?
    public let workspace_name: String?
    public let trace_id: String?
    public let stage: String
    public let provider: String
    public let model: String?
    public let outcome: String
    public let hook_id: String?
    public let score: Double?
    public let latency_ms: Int
    public let created_at: String

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, trace_id, stage, provider, model
        case outcome, hook_id, score, latency_ms, created_at
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try? c.decodeIfPresent(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        trace_id = try? c.decodeIfPresent(String.self, forKey: .trace_id)
        stage = (try? c.decode(String.self, forKey: .stage)) ?? "before_execute"
        provider = (try? c.decode(String.self, forKey: .provider)) ?? "heuristic"
        model = try? c.decodeIfPresent(String.self, forKey: .model)
        outcome = (try? c.decode(String.self, forKey: .outcome)) ?? "allow"
        hook_id = try? c.decodeIfPresent(String.self, forKey: .hook_id)
        score = try? c.decodeIfPresent(Double.self, forKey: .score)
        latency_ms = c.decodeFlexibleIntIfPresent(forKey: .latency_ms) ?? 0
        created_at = (try? c.decode(String.self, forKey: .created_at)) ?? ""
    }
}

public struct FirewallSpaceStatus: Codable, Identifiable, Equatable, Sendable {
    public var id: String { workspace_id }
    public let workspace_id: String
    public let workspace_name: String
    public let enabled: Bool
    public let mode: String
    public let provider: String
    public let flagged_tools_count: Int
    public let blocked_count: Int

    enum CodingKeys: String, CodingKey {
        case workspace_id, workspace_name, enabled, mode, provider, flagged_tools_count, blocked_count
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        workspace_id = try c.decode(String.self, forKey: .workspace_id)
        workspace_name = try c.decode(String.self, forKey: .workspace_name)
        enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? false
        mode = (try? c.decode(String.self, forKey: .mode)) ?? "enforce"
        provider = (try? c.decode(String.self, forKey: .provider)) ?? "local_onnx"
        flagged_tools_count = c.decodeFlexibleIntIfPresent(forKey: .flagged_tools_count) ?? 0
        blocked_count = c.decodeFlexibleIntIfPresent(forKey: .blocked_count) ?? 0
    }
}

public struct FirewallOverview: Codable, Equatable, Sendable {
    public let windowDays: Int
    public let enabledSpacesCount: Int
    public let totalSpacesCount: Int
    public let activeMode: String
    public let engines: FirewallEnginesStatus
    public let summary: FirewallSummaryStats
    public let coverage: FirewallCoverageStats
    public let flaggedTools: [FirewallFlaggedTool]
    public let recentEvents: [FirewallEventItem]
    public let spaces: [FirewallSpaceStatus]

    enum CodingKeys: String, CodingKey {
        case windowDays, enabledSpacesCount, totalSpacesCount, activeMode
        case engines, summary, coverage, flaggedTools, recentEvents, spaces
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        windowDays = c.decodeFlexibleIntIfPresent(forKey: .windowDays) ?? 30
        enabledSpacesCount = c.decodeFlexibleIntIfPresent(forKey: .enabledSpacesCount) ?? 0
        totalSpacesCount = c.decodeFlexibleIntIfPresent(forKey: .totalSpacesCount) ?? 0
        activeMode = (try? c.decode(String.self, forKey: .activeMode)) ?? "off"
        engines = (try? c.decode(FirewallEnginesStatus.self, forKey: .engines)) ?? FirewallEnginesStatus()
        summary = (try? c.decode(FirewallSummaryStats.self, forKey: .summary)) ?? FirewallSummaryStats()
        coverage = (try? c.decode(FirewallCoverageStats.self, forKey: .coverage)) ?? FirewallCoverageStats()
        flaggedTools = (try? c.decode([FirewallFlaggedTool].self, forKey: .flaggedTools)) ?? []
        recentEvents = (try? c.decode([FirewallEventItem].self, forKey: .recentEvents)) ?? []
        spaces = (try? c.decode([FirewallSpaceStatus].self, forKey: .spaces)) ?? []
    }
}

public struct MemorySuggestionItem: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let workspace_id: String?
    public let workspace_name: String?
    public let workspace_slug: String?
    public let vault_id: String?
    public let vault_name: String?
    public let scope: String
    public let category: String
    public let classification: String
    public let trust_status: String
    public let source_origin: String
    public let source_ref: String?
    public let title: String
    public let content: String
    public let entities: [String]
    public let contains_secret_warning: Bool
    public let revision: Int
    public let created_at: String
    public let updated_at: String

    public init(
        id: String,
        workspace_id: String? = nil,
        workspace_name: String? = nil,
        workspace_slug: String? = nil,
        vault_id: String? = nil,
        vault_name: String? = nil,
        scope: String = "default",
        category: String = "fact",
        classification: String = "general",
        trust_status: String = "proposed",
        source_origin: String = "agent",
        source_ref: String? = nil,
        title: String,
        content: String,
        entities: [String] = [],
        contains_secret_warning: Bool = false,
        revision: Int = 1,
        created_at: String = "",
        updated_at: String = ""
    ) {
        self.id = id
        self.workspace_id = workspace_id
        self.workspace_name = workspace_name
        self.workspace_slug = workspace_slug
        self.vault_id = vault_id
        self.vault_name = vault_name
        self.scope = scope
        self.category = category
        self.classification = classification
        self.trust_status = trust_status
        self.source_origin = source_origin
        self.source_ref = source_ref
        self.title = title
        self.content = content
        self.entities = entities
        self.contains_secret_warning = contains_secret_warning
        self.revision = revision
        self.created_at = created_at
        self.updated_at = updated_at
    }

    public var sourceAgentName: String {
        guard let ref = source_ref?.trimmingCharacters(in: .whitespacesAndNewlines), !ref.isEmpty else {
            return source_origin == "agent" ? "AI Agent" : source_origin.capitalized
        }
        if ref.hasPrefix("agent:") {
            let trimmed = String(ref.dropFirst(6)).trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "AI Agent" : trimmed
        }
        return ref
    }

    public var isMemoryBankDoc: Bool {
        scope == "memory-bank" || category == "memory_bank_doc"
    }

    public var displayVaultName: String {
        let trimmed = vault_name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? "General" : trimmed
    }

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, workspace_slug, vault_id, vault_name
        case scope, category, classification, trust_status, source_origin, source_ref
        case title, content, entities, contains_secret_warning, revision, created_at, updated_at
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        workspace_id = try? c.decodeIfPresent(String.self, forKey: .workspace_id)
        workspace_name = try? c.decodeIfPresent(String.self, forKey: .workspace_name)
        workspace_slug = try? c.decodeIfPresent(String.self, forKey: .workspace_slug)
        vault_id = try? c.decodeIfPresent(String.self, forKey: .vault_id)
        vault_name = try? c.decodeIfPresent(String.self, forKey: .vault_name)
        scope = (try? c.decode(String.self, forKey: .scope)) ?? "default"
        category = (try? c.decode(String.self, forKey: .category)) ?? "fact"
        classification = (try? c.decode(String.self, forKey: .classification)) ?? "general"
        trust_status = (try? c.decode(String.self, forKey: .trust_status)) ?? "proposed"
        source_origin = (try? c.decode(String.self, forKey: .source_origin)) ?? "agent"
        source_ref = try? c.decodeIfPresent(String.self, forKey: .source_ref)
        title = try c.decode(String.self, forKey: .title)
        content = try c.decode(String.self, forKey: .content)
        entities = (try? c.decodeIfPresent([String].self, forKey: .entities)) ?? []
        contains_secret_warning = (try? c.decode(Bool.self, forKey: .contains_secret_warning)) ?? false
        revision = c.decodeFlexibleIntIfPresent(forKey: .revision) ?? 1
        created_at = (try? c.decode(String.self, forKey: .created_at)) ?? ""
        updated_at = (try? c.decode(String.self, forKey: .updated_at)) ?? created_at
    }
}

private struct StatusResponse: Decodable {
    let status: String?
    let ok: Bool?
}

@MainActor
public final class GlassgateClient: ObservableObject {
    public static let appVersion = "0.2.1"
    private static let profilesStorageKey = "com.glassgate.companion.profiles.v2"
    private static let selectedProfileStorageKey = "com.glassgate.companion.selectedProfileID.v2"

    @Published public var profiles: [InstanceProfile] = [
        InstanceProfile(
            id: "local-bench",
            name: "glassgate",
            baseURL: "http://localhost:4100",
            workspaceID: ""
        )
    ] {
        didSet { persistProfiles() }
    }
    @Published public var selectedProfileID: String = "local-bench" {
        didSet {
            UserDefaults.standard.set(selectedProfileID, forKey: Self.selectedProfileStorageKey)
            profileIDBox.set(selectedProfileID)
            refreshTlsPinState()
        }
    }
    @Published public var workspaces: [WorkspaceSummary] = []
    @Published public var harnesses: [HarnessSummary] = []
    @Published public var security: SecurityStatus = SecurityStatus(securityEpoch: 1, lockedDown: false, reason: nil)
    @Published public var approvals: [ApprovalItem] = []
    @Published public var memorySuggestions: [MemorySuggestionItem] = []
    @Published public var receipts: [ReceiptItem] = []
    @Published public var userDevices: [UserDeviceSummary] = []
    @Published public var firewallOverview: FirewallOverview?
    @Published public var serverPushStatus: ServerPushStatus?
    @Published public var enableDiagnostics: Bool = false
    @Published public var busyApprovalIDs: Set<String> = []
    @Published public var busyMemoryIDs: Set<String> = []
    @Published public var lastError: String?
    @Published public var isSessionExpired: Bool = false
    @Published public var statusNotice: String?
    @Published public var sseConnected: Bool = false
    @Published public var sseConnecting: Bool = false
    @Published public var sseLastError: String?
    @Published public var pushStatus: String = "Not registered"
    @Published public var pushPermissionDenied: Bool = false
    @Published public var apnsTokenHex: String?
    @Published public var openApprovalsSignal: Int = 0
    @Published public var hapticSuccessCount: Int = 0
    @Published public var hapticWarningCount: Int = 0
    @Published public var tlsPinMismatch: TlsPinMismatchInfo?
    @Published public var currentPinnedTLS: PinnedTLSRecord?

    public let cryptoStore = DeviceCryptoStore()
    public let pinStore = GlassgatePinStore()
    private static let logger = Logger(subsystem: "com.glassgate.companion", category: "client")
    private var sseTask: Task<Void, Never>?
    private var lastRegisteredPushKey: String?
    private let profileIDBox = ProfileIDBox("local-bench")
    private var pendingPairingRetry: (pairingToken: String, instanceURL: String, workspaceID: String, tlsSpkiPins: [String])?

    private final class ProfileIDBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value: String
        init(_ initial: String) { self.value = initial }
        func get() -> String {
            lock.lock()
            defer { lock.unlock() }
            return value
        }
        func set(_ next: String) {
            lock.lock()
            defer { lock.unlock() }
            value = next
        }
    }

    private lazy var pinnedDelegate: GlassgatePinnedSessionDelegate = {
        let store = pinStore
        let box = profileIDBox
        return GlassgatePinnedSessionDelegate(
            pinStore: store,
            profileIDProvider: { box.get() },
            onMismatch: { [weak self] mismatch in
                Task { @MainActor [weak self] in
                    self?.tlsPinMismatch = mismatch
                    self?.hapticWarningCount += 1
                }
            }
        )
    }()

    private lazy var apiSession: URLSession = {
        GlassgateSessionFactory.makeHardenedSession(delegate: pinnedDelegate, requestTimeout: 20, resourceTimeout: 45)
    }()

    private lazy var sseSession: URLSession = {
        GlassgateSessionFactory.makeHardenedSession(delegate: pinnedDelegate, requestTimeout: 45, resourceTimeout: 60 * 60 * 24)
    }()

    public init() {
        if let data = UserDefaults.standard.data(forKey: Self.profilesStorageKey),
           let decoded = try? JSONDecoder().decode([InstanceProfile].self, from: data),
           !decoded.isEmpty {
            self.profiles = decoded
        }
        if let savedID = UserDefaults.standard.string(forKey: Self.selectedProfileStorageKey),
           profiles.contains(where: { $0.id == savedID }) {
            self.selectedProfileID = savedID
        }
        self.profileIDBox.set(self.selectedProfileID)
        refreshTlsPinState()
    }

    public func refreshTlsPinState() {
        guard let url = URL(string: activeProfile.baseURL), let host = url.host, !GlassgateSPKI.isLoopbackHost(host) else {
            currentPinnedTLS = nil
            return
        }
        currentPinnedTLS = pinStore.loadRecord(profileID: selectedProfileID, host: host)
    }

    public var isLoopbackServer: Bool {
        guard let host = URL(string: activeProfile.baseURL)?.host else { return false }
        return GlassgateSPKI.isLoopbackHost(host) && activeProfile.baseURL.lowercased().hasPrefix("http://")
    }

    public func setStrictLeafPin(_ strict: Bool) {
        guard let host = URL(string: activeProfile.baseURL)?.host else { return }
        pinStore.setStrictLeafMode(strict, profileID: selectedProfileID, host: host)
        refreshTlsPinState()
    }

    public func acceptNewTlsPin(_ mismatch: TlsPinMismatchInfo) async {
        guard await authenticateForSensitiveAction(reason: "Trust new TLS certificate for \(mismatch.host)") else { return }
        let rec = PinnedTLSRecord(
            host: mismatch.host,
            leafPin: mismatch.receivedLeafPin,
            intermediatePin: mismatch.receivedIntermediatePin,
            explicitPins: [],
            strictLeafMode: currentPinnedTLS?.strictLeafMode ?? false
        )
        pinStore.saveRecord(rec, profileID: selectedProfileID)
        tlsPinMismatch = nil
        refreshTlsPinState()
        statusNotice = "Updated TLS pin for \(mismatch.host)"
        hapticSuccessCount += 1
        if let retry = pendingPairingRetry {
            pendingPairingRetry = nil
            do {
                try await pairDevice(
                    pairingToken: retry.pairingToken,
                    instanceURL: retry.instanceURL,
                    workspaceID: retry.workspaceID,
                    tlsSpkiPins: retry.tlsSpkiPins
                )
            } catch {
                lastError = error.localizedDescription
                hapticWarningCount += 1
            }
            return
        }
        await refreshAll()
        ensureLiveStreamRunning(forceReconnect: true)
    }

    public func resetTlsPinForCurrentServer() async {
        guard let host = URL(string: activeProfile.baseURL)?.host,
              !GlassgateSPKI.isLoopbackHost(host) else { return }
        guard await authenticateForSensitiveAction(reason: "Reset saved TLS certificate pin for \(host)") else { return }
        pinStore.deleteRecord(profileID: selectedProfileID, host: host)
        tlsPinMismatch = nil
        refreshTlsPinState()
        statusNotice = "Cleared saved TLS pin for \(host)"
        hapticSuccessCount += 1
        await refreshAll()
        ensureLiveStreamRunning(forceReconnect: true)
    }

    public func checkServerConnection(baseURL: String? = nil) async -> String {
        let rawBase = baseURL ?? activeProfile.baseURL
        guard let normalized = GlassgateSPKI.normalizeServerURL(rawBase),
              let url = URL(string: normalized + "/healthz"),
              let host = url.host else {
            return "Invalid server URL"
        }
        let resolvedIPs = Self.resolveIPs(host: host)
        let started = Date()
        do {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 12)
            req.httpMethod = "GET"
            let (_, response) = try await apiSession.data(for: req)
            refreshTlsPinState()
            let ms = Int(Date().timeIntervalSince(started) * 1000)
            if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                Self.logger.info("Health check succeeded host=\(host, privacy: .public) status=\(http.statusCode)")
                return "Connected (\(ms) ms)"
            }
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            Self.logger.warning("Health check non-2xx host=\(host, privacy: .public) status=\(code)")
            return "Server responded HTTP \(code) (IPs: \(resolvedIPs))"
        } catch {
            let ns = error as NSError
            Self.logger.error("Health check failed host=\(host, privacy: .public) domain=\(ns.domain, privacy: .public) code=\(ns.code)")
            return "\(describeError(error, host: host))\nResolved IPs: \(resolvedIPs)"
        }
    }

    private static func resolveIPs(host: String) -> String {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return "unresolved"
        }
        defer { freeaddrinfo(first) }
        var addrs: [String] = []
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let cur = ptr {
            if let sa = cur.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(cur.pointee.ai_addrlen), &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let s = buf.withUnsafeBufferPointer { ptr -> String in
                        let bytes = ptr.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                        return String(decoding: bytes, as: UTF8.self)
                    }
                    if !addrs.contains(s) { addrs.append(s) }
                }
            }
            ptr = cur.pointee.ai_next
        }
        return addrs.isEmpty ? "none" : addrs.prefix(3).joined(separator: ", ")
    }

    private func persistProfiles() {
        if let data = try? JSONEncoder().encode(profiles) {
            UserDefaults.standard.set(data, forKey: Self.profilesStorageKey)
        }
    }

    // MARK: - Push Notifications

    public func requestPushNotifications() async {
        let center = UNUserNotificationCenter.current()
        let openAction = UNNotificationAction(
            identifier: "OPEN_APPROVAL",
            title: "Review with Face ID",
            options: [.foreground]
        )
        let approvalCategory = UNNotificationCategory(
            identifier: "APPROVAL_REQUEST",
            actions: [openAction],
            intentIdentifiers: [],
            options: []
        )
        let reviewMemoryAction = UNNotificationAction(
            identifier: "OPEN_MEMORY_SUGGESTION",
            title: "Review Memory Suggestion",
            options: [.foreground]
        )
        let memoryCategory = UNNotificationCategory(
            identifier: "MEMORY_SUGGESTION",
            actions: [reviewMemoryAction],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([approvalCategory, memoryCategory])

        do {
            let granted = try await center.requestAuthorization(options: [.alert, .sound, .badge])
            if granted {
                pushPermissionDenied = false
                pushStatus = "Requesting APNs token..."
                UIApplication.shared.registerForRemoteNotifications()
            } else {
                pushPermissionDenied = true
                pushStatus = "Permission denied in iOS Settings"
            }
        } catch {
            pushStatus = "Permission error: \(error.localizedDescription)"
        }
    }

    public func handleDeviceToken(_ tokenData: Data) {
        let hex = tokenData.map { String(format: "%02x", $0) }.joined()
        self.apnsTokenHex = hex
        self.pushPermissionDenied = false
        self.pushStatus = "Token acquired, registering..."
        Task {
            await registerPushTokenIfReady()
        }
    }

    public func handlePushRegistrationError(_ error: Error) {
        self.pushStatus = "Unavailable: \(error.localizedDescription)"
    }

    public func handleNotificationTap() {
        openApprovalsSignal += 1
        Task {
            await refreshAll()
        }
    }

    /// Detects the target APNs environment ("sandbox" vs "production") based on build configuration
    /// and embedded provisioning profile metadata.
    public static func detectApnsEnvironment() -> String {
        #if DEBUG
        return "sandbox"
        #else
        // In App Store and TestFlight distribution builds, Apple removes embedded.mobileprovision,
        // and APNs delivery always uses the production gateway.
        guard let provisionPath = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") else {
            return "production"
        }
        // If an embedded.mobileprovision exists (e.g. local developer-signed Release build or Ad-Hoc build),
        // check whether it was provisioned for development APNs.
        guard let provisionData = try? Data(contentsOf: URL(fileURLWithPath: provisionPath)),
              let provisionString = String(data: provisionData, encoding: .ascii) else {
            return "production"
        }
        if provisionString.contains("<key>aps-environment</key>") && provisionString.contains("<string>development</string>") {
            return "sandbox"
        }
        return "production"
        #endif
    }

    public func registerPushTokenIfReady(force: Bool = false) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = effectiveDeviceID else {
            if apnsTokenHex != nil {
                pushStatus = "Waiting for device pairing"
            }
            return
        }
        guard let apnsToken = apnsTokenHex, !apnsToken.isEmpty else {
            return
        }
        let p = activeProfile
        let env = Self.detectApnsEnvironment()
        let regKey = "\(p.baseURL)|\(p.workspaceID)|\(deviceID)|\(apnsToken)|\(env)"
        if !force && lastRegisteredPushKey == regKey {
            return
        }

        struct PushRegisterResp: Codable {
            let opaqueHandle: String
            let registered: Bool
            let syncedSpaces: Int?
        }
        var body: [String: Any] = [
            "deviceId": deviceID,
            "apnsToken": apnsToken,
            "environment": env
        ]
        if !p.workspaceID.isEmpty {
            body["workspaceId"] = p.workspaceID
        }
        do {
            let _: PushRegisterResp = try await request(
                baseURL: p.baseURL,
                path: "/v1/push/register",
                method: "POST",
                token: token,
                jsonBody: body
            )
            lastRegisteredPushKey = regKey
            pushStatus = "Active"
        } catch {
            pushStatus = "Registration failed: \(error.localizedDescription)"
        }
    }

    // MARK: - Live Updates (SSE)

    public func startLiveStream() {
        sseTask?.cancel()
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else {
            sseConnected = false
            sseConnecting = false
            return
        }
        let p = activeProfile
        let cleanBase = p.baseURL
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !cleanBase.isEmpty else { return }

        let session = sseSession
        let fallbackWorkspaceID = p.workspaceID
        sseConnecting = true
        sseLastError = nil

        sseTask = Task { [weak self] in
            var useWorkspaceFallback = false

            while !Task.isCancelled {
                var comps = URLComponents(string: cleanBase + "/v1/events")
                if useWorkspaceFallback && !fallbackWorkspaceID.isEmpty {
                    comps?.queryItems = [URLQueryItem(name: "workspaceId", value: fallbackWorkspaceID)]
                } else {
                    comps?.queryItems = [URLQueryItem(name: "scope", value: "all")]
                }
                guard let url = comps?.url else {
                    await MainActor.run {
                        self?.sseConnected = false
                        self?.sseConnecting = false
                        self?.sseLastError = "Invalid server URL"
                    }
                    return
                }

                do {
                    var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 45)
                    req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                    req.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
                    req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

                    await MainActor.run { self?.sseConnecting = true }
                    let (bytes, response) = try await session.bytes(for: req)

                    guard let http = response as? HTTPURLResponse else {
                        await MainActor.run {
                            self?.sseConnected = false
                            self?.sseConnecting = false
                            self?.sseLastError = "Invalid server response"
                        }
                        try? await Task.sleep(nanoseconds: 2_500_000_000)
                        continue
                    }

                    if http.statusCode == 400 && !useWorkspaceFallback && !fallbackWorkspaceID.isEmpty {
                        useWorkspaceFallback = true
                        continue
                    }

                    if http.statusCode == 401 {
                        await MainActor.run {
                            self?.sseConnected = false
                            self?.sseConnecting = false
                            self?.isSessionExpired = true
                            self?.sseLastError = "Device session expired — re-pair iPhone"
                        }
                        return
                    }

                    guard http.statusCode == 200 else {
                        await MainActor.run {
                            self?.sseConnected = false
                            self?.sseConnecting = false
                            self?.sseLastError = "Server returned HTTP \(http.statusCode)"
                        }
                        try? await Task.sleep(nanoseconds: 3_000_000_000)
                        continue
                    }

                    await MainActor.run {
                        self?.sseConnected = true
                        self?.sseConnecting = false
                        self?.sseLastError = nil
                    }

                    for try await line in bytes.lines {
                        if Task.isCancelled { break }
                        if line.hasPrefix("event:") {
                            let evName = line.dropFirst(6).trimmingCharacters(in: .whitespacesAndNewlines)
                            if evName == "notification.test" {
                                await MainActor.run {
                                    self?.statusNotice = "Live notification ping received"
                                    self?.hapticSuccessCount += 1
                                }
                            } else if evName == "memory.suggested" {
                                await MainActor.run {
                                    self?.hapticSuccessCount += 1
                                }
                            }
                            await self?.refreshAll()
                        }
                    }

                    // Stream closed cleanly (EOF) — mark disconnected before retrying
                    if !Task.isCancelled {
                        await MainActor.run {
                            self?.sseConnected = false
                            self?.sseConnecting = false
                        }
                    }
                } catch is CancellationError {
                    break
                } catch {
                    if !Task.isCancelled {
                        let nsErr = error as NSError
                        if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
                            break
                        }
                        await MainActor.run {
                            self?.sseConnected = false
                            self?.sseConnecting = false
                            self?.sseLastError = error.localizedDescription
                        }
                    }
                }
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    public func stopLiveStream() {
        sseTask?.cancel()
        sseTask = nil
        sseConnected = false
        sseConnecting = false
    }

    public func ensureLiveStreamRunning(forceReconnect: Bool = false) {
        guard isPaired else { return }
        if forceReconnect || sseTask == nil || sseTask?.isCancelled == true || (!sseConnected && !sseConnecting) {
            startLiveStream()
        }
    }

    public func reconnectLiveStream() {
        guard isPaired else { return }
        startLiveStream()
    }

    // MARK: - Derived State

    public var activeProfile: InstanceProfile {
        profiles.first(where: { $0.id == selectedProfileID }) ?? profiles[0]
    }

    public var effectiveDeviceID: String? {
        activeProfile.userDeviceID ?? activeProfile.deviceID
    }

    public var isPaired: Bool {
        effectiveDeviceID != nil && cryptoStore.loadSessionToken(profileID: selectedProfileID) != nil
    }

    public var pendingApprovals: [ApprovalItem] {
        approvals.filter { $0.status == "pending" }
    }

    /// Flagged tools waiting for owner review that don't already have an active `mcp.tool.trust` approval card.
    public var unlinkedFlaggedToolsForReview: [FirewallFlaggedTool] {
        let coveredToolIDs = Set(
            pendingApprovals
                .filter { $0.action == "mcp.tool.trust" }
                .compactMap { $0.trusted_facts?.toolId }
        )
        return (firewallOverview?.flaggedTools ?? []).filter { tool in
            tool.firewall_status != "blocked" && !coveredToolIDs.contains(tool.id)
        }
    }

    public var pendingMemorySuggestions: [MemorySuggestionItem] {
        memorySuggestions.filter { $0.trust_status == "proposed" }
    }

    public var pendingApprovalsCount: Int {
        pendingApprovals.count + unlinkedFlaggedToolsForReview.count + pendingMemorySuggestions.count
    }

    public var currentUserDevice: UserDeviceSummary? {
        if let udid = activeProfile.userDeviceID,
           let match = userDevices.first(where: { $0.id == udid }) {
            return match
        }
        if let did = activeProfile.deviceID,
           let match = userDevices.first(where: { $0.id == did || $0.bindings.contains(where: { $0.device_id == did }) }) {
            return match
        }
        return nil
    }

    public var friendlyServerHost: String {
        guard let url = URL(string: activeProfile.baseURL), let host = url.host else {
            return activeProfile.baseURL
        }
        if let port = url.port {
            return "\(host):\(port)"
        }
        return host
    }

    // MARK: - Pairing & Device Connection

    public func pairDevice(
        pairingToken: String,
        instanceURL: String,
        workspaceID: String,
        tlsSpkiPins: [String] = []
    ) async throws {
        guard let cleanURL = GlassgateSPKI.normalizeServerURL(instanceURL) else {
            throw NSError(
                domain: "GlassgatePairing",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "Enter a valid server URL (for example, https://api.example.com)."]
            )
        }
        let host = URL(string: cleanURL)?.host
        if let host, !GlassgateSPKI.isLoopbackHost(host) {
            if !tlsSpkiPins.isEmpty {
                pinStore.seedExplicitPins(tlsSpkiPins, profileID: selectedProfileID, host: host)
            } else {
                // Explicit fresh QR/token pairing refreshes non-strict TOFU pins so CA rotations (e.g. Cloudflare/Let's Encrypt) succeed cleanly.
                pinStore.clearNonStrictTofuPin(profileID: selectedProfileID, host: host)
            }
        }
        tlsPinMismatch = nil
        pinnedDelegate.clearLastFailure()
        let keyInfo = try cryptoStore.ensureApprovalKey()
        let sig = try await cryptoStore.signChallenge(
            pairingToken,
            requireBiometrics: false,
            reason: "Pair this iPhone with glassgate"
        )

        let body: [String: Any] = [
            "pairingToken": pairingToken,
            "publicKeyPem": keyInfo.publicKeyPEM,
            "algorithm": "ecdsa-p256-sha256",
            "purpose": "approval",
            "possessionSignatureBase64": sig,
            "capabilities": ["biometric_approval", "apns"]
        ]
        struct EnrollResp: Codable {
            let deviceId: String
            let userDeviceId: String?
            let workspaceId: String?
            let workspaceName: String?
            let sessionToken: String
        }
        let resp: EnrollResp
        do {
            resp = try await request(
                baseURL: cleanURL,
                path: "/v1/devices/enroll",
                method: "POST",
                token: nil,
                jsonBody: body
            )
        } catch {
            let ns = error as NSError
            Self.logger.error("pairDevice failed host=\(host ?? "", privacy: .public) domain=\(ns.domain, privacy: .public) code=\(ns.code)")
            if tlsPinMismatch != nil {
                pendingPairingRetry = (
                    pairingToken: pairingToken,
                    instanceURL: cleanURL,
                    workspaceID: workspaceID,
                    tlsSpkiPins: tlsSpkiPins
                )
            }
            let message = describeError(error, host: host)
            throw NSError(
                domain: "GlassgatePairing",
                code: ns.code,
                userInfo: [NSLocalizedDescriptionKey: message]
            )
        }
        pendingPairingRetry = nil
        if let idx = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
            profiles[idx].baseURL = cleanURL
            profiles[idx].workspaceID = resp.workspaceId ?? workspaceID
            profiles[idx].deviceID = resp.userDeviceId ?? resp.deviceId
            profiles[idx].userDeviceID = resp.userDeviceId ?? resp.deviceId
            if let wsName = resp.workspaceName, !wsName.isEmpty {
                profiles[idx].name = wsName
            }
        }
        try cryptoStore.saveSessionToken(resp.sessionToken, profileID: selectedProfileID)
        refreshTlsPinState()
        lastError = nil
        isSessionExpired = false
        statusNotice = "iPhone connected"
        hapticSuccessCount += 1
        if apnsTokenHex == nil {
            await requestPushNotifications()
        }
        await registerPushTokenIfReady(force: true)
        await refreshAll()
        startLiveStream()
        GlassgateTelemetry.shared.capture("ios_pairing_completed", properties: [
            "outcome": "succeeded",
            "tls_pinned": !tlsSpkiPins.isEmpty
        ])
    }

    public func updateThisDevice(name: String? = nil, assignMode: String? = nil) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = currentUserDevice?.id ?? effectiveDeviceID else { return }
        var body: [String: Any] = [:]
        if let name { body["name"] = name }
        if let assignMode { body["assignMode"] = assignMode }
        struct DeviceResp: Codable {
            let device: UserDeviceSummary?
        }
        do {
            let _: DeviceResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/user-devices/\(deviceID)",
                method: "PATCH",
                token: token,
                jsonBody: body
            )
            await refreshAll()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func toggleThisDeviceSpace(workspaceID: String, assign: Bool) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = currentUserDevice?.id ?? effectiveDeviceID else { return }
        do {
            if assign {
                struct BindResp: Codable { let bound: Bool }
                let _: BindResp = try await request(
                    baseURL: activeProfile.baseURL,
                    path: "/v1/user-devices/\(deviceID)/bindings/\(workspaceID)",
                    method: "PUT",
                    token: token,
                    jsonBody: [:]
                )
            } else {
                struct RemoveResp: Codable { let removed: Bool }
                let _: RemoveResp = try await request(
                    baseURL: activeProfile.baseURL,
                    path: "/v1/user-devices/\(deviceID)/bindings/\(workspaceID)",
                    method: "DELETE",
                    token: token
                )
            }
            await refreshAll()
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func authenticateForSensitiveAction(reason: String) async -> Bool {
        do {
            try await cryptoStore.authenticateOwner(reason: reason)
            return true
        } catch {
            let msg = error.localizedDescription
            if !msg.localizedCaseInsensitiveContains("cancelled") {
                lastError = msg
                hapticWarningCount += 1
            }
            return false
        }
    }

    public func disconnectCurrentDevice() async {
        guard await authenticateForSensitiveAction(reason: "Disconnect this iPhone from glassgate") else { return }
        let token = cryptoStore.loadSessionToken(profileID: selectedProfileID)
        let deviceID = currentUserDevice?.id ?? effectiveDeviceID
        if let token, let deviceID {
            let _: StatusResponse? = try? await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/user-devices/\(deviceID)/revoke",
                method: "POST",
                token: token,
                jsonBody: [:]
            )
        }
        stopLiveStream()
        cryptoStore.deleteSessionToken(profileID: selectedProfileID)
        lastRegisteredPushKey = nil
        if let idx = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
            profiles[idx].deviceID = nil
            profiles[idx].userDeviceID = nil
        }
        approvals = []
        memorySuggestions = []
        receipts = []
        workspaces = []
        harnesses = []
        userDevices = []
        firewallOverview = nil
        serverPushStatus = nil
        enableDiagnostics = false
        sseLastError = nil
        statusNotice = nil
        lastError = nil
        isSessionExpired = false
    }

    // MARK: - Sync

    public func refreshAll() async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        let p = activeProfile

        struct AccountOverviewResp: Codable {
            let activeWorkspaceId: String?
            let security: SecurityStatus
            let features: FeatureFlags?
            let workspaces: [WorkspaceSummary]
            let harnesses: [HarnessSummary]?
            let userDevices: [UserDeviceSummary]?
            let approvals: [ApprovalItem]?
            let receipts: [ReceiptItem]?
        }

        do {
            let overview: AccountOverviewResp = try await request(
                baseURL: p.baseURL,
                path: "/v1/account/overview",
                method: "GET",
                token: token
            )
            self.security = overview.security
            self.enableDiagnostics = overview.features?.enableDiagnostics ?? false
            self.workspaces = overview.workspaces
            if let hs = overview.harnesses {
                self.harnesses = hs
            }
            if let devs = overview.userDevices {
                self.userDevices = devs
            }
            if let activeWs = overview.activeWorkspaceId {
                if let idx = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
                    profiles[idx].workspaceID = activeWs
                    if let matched = overview.workspaces.first(where: { $0.id == activeWs }) {
                        profiles[idx].name = matched.name
                    }
                }
            } else if p.workspaceID.isEmpty, let firstWs = overview.workspaces.first {
                if let idx = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
                    profiles[idx].workspaceID = firstWs.id
                    profiles[idx].name = firstWs.name
                }
            }

            async let globalApprovalsReq: [String: [ApprovalItem]]? = try? request(
                baseURL: p.baseURL,
                path: "/v1/approvals?scope=all",
                method: "GET",
                token: token
            )
            async let globalMemoryReq: [String: [MemorySuggestionItem]]? = try? request(
                baseURL: p.baseURL,
                path: "/v1/memory?scope=all&trustStatus=proposed",
                method: "GET",
                token: token
            )
            async let globalActivityReq: [String: [ReceiptItem]]? = try? request(
                baseURL: p.baseURL,
                path: "/v1/activity?scope=all&limit=80",
                method: "GET",
                token: token
            )
            async let userDevicesReq: [String: [UserDeviceSummary]]? = try? request(
                baseURL: p.baseURL,
                path: "/v1/user-devices",
                method: "GET",
                token: token
            )
            async let firewallOverviewReq: FirewallOverview? = try? request(
                baseURL: p.baseURL,
                path: "/v1/firewall/overview?scope=all",
                method: "GET",
                token: token
            )
            async let pushStatusReq: ServerPushStatus? = try? request(
                baseURL: p.baseURL,
                path: "/v1/push/status",
                method: "GET",
                token: token
            )

            let (gApps, gMem, gActs, uDevs, fwOverview, pushStat) = await (
                globalApprovalsReq,
                globalMemoryReq,
                globalActivityReq,
                userDevicesReq,
                firewallOverviewReq,
                pushStatusReq
            )
            if let apps = gApps?["approvals"] {
                self.approvals = apps
            } else if let ovApps = overview.approvals {
                self.approvals = ovApps
            }
            if let mems = gMem?["memories"] {
                self.memorySuggestions = mems.filter { $0.trust_status == "proposed" }
            } else {
                self.memorySuggestions = []
            }
            if let acts = gActs?["receipts"] {
                self.receipts = acts
            } else if let ovActs = overview.receipts {
                self.receipts = ovActs
            }
            if let uDevs = uDevs?["devices"] {
                self.userDevices = uDevs
            }
            if let fwOverview {
                self.firewallOverview = fwOverview
            } else {
                await refreshFirewallFallback(baseURL: p.baseURL, token: token, workspaceID: activeProfile.workspaceID)
            }
            if let pushStat {
                self.serverPushStatus = pushStat
            }

            self.lastError = nil
            self.isSessionExpired = false
            if let telCfg: TelemetryRemoteConfig = try? await request(
                baseURL: p.baseURL,
                path: "/v1/telemetry/config",
                method: "GET",
                token: nil
            ) {
                GlassgateTelemetry.shared.updateRemoteConfig(telCfg)
            }
            await registerPushTokenIfReady()
            ensureLiveStreamRunning()
        } catch let apiErr as NSError where apiErr.code == 404 {
            // Fallback for older API instances without /v1/account/overview
            do {
                let sec: SecurityStatus = try await request(baseURL: p.baseURL, path: "/v1/security/state", method: "GET", token: token)
                self.security = sec
                if let wsResp: [String: [WorkspaceSummary]] = try? await request(baseURL: p.baseURL, path: "/v1/workspaces", method: "GET", token: token),
                   let wsList = wsResp["workspaces"] {
                    self.workspaces = wsList
                }
                if !p.workspaceID.isEmpty {
                    let apps: [String: [ApprovalItem]] = try await request(baseURL: p.baseURL, path: "/v1/approvals?workspaceId=\(p.workspaceID)", method: "GET", token: token)
                    let acts: [String: [ReceiptItem]] = try await request(baseURL: p.baseURL, path: "/v1/activity?workspaceId=\(p.workspaceID)", method: "GET", token: token)
                    let mems: [String: [MemorySuggestionItem]]? = try? await request(baseURL: p.baseURL, path: "/v1/memory?workspaceId=\(p.workspaceID)&trustStatus=proposed", method: "GET", token: token)
                    self.approvals = apps["approvals"] ?? []
                    self.receipts = acts["receipts"] ?? []
                    self.memorySuggestions = (mems?["memories"] ?? []).filter { $0.trust_status == "proposed" }
                }
                self.lastError = nil
                self.isSessionExpired = false
                await registerPushTokenIfReady()
            } catch {
                self.isSessionExpired = (error as NSError).code == 401
                self.lastError = describeError(error, host: URL(string: p.baseURL)?.host)
            }
        } catch {
            self.isSessionExpired = (error as NSError).code == 401
            self.lastError = describeError(error, host: URL(string: p.baseURL)?.host)
        }
    }

    private func refreshFirewallFallback(baseURL: String, token: String, workspaceID: String) async {
        let targetWS = !workspaceID.isEmpty ? workspaceID : (workspaces.first?.id ?? "")
        guard !targetWS.isEmpty else { return }

        struct LegacyConfig: Decodable {
            struct Cfg: Decodable {
                let enabled: Bool
                let mode: String
                let provider: String
            }
            struct RuntimeStatus: Decodable {
                struct Sidecar: Decodable {
                    let configured: Bool
                    let reachable: Bool
                    let injectionModel: String?
                }
                struct Flag: Decodable { let configured: Bool }
                let sidecar: Sidecar?
                let cloudflareClef: Flag?
                let typesafeJev: Flag?
            }
            struct Cov: Decodable {
                let activeConnectionsCount: Int?
                let cleanToolsCount: Int?
                let flaggedToolsCount: Int?
                let flaggedTools: [FirewallFlaggedTool]?
            }
            let config: Cfg
            let runtimeStatus: RuntimeStatus?
            let coverage: Cov?
            let recentEvents: [FirewallEventItem]?
        }
        struct LegacyUsage: Decodable {
            let summary: FirewallSummaryStats
        }

        async let cfgReq: LegacyConfig? = try? request(
            baseURL: baseURL,
            path: "/v1/firewall/config?workspaceId=\(targetWS)",
            method: "GET",
            token: token
        )
        async let usageReq: LegacyUsage? = try? request(
            baseURL: baseURL,
            path: "/v1/firewall/usage?workspaceId=\(targetWS)&days=30",
            method: "GET",
            token: token
        )
        guard let cfg = await cfgReq else { return }
        let usage = await usageReq
        let wsName = workspaces.first(where: { $0.id == targetWS })?.name ?? activeProfile.name
        let payload: [String: Any] = [
            "windowDays": 30,
            "enabledSpacesCount": cfg.config.enabled ? 1 : 0,
            "totalSpacesCount": max(1, workspaces.count),
            "activeMode": cfg.config.enabled ? cfg.config.mode : "off",
            "engines": [
                "heuristic": true,
                "sidecarConfigured": cfg.runtimeStatus?.sidecar?.configured ?? false,
                "sidecarReachable": cfg.runtimeStatus?.sidecar?.reachable ?? false,
                "sidecarModel": cfg.runtimeStatus?.sidecar?.injectionModel as Any,
                "cloudflareClef": cfg.runtimeStatus?.cloudflareClef?.configured ?? false,
                "typesafeJev": cfg.runtimeStatus?.typesafeJev?.configured ?? false
            ],
            "summary": [
                "totalCalls": usage?.summary.totalCalls ?? 0,
                "blockedCount": usage?.summary.blockedCount ?? 0,
                "approvalCount": usage?.summary.approvalCount ?? 0,
                "redactedCount": usage?.summary.redactedCount ?? 0,
                "avgLatencyMs": usage?.summary.avgLatencyMs ?? 0
            ],
            "coverage": [
                "activeConnectionsCount": cfg.coverage?.activeConnectionsCount ?? 0,
                "cleanToolsCount": cfg.coverage?.cleanToolsCount ?? 0,
                "flaggedToolsCount": cfg.coverage?.flaggedToolsCount ?? 0
            ],
            "flaggedTools": (cfg.coverage?.flaggedTools ?? []).map {
                [
                    "id": $0.id,
                    "workspace_id": targetWS,
                    "workspace_name": wsName,
                    "name": $0.name,
                    "provider": $0.provider,
                    "firewall_status": $0.firewall_status
                ]
            },
            "recentEvents": (cfg.recentEvents ?? []).map {
                var d: [String: Any] = [
                    "id": $0.id,
                    "workspace_id": targetWS,
                    "workspace_name": wsName,
                    "stage": $0.stage,
                    "provider": $0.provider,
                    "outcome": $0.outcome,
                    "latency_ms": $0.latency_ms,
                    "created_at": $0.created_at
                ]
                if let m = $0.model { d["model"] = m }
                if let h = $0.hook_id { d["hook_id"] = h }
                if let s = $0.score { d["score"] = s }
                return d
            },
            "spaces": [[
                "workspace_id": targetWS,
                "workspace_name": wsName,
                "enabled": cfg.config.enabled,
                "mode": cfg.config.mode,
                "provider": cfg.config.provider,
                "flagged_tools_count": cfg.coverage?.flaggedToolsCount ?? 0,
                "blocked_count": usage?.summary.blockedCount ?? 0
            ]]
        ]
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let decoded = try? JSONDecoder().decode(FirewallOverview.self, from: data) {
            self.firewallOverview = decoded
        }
    }

    // MARK: - Memory Suggestions

    public func confirmMemorySuggestion(_ item: MemorySuggestionItem, decision: String) async {
        guard !busyMemoryIDs.contains(item.id) else { return }
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else {
            lastError = "No active session. Pair this iPhone first."
            return
        }
        let targetWorkspaceID = item.workspace_id ?? activeProfile.workspaceID
        guard !targetWorkspaceID.isEmpty else {
            lastError = "Missing workspace context for this memory suggestion."
            return
        }

        busyMemoryIDs.insert(item.id)
        defer { busyMemoryIDs.remove(item.id) }

        struct ConfirmResp: Decodable {
            let id: String?
            let trustStatus: String?
        }

        do {
            let _: ConfirmResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/memory/\(item.id)/confirm",
                method: "POST",
                token: token,
                jsonBody: [
                    "workspaceId": targetWorkspaceID,
                    "decision": decision
                ]
            )
            memorySuggestions.removeAll { $0.id == item.id }
            lastError = nil
            statusNotice = decision == "confirmed" ? "Saved to Memory" : "Suggestion declined"
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = error.localizedDescription
            hapticWarningCount += 1
        }
    }

    public func confirmAllMemorySuggestions(workspaceID: String, decision: String = "confirmed") async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        struct ConfirmAllResp: Decodable {
            let updatedCount: Int
        }
        do {
            let resp: ConfirmAllResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/memory/confirm-all",
                method: "POST",
                token: token,
                jsonBody: [
                    "workspaceId": workspaceID,
                    "decision": decision
                ]
            )
            lastError = nil
            statusNotice = decision == "confirmed"
                ? "Saved \(resp.updatedCount) memory \(resp.updatedCount == 1 ? "note" : "notes")"
                : "Declined \(resp.updatedCount) \(resp.updatedCount == 1 ? "suggestion" : "suggestions")"
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = error.localizedDescription
            hapticWarningCount += 1
        }
    }

    // MARK: - Approvals

    public func approve(
        item: ApprovalItem,
        grantMode: GrantMode = .once,
        grantTarget: String? = nil
    ) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = effectiveDeviceID else {
            lastError = "Device not paired yet"
            return
        }
        let p = activeProfile
        let targetWorkspaceID = item.workspace_id ?? p.workspaceID
        guard !targetWorkspaceID.isEmpty else {
            lastError = "Unable to verify this approval request."
            return
        }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            var chBody: [String: Any] = [
                "workspaceId": targetWorkspaceID,
                "grantMode": grantMode.rawValue
            ]
            if let grantTarget, !grantTarget.isEmpty {
                chBody["grantTarget"] = grantTarget
            }
            let ch: ApprovalChallengeResponse = try await request(
                baseURL: p.baseURL,
                path: "/v1/approvals/\(item.id)/challenge",
                method: "POST",
                token: token,
                jsonBody: chBody
            )

            let sig = try await cryptoStore.signChallenge(
                ch.canonicalChallenge,
                requireBiometrics: true,
                reason: "Approve \(item.resource_summary)"
            )

            var body: [String: Any] = [
                "workspaceId": targetWorkspaceID,
                "grantMode": grantMode.rawValue,
                "proof": [
                    "deviceId": deviceID,
                    "algorithm": "ecdsa-p256-sha256",
                    "signatureBase64": sig,
                    "challengeNonce": ch.challenge.nonce,
                    "userVerified": true,
                    "expectedRevision": ch.revision
                ]
            ]
            if let grantTarget, !grantTarget.isEmpty {
                body["grantTarget"] = grantTarget
            }
            let _: StatusResponse = try await request(
                baseURL: p.baseURL,
                path: "/v1/approvals/\(item.id)/approve",
                method: "POST",
                token: token,
                jsonBody: body
            )
            lastError = nil
            let isRead = item.grant_policy?.accessMode == "read"
            if grantMode == .leaseCalls5 {
                statusNotice = "Allowed for next 5 calls"
            } else if grantMode == .lease15m {
                statusNotice = isRead ? "Reads allowed for 15 min" : "Allowed for 15 min"
            } else if grantMode == .lease1h {
                statusNotice = isRead ? "Reads allowed for 1 hour" : "Allowed for 1 hour"
            } else if grantMode == .agentAlways {
                statusNotice = "Always allowed for this agent"
            } else if grantMode == .profileAlways {
                statusNotice = "Updated Security Profile"
            } else if grantMode == .toolAlways {
                statusNotice = "Allowed tool going forward"
            } else if grantMode == .trustConnection {
                statusNotice = "Approved and marked Private in Firewall"
            } else {
                statusNotice = "Approved"
            }
            hapticSuccessCount += 1
            GlassgateTelemetry.shared.capture("ios_approval_decided", properties: [
                "decision": "approved",
                "grant_mode": grantMode.rawValue
            ])
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func recoverExpiredReadLease(
        item: ApprovalItem,
        grantMode: GrantMode = .lease15m
    ) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = effectiveDeviceID else {
            lastError = "Device not paired yet"
            return
        }
        let p = activeProfile
        let targetWorkspaceID = item.workspace_id ?? p.workspaceID
        guard !targetWorkspaceID.isEmpty else {
            lastError = "Unable to verify this approval request."
            return
        }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            let resolvedMode: GrantMode =
                (grantMode == .lease15m || grantMode == .lease1h || grantMode == .agentAlways)
                    ? grantMode
                    : .lease15m
            let ch: ApprovalChallengeResponse = try await request(
                baseURL: p.baseURL,
                path: "/v1/approvals/\(item.id)/challenge",
                method: "POST",
                token: token,
                jsonBody: [
                    "workspaceId": targetWorkspaceID,
                    "grantMode": resolvedMode.rawValue,
                    "recoverExpiredRead": true
                ]
            )
            let sig = try await cryptoStore.signChallenge(
                ch.canonicalChallenge,
                requireBiometrics: true,
                reason: "Allow reads for \(item.resource_summary)"
            )
            struct RecoverResp: Decodable { let recovered: Bool? }
            let _: RecoverResp = try await request(
                baseURL: p.baseURL,
                path: "/v1/approvals/\(item.id)/recover-lease",
                method: "POST",
                token: token,
                jsonBody: [
                    "workspaceId": targetWorkspaceID,
                    "grantMode": resolvedMode.rawValue,
                    "proof": [
                        "deviceId": deviceID,
                        "algorithm": "ecdsa-p256-sha256",
                        "signatureBase64": sig,
                        "challengeNonce": ch.challenge.nonce,
                        "userVerified": true,
                        "expectedRevision": ch.revision
                    ]
                ]
            )
            lastError = nil
            statusNotice = resolvedMode == .lease1h ? "Reads allowed for 1 hour" : "Reads allowed for 15 min"
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func deny(item: ApprovalItem) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        let p = activeProfile
        let targetWorkspaceID = item.workspace_id ?? p.workspaceID
        guard !targetWorkspaceID.isEmpty else { return }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            var body: [String: Any] = ["workspaceId": targetWorkspaceID]
            if let did = effectiveDeviceID {
                body["deviceId"] = did
            }
            let _: StatusResponse = try await request(
                baseURL: p.baseURL,
                path: "/v1/approvals/\(item.id)/deny",
                method: "POST",
                token: token,
                jsonBody: body
            )
            lastError = nil
            statusNotice = "Declined"
            GlassgateTelemetry.shared.capture("ios_approval_decided", properties: [
                "decision": "denied"
            ])
            hapticWarningCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func deleteApproval(_ item: ApprovalItem) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard let wsID = item.workspace_id ?? workspaces.first?.id else {
            lastError = "Unable to identify this request."
            return
        }
        do {
            struct DelResp: Decodable { let deleted: Bool? }
            let _: DelResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/approvals/\(item.id)?workspaceId=\(wsID)",
                method: "DELETE",
                token: token
            )
            approvals.removeAll { $0.id == item.id }
            lastError = nil
            statusNotice = "Request deleted"
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func reviewFlaggedTool(tool: FirewallFlaggedTool, decision: String) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard let wsID = tool.workspace_id ?? workspaces.first?.id else {
            lastError = "Unable to identify this tool."
            return
        }
        if decision == "approve" {
            guard await authenticateForSensitiveAction(reason: "Allow \(tool.displayName) in glassgate") else { return }
        }
        do {
            struct ToolReviewResp: Decodable { let firewallStatus: String? }
            let _: ToolReviewResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/firewall/tools/\(tool.id)/review",
                method: "POST",
                token: token,
                jsonBody: [
                    "workspaceId": wsID,
                    "decision": decision
                ]
            )
            lastError = nil
            statusNotice = decision == "approve" ? "Allowed \(tool.displayName)" : "Kept \(tool.displayName) blocked"
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    // MARK: - Quick Controls (AI Apps, Profiles, Space Limits & iPhone Git Signing)

    public func updateWorkspaceSafety(
        workspaceID: String,
        safetyCeiling: String? = nil,
        suspended: Bool? = nil
    ) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        if suspended == false {
            if let ws = workspaces.first(where: { $0.id == workspaceID }) {
                await resumeSpaces([ws])
            }
            if safetyCeiling == nil { return }
        }
        let reason = suspended == true ? "Pause AI access in glassgate" : "Change safety limit"
        guard await authenticateForSensitiveAction(reason: reason) else { return }
        var body: [String: Any] = [:]
        if let safetyCeiling { body["safetyCeiling"] = safetyCeiling }
        if suspended == true { body["suspended"] = true }
        do {
            let _: StatusResponse = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/workspaces/\(workspaceID)",
                method: "PATCH",
                token: token,
                jsonBody: body
            )
            lastError = nil
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func updateHarnessRouting(
        harnessID: String,
        routingMode: String,
        activeWorkspaceID: String? = nil,
        ensureBindingWithProfileID: String? = nil
    ) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard await authenticateForSensitiveAction(reason: "Update AI app access") else { return }
        do {
            if let wsID = activeWorkspaceID, let profID = ensureBindingWithProfileID {
                struct BindUpdateResp: Decodable { let bound: Bool? }
                let _: BindUpdateResp = try await request(
                    baseURL: activeProfile.baseURL,
                    path: "/v1/harnesses/\(harnessID)/bindings/\(wsID)",
                    method: "PUT",
                    token: token,
                    jsonBody: ["profileId": profID, "enabled": true]
                )
            }
            var body: [String: Any] = ["routingMode": routingMode]
            if let activeWorkspaceID {
                body["activeWorkspaceId"] = activeWorkspaceID
            }
            struct HarnessUpdateResp: Decodable { let id: String? }
            let _: HarnessUpdateResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/harnesses/\(harnessID)",
                method: "PATCH",
                token: token,
                jsonBody: body
            )
            lastError = nil
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func updateHarnessProfile(
        harnessID: String,
        workspaceID: String,
        profileID: String? = nil,
        preset: String? = nil,
        enabled: Bool? = nil
    ) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard await authenticateForSensitiveAction(reason: "Update AI app permissions") else { return }
        var body: [String: Any] = [:]
        if let profileID { body["profileId"] = profileID }
        if let preset { body["preset"] = preset }
        if let enabled { body["enabled"] = enabled }
        struct BindUpdateResp: Decodable { let bound: Bool? }
        do {
            let _: BindUpdateResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/harnesses/\(harnessID)/bindings/\(workspaceID)",
                method: "PUT",
                token: token,
                jsonBody: body
            )
            lastError = nil
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
            hapticWarningCount += 1
        }
    }

    public func revokeHarness(harnessID: String) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard await authenticateForSensitiveAction(reason: "Disconnect AI app from glassgate") else { return }
        do {
            let _: StatusResponse = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/harnesses/\(harnessID)/revoke",
                method: "POST",
                token: token,
                jsonBody: [:]
            )
            lastError = nil
            statusNotice = "AI app disconnected"
            hapticWarningCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - Emergency Pause / Resume

    /// Instance-wide lockdown exists only on self-hosted servers (instance owner). Everyone else pauses the Spaces they own.
    public var canPauseInstance: Bool { security.instanceLockdownAvailable == true }

    public var canRestoreInstance: Bool { security.instanceRestoreAvailable ?? true }

    public var ownedSpaces: [WorkspaceSummary] { workspaces.filter(\.isOwner) }

    public var pausedOwnedSpaces: [WorkspaceSummary] { ownedSpaces.filter(\.suspended) }

    public var activeOwnedSpaces: [WorkspaceSummary] { ownedSpaces.filter { !$0.suspended } }

    public func triggerLockdown() async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        guard canPauseInstance else {
            await pauseOwnedSpaces(token: token)
            return
        }
        guard await authenticateForSensitiveAction(reason: "Pause all AI access in glassgate") else { return }
        do {
            let sec: SecurityStatus = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/security/lockdown",
                method: "POST",
                token: token,
                jsonBody: ["reason": "Paused from glassgate iPhone"]
            )
            self.security = sec
            lastError = nil
            statusNotice = "All AI access paused"
            GlassgateTelemetry.shared.capture("ios_lockdown_toggled", properties: [
                "locked_down": true
            ])
            hapticWarningCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
        }
    }

    private func pauseOwnedSpaces(token: String) async {
        let targets = activeOwnedSpaces
        guard !targets.isEmpty else {
            lastError = ownedSpaces.isEmpty ? "Only owners can pause AI access." : nil
            return
        }
        guard await authenticateForSensitiveAction(reason: "Pause AI access in glassgate") else { return }
        var failed: [String] = []
        for ws in targets {
            do {
                let _: StatusResponse = try await request(
                    baseURL: activeProfile.baseURL,
                    path: "/v1/workspaces/\(ws.id)/lockdown",
                    method: "POST",
                    token: token,
                    jsonBody: ["reason": "Paused from glassgate iPhone"]
                )
            } catch {
                failed.append(ws.name)
            }
        }
        if failed.isEmpty {
            lastError = nil
            statusNotice = "All AI access paused"
        } else {
            lastError = "Could not pause: \(failed.joined(separator: ", "))"
        }
        GlassgateTelemetry.shared.capture("ios_lockdown_toggled", properties: [
            "locked_down": true,
            "scope": "workspace"
        ])
        hapticWarningCount += 1
        await refreshAll()
    }

    public func triggerRestore() async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = effectiveDeviceID else { return }
        do {
            let state: SecurityStatus = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/security/state",
                method: "GET",
                token: token
            )
            guard state.lockedDown else {
                await resumeSpaces(pausedOwnedSpaces)
                return
            }
            guard state.instanceRestoreAvailable ?? true else {
                lastError = "Only the instance owner can lift an instance-wide lockdown."
                return
            }
            let instanceId = state.instanceId ?? "glassgate-local-alpha"
            let challenge = "glassgate:restore:\(instanceId):\(state.securityEpoch)"
            let sig = try await cryptoStore.signChallenge(
                challenge,
                requireBiometrics: true,
                reason: "Resume AI access in glassgate"
            )
            let sec: SecurityStatus = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/security/restore",
                method: "POST",
                token: token,
                jsonBody: [
                    "deviceProof": [
                        "deviceId": deviceID,
                        "signatureBase64": sig,
                        "challenge": challenge
                    ]
                ]
            )
            self.security = sec
            lastError = nil
            statusNotice = "AI access resumed"
            GlassgateTelemetry.shared.capture("ios_lockdown_toggled", properties: [
                "locked_down": false
            ])
            hapticSuccessCount += 1
            await refreshAll()
        } catch {
            lastError = describeError(error)
        }
    }

    /// Resuming a paused Space needs a fresh Face ID–signed device proof; one signature covers every listed Space.
    public func resumeSpaces(_ spaces: [WorkspaceSummary]) async {
        guard !spaces.isEmpty,
              let token = cryptoStore.loadSessionToken(profileID: selectedProfileID),
              let deviceID = effectiveDeviceID else { return }
        do {
            let state: SecurityStatus = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/security/state",
                method: "GET",
                token: token
            )
            let instanceId = state.instanceId ?? "glassgate-local-alpha"
            let challenge = spaces.count == 1
                ? "glassgate:workspace-restore:\(instanceId):\(spaces[0].id):\(state.securityEpoch)"
                : "glassgate:restore:\(instanceId):\(state.securityEpoch)"
            let sig = try await cryptoStore.signChallenge(
                challenge,
                requireBiometrics: true,
                reason: "Resume AI access in glassgate"
            )
            var failed: [String] = []
            for ws in spaces {
                do {
                    let _: StatusResponse = try await request(
                        baseURL: activeProfile.baseURL,
                        path: "/v1/workspaces/\(ws.id)/restore",
                        method: "POST",
                        token: token,
                        jsonBody: [
                            "deviceProof": [
                                "deviceId": deviceID,
                                "signatureBase64": sig,
                                "challenge": challenge
                            ]
                        ]
                    )
                } catch {
                    failed.append(ws.name)
                }
            }
            if failed.isEmpty {
                lastError = nil
                statusNotice = "AI access resumed"
                hapticSuccessCount += 1
            } else {
                lastError = "Could not resume: \(failed.joined(separator: ", "))"
                hapticWarningCount += 1
            }
            GlassgateTelemetry.shared.capture("ios_lockdown_toggled", properties: [
                "locked_down": false,
                "scope": "workspace"
            ])
            await refreshAll()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - Diagnostics

    public func sendTestNotification(workspaceID: String? = nil) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        let wsID = workspaceID ?? (activeProfile.workspaceID.isEmpty ? workspaces.first?.id : activeProfile.workspaceID) ?? ""
        guard !wsID.isEmpty else { return }
        struct TestResp: Codable {
            let ok: Bool
            let apnsConfigured: Bool?
            let queuedApnsPush: Bool?
            let pushSubscriptionsCount: Int?
            let lastApnsJob: ApnsJobSummary?
        }
        do {
            let resp: TestResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/notifications/test",
                method: "POST",
                token: token,
                jsonBody: ["workspaceId": wsID]
            )
            lastError = nil
            if resp.apnsConfigured == false {
                statusNotice = "Live ping sent — this server doesn't send iPhone push alerts"
            } else if resp.queuedApnsPush == true {
                statusNotice = "Test push sent to APNs"
            } else {
                statusNotice = "Live ping sent — tap Refresh Push Alerts to register this iPhone"
            }
            Task {
                try? await Task.sleep(nanoseconds: 3_500_000_000)
                await self.refreshAll()
            }
        } catch {
            lastError = describeError(error)
        }
    }

    public func sendTestApproval(workspaceID: String? = nil) async {
        guard let token = cryptoStore.loadSessionToken(profileID: selectedProfileID) else { return }
        let wsID = workspaceID ?? (activeProfile.workspaceID.isEmpty ? workspaces.first?.id : activeProfile.workspaceID) ?? ""
        guard !wsID.isEmpty else { return }
        struct TestAppResp: Codable {
            let approvalId: String
        }
        do {
            let _: TestAppResp = try await request(
                baseURL: activeProfile.baseURL,
                path: "/v1/approvals/test",
                method: "POST",
                token: token,
                jsonBody: ["workspaceId": wsID]
            )
            lastError = nil
            statusNotice = "Test approval created"
            await refreshAll()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - HTTP Helper

    public func describeError(_ error: Error, host: String? = nil) -> String {
        if let trustFailure = pinnedDelegate.consumeLastFailure(forHost: host) {
            return trustFailure.message
        }
        if let mismatch = tlsPinMismatch {
            return "TLS certificate changed for \(mismatch.host). Verify the new certificate with Face ID to continue."
        }
        if let urlErr = error as? URLError {
            let ns = error as NSError
            var diagParts: [String] = ["\(ns.domain) \(ns.code)"]
            if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError {
                diagParts.append("\(underlying.domain) \(underlying.code)")
            }
            if let streamDomain = ns.userInfo["_kCFStreamErrorDomainKey"],
               let streamCode = ns.userInfo["_kCFStreamErrorCodeKey"] {
                diagParts.append("stream \(streamDomain):\(streamCode)")
            }
            let diag = " [\(diagParts.joined(separator: ", "))]"
            switch urlErr.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed:
                return "You appear to be offline. Check your connection and try again."
            case .timedOut, .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed:
                return "Server isn't responding right now. Check the server address and try again.\(diag)"
            case .secureConnectionFailed:
                return "TLS connection failed\(host.map { " for \($0)" } ?? ""). Check that HTTPS and the server's SSL certificate are active.\(diag)"
            case .serverCertificateUntrusted, .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid, .serverCertificateHasBadDate:
                return "Server TLS certificate is not trusted\(host.map { " for \($0)" } ?? "").\(diag)"
            case .appTransportSecurityRequiresSecureConnection:
                return "HTTPS is required for non-local servers."
            case .cancelled:
                return "Connection was interrupted before completing. Try again.\(diag)"
            default:
                return "Couldn't reach your server (\(urlErr.localizedDescription)).\(diag)"
            }
        }
        if error is DecodingError {
            return "Server returned an unexpected response. Pull down to try again."
        }
        let raw = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = raw.lowercased()
        if lower.hasPrefix("<!doctype") || lower.hasPrefix("<html") || lower.contains("<head>") || lower.contains("<style>") {
            return "Server is temporarily unavailable. Pull down to try again."
        }
        if raw.count > 160 {
            return String(raw.prefix(157)) + "…"
        }
        return raw
    }

    private func request<T: Decodable>(
        baseURL: String,
        path: String,
        method: String,
        token: String?,
        jsonBody: [String: Any]? = nil
    ) async throws -> T {
        guard let url = URL(string: baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path) else {
            throw URLError(.badURL)
        }
        if url.scheme?.lowercased() == "http", !GlassgateSPKI.isLoopbackHost(url.host) {
            throw NSError(
                domain: "GlassgateTLS",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "HTTPS is required for non-local servers."]
            )
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = 20
        if let token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let jsonBody {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: jsonBody)
        }
        let (data, response) = try await apiSession.data(for: req)
        if response is HTTPURLResponse {
            refreshTlsPinState()
        }
        if let http = response as? HTTPURLResponse, http.statusCode >= 300 {
            if http.statusCode == 401 {
                throw NSError(
                    domain: "GlassgateAPI",
                    code: 401,
                    userInfo: [NSLocalizedDescriptionKey: "Session expired. Re-pair this iPhone to reconnect."]
                )
            }
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let message = obj["message"] as? String, !message.isEmpty {
                throw NSError(domain: "GlassgateAPI", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: message])
            }
            let contentType = (http.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
            let rawText = (String(data: data, encoding: .utf8) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let looksLikeHTML = contentType.contains("text/html") ||
                rawText.lowercased().hasPrefix("<!doctype") ||
                rawText.lowercased().hasPrefix("<html") ||
                rawText.contains("<body")
            let friendlyMessage: String
            if looksLikeHTML || http.statusCode == 502 || http.statusCode == 503 || http.statusCode == 504 {
                friendlyMessage = "Server is temporarily unavailable. Pull down to try again."
            } else if http.statusCode >= 500 {
                friendlyMessage = "Server couldn't respond right now. Try again in a moment."
            } else if !rawText.isEmpty && rawText.count <= 140 {
                friendlyMessage = rawText
            } else {
                friendlyMessage = "Request failed (error \(http.statusCode))."
            }
            throw NSError(domain: "GlassgateAPI", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: friendlyMessage])
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
