import Foundation

public let glassgateVersion = "0.3.1"

public enum MacAppVersion {
    /// Full SemVer string of the running build (reads `GlassgateVersion` from Info.plist when bundled).
    public static var current: String {
        if let raw = Bundle.main.infoDictionary?["GlassgateVersion"] as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return glassgateVersion
    }
}

extension KeyedDecodingContainer {
    public func decodeFlexibleInt(forKey key: Key) throws -> Int {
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

    public func decodeFlexibleIntIfPresent(forKey key: Key) -> Int? {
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

public struct StoredMacConfig: Codable, Sendable, Equatable {
    public let apiUrl: String
    public var webOrigin: String?
    public var workspaceId: String
    public var workspaceName: String?
    public let deviceId: String
    public let keyPath: String?
    public let fingerprint: String?
    /// Legacy decode-only field; migrated into macOS Keychain and stripped on write.
    public var sessionToken: String?
    public var tlsSpkiPins: [String]?

    public init(
        apiUrl: String,
        webOrigin: String? = nil,
        workspaceId: String,
        workspaceName: String? = nil,
        deviceId: String,
        keyPath: String? = nil,
        fingerprint: String? = nil,
        sessionToken: String? = nil,
        tlsSpkiPins: [String]? = nil
    ) {
        self.apiUrl = apiUrl
        self.webOrigin = webOrigin
        self.workspaceId = workspaceId
        self.workspaceName = workspaceName
        self.deviceId = deviceId
        self.keyPath = keyPath
        self.fingerprint = fingerprint
        self.sessionToken = sessionToken
        self.tlsSpkiPins = tlsSpkiPins
    }
}

public enum MacGrantMode: String, Codable, CaseIterable, Sendable {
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

public struct MacApprovalGrantPolicy: Codable, Sendable, Equatable {
    public let category: String
    public let permittedGrantModes: [String]
    public let defaultGrantMode: String
    public let recoverableWhenExpired: Bool
    public let accessMode: String?
}

public struct MacApprovalChallengeResponse: Codable, Sendable {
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

public struct MacWorkspaceSummary: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let slug: String
    public let suspended: Bool?
    public let role: String?

    /// A missing `role` (older servers) is treated as owner; the server still enforces owner-only actions.
    public var isOwner: Bool { role == nil || role == "owner" }
}

public struct MacFirewallAlert: Codable, Sendable, Equatable {
    public let code: String?
    public let message: String?
}

public struct MacApprovalTrustedFacts: Codable, Sendable, Equatable {
    public let service: String?
    public let provider: String?
    public let tool: String?
    public let accessLevel: String?
    public let plainImpacts: [String]?
    public let repo: String?
    public let title: String?
    public let repoSlug: String?
    public let branch: String?
    public let messagePreview: String?
    public let firewallAlert: MacFirewallAlert?
}

public struct MacApprovalItem: Codable, Identifiable, Sendable, Equatable {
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
    public let grant_policy: MacApprovalGrantPolicy?
    public let trusted_facts: MacApprovalTrustedFacts?
    public let agent_reported_reason: String?
    public let expires_at: String
    public let decided_at: String?
    public let created_at: String?

    enum CodingKeys: String, CodingKey {
        case id, workspace_id, workspace_name, workspace_slug, subject_id, agent_name, agent_client_type
        case action, resource_summary, destination, key_fingerprint, operation_digest, policy_revision, security_epoch
        case status, grant_mode, grant_scope, profile_id, profile_name, profile_agents_count
        case grant_policy, trusted_facts, agent_reported_reason
        case expires_at, decided_at, created_at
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
        operation_digest = (try? c.decode(String.self, forKey: .operation_digest)) ?? ""
        policy_revision = c.decodeFlexibleIntIfPresent(forKey: .policy_revision) ?? 0
        security_epoch = c.decodeFlexibleIntIfPresent(forKey: .security_epoch) ?? 1
        status = try c.decode(String.self, forKey: .status)
        grant_mode = try? c.decodeIfPresent(String.self, forKey: .grant_mode)
        grant_scope = try? c.decodeIfPresent(String.self, forKey: .grant_scope)
        profile_id = try? c.decodeIfPresent(String.self, forKey: .profile_id)
        profile_name = try? c.decodeIfPresent(String.self, forKey: .profile_name)
        profile_agents_count = c.decodeFlexibleIntIfPresent(forKey: .profile_agents_count)
        grant_policy = try? c.decodeIfPresent(MacApprovalGrantPolicy.self, forKey: .grant_policy)
        trusted_facts = try? c.decodeIfPresent(MacApprovalTrustedFacts.self, forKey: .trusted_facts)
        agent_reported_reason = try? c.decodeIfPresent(String.self, forKey: .agent_reported_reason)
        expires_at = (try? c.decode(String.self, forKey: .expires_at)) ?? ""
        decided_at = try? c.decodeIfPresent(String.self, forKey: .decided_at)
        created_at = try? c.decodeIfPresent(String.self, forKey: .created_at)
    }

    public var friendlyTitle: String {
        switch action {
        case "github.issue.create": return "Create GitHub Issue?"
        case "github.pr.merge": return "Merge Pull Request?"
        case "glassgate.test.approval": return "Test Approval"
        case "profile.access.request":
            let svc = trusted_facts?.service ?? destination.capitalized
            let lvl = trusted_facts?.accessLevel == "read" ? "View Only" : "Ask First"
            return "Unlock \(svc) (\(lvl))?"
        case "memory.propose", "memory.extract":
            return "Save Memory Proposal?"
        case "memory.search":
            return "Allow Memory Search?"
        default:
            if action.hasPrefix("mcp.") {
                let parts = action.split(separator: ".")
                if parts.count >= 3 {
                    let service = trusted_facts?.service ?? parts[1].capitalized
                    let op = parts.dropFirst(2).joined(separator: ".").replacingOccurrences(of: "_", with: " ")
                    return "Allow \(service): \(op)?"
                }
            }
            return resource_summary
        }
    }

    public var friendlySubtitle: String {
        switch action {
        case "profile.access.request":
            return "An AI app requests broader permissions."
        case "github.issue.create":
            return "An AI app requests to open an issue on your behalf."
        default:
            return "Verify with Touch ID to allow this request."
        }
    }
}

public struct MacMemorySuggestionItem: Codable, Identifiable, Equatable, Sendable {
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

public struct MacReceiptResourceItem: Codable, Sendable, Hashable {
    public let resourceType: String
    public let resourceId: String
    public let displayLabel: String
    public let accessKind: String
}

public struct MacReceiptItem: Codable, Identifiable, Sendable, Equatable {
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
    public let resources: [MacReceiptResourceItem]?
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
        resources = try? c.decodeIfPresent([MacReceiptResourceItem].self, forKey: .resources)
        created_at = try c.decode(String.self, forKey: .created_at)
    }
}

public struct MacSecurityState: Codable, Sendable, Equatable {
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

public struct MacAccountOverviewResp: Decodable, Sendable {
    public let activeWorkspaceId: String?
    public let webOrigin: String?
    public let security: MacSecurityState
    public let workspaces: [MacWorkspaceSummary]
    public let approvals: [MacApprovalItem]?
    public let receipts: [MacReceiptItem]?
}

public struct MacPublicServerConfigResp: Decodable, Sendable {
    public let webOrigin: String?
}

public struct MacOAuthClientMetadataResp: Decodable, Sendable {
    public let client_uri: String?
}

public enum MacDateFormatter {
    public static func parseISO(_ iso: String?) -> Date? {
        guard let iso, !iso.isEmpty else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
    }

    public static func relative(_ iso: String?) -> String {
        guard let iso, !iso.isEmpty else { return "Never" }
        guard let date = parseISO(iso) else { return iso }
        let diff = Date().timeIntervalSince(date)
        if diff < 60 && diff >= -5 { return "Just now" }
        let rel = RelativeDateTimeFormatter()
        rel.unitsStyle = .abbreviated
        return rel.localizedString(for: date, relativeTo: Date())
    }

    public static func countdown(until iso: String?, now: Date = Date()) -> (text: String, isExpired: Bool, isUrgent: Bool) {
        guard let date = parseISO(iso) else {
            return ("", false, false)
        }
        let remaining = Int(floor(date.timeIntervalSince(now)))
        if remaining <= 0 {
            return ("Expired", true, true)
        }
        let mins = remaining / 60
        let secs = remaining % 60
        if mins >= 60 {
            let hrs = mins / 60
            let remMins = mins % 60
            return ("\(hrs)h \(remMins)m left", false, false)
        }
        if mins > 0 {
            return ("\(mins)m \(secs)s left", false, remaining <= 60)
        }
        return ("\(secs)s left", false, true)
    }
}

public struct MacPlainApprovalSummary: Equatable, Sendable {
    public let title: String
    public let conciseDescription: String
    public let plainExplanation: String
    public let scopeHint: String
}

public enum MacPlainLanguageExplainer {
    public static func approvalSummary(
        for item: MacApprovalItem,
        appName: String,
        agentName: String,
        useTouchID: Bool = true
    ) -> MacPlainApprovalSummary {
        let authPhrase = useTouchID ? "Touch ID" : "your approval"
        let title: String
        let plainExplanation: String
        let scopeHint: String

        switch item.action {
        case "mcp.tool.trust":
            let tool = (item.trusted_facts?.tool ?? item.resource_summary)
                .replacingOccurrences(of: "_", with: " ")
                .capitalized
            title = "Review Flagged Tool: \(tool)"
            plainExplanation = "Safety Shield paused this tool because its instructions looked unusual. Approving lets your AI apps use it; declining keeps it blocked."
            scopeHint = "Safety Review"
        case "git.commit.sign":
            title = "Sign Git Commit"
            let repo = item.trusted_facts?.repo ?? item.trusted_facts?.repoSlug
            if let repo, !repo.isEmpty {
                plainExplanation = "\(agentName) wants to sign a code commit in \(repo) so it appears as Verified."
            } else {
                plainExplanation = "\(agentName) wants to sign a code commit so it appears as Verified."
            }
            scopeHint = "One-Time"
        case "github.issue.create":
            title = "Create GitHub Issue"
            plainExplanation = "\(agentName) wants to open a new issue on GitHub."
            scopeHint = "One-Time"
        case "github.pr.merge":
            title = "Merge Pull Request"
            plainExplanation = "\(agentName) wants to merge a pull request on GitHub."
            scopeHint = "Modifies Code"
        case "glassgate.test.approval":
            title = "Test Request"
            plainExplanation = "A harmless test request to confirm approvals and alerts work on this Mac."
            scopeHint = "Test"
        case "profile.access.request":
            let svc = item.trusted_facts?.service ?? appName
            let isRead = item.trusted_facts?.accessLevel == "read"
            let lvl = isRead ? "View Only" : "Ask First"
            title = "Allow \(svc) (\(lvl))"
            if isRead {
                plainExplanation = "Lets \(agentName) view information in \(svc) without making any changes."
            } else {
                plainExplanation = "Lets \(agentName) connect to \(svc) and ask before making changes."
            }
            scopeHint = isRead ? "View Only" : "Access"
        case "memory.propose", "memory.extract":
            title = "Save to Memory"
            plainExplanation = "\(agentName) wants to save a note to your scoped memory."
            scopeHint = "Memory"
        case "memory.search":
            title = "Search Memory"
            plainExplanation = "\(agentName) wants to look up saved notes in your scoped memory."
            scopeHint = "View Only"
        default:
            if item.action.hasPrefix("mcp.") {
                let parts = item.action.split(separator: ".")
                if parts.count >= 3 {
                    let op = parts.dropFirst(2).joined(separator: " ")
                        .replacingOccurrences(of: "_", with: " ")
                        .capitalized
                    title = "\(appName): \(op)"
                    plainExplanation = "\(agentName) is asking to run \"\(op)\" in \(appName)."
                    scopeHint = "One-Time"
                } else {
                    title = item.resource_summary
                    plainExplanation = "\(agentName) is asking to run this action in \(appName)."
                    scopeHint = "One-Time"
                }
            } else {
                title = item.resource_summary
                plainExplanation = "\(agentName) is asking for \(authPhrase) before continuing with \(appName)."
                scopeHint = "One-Time"
            }
        }

        let conciseDescription: String
        if let preview = item.trusted_facts?.messagePreview ?? item.trusted_facts?.title, !preview.isEmpty {
            conciseDescription = preview
        } else if let impacts = item.trusted_facts?.plainImpacts, let first = impacts.first, !first.isEmpty {
            conciseDescription = first
        } else if item.action == "glassgate.test.approval" {
            conciseDescription = useTouchID
                ? "Approve with Touch ID to confirm everything is working."
                : "Approve to confirm everything is working."
        } else if item.resource_summary != title, !item.resource_summary.isEmpty {
            conciseDescription = item.resource_summary
        } else {
            conciseDescription = plainExplanation
        }

        return MacPlainApprovalSummary(
            title: title,
            conciseDescription: conciseDescription,
            plainExplanation: plainExplanation,
            scopeHint: scopeHint
        )
    }
}

public struct MacResolvedPairing: Equatable, Sendable {
    public let apiURL: String
    public let webOrigin: String?
    public let token: String
    public let tlsSpkiPins: [String]
    public let isURI: Bool

    public init(
        apiURL: String,
        webOrigin: String? = nil,
        token: String,
        tlsSpkiPins: [String],
        isURI: Bool
    ) {
        self.apiURL = apiURL
        self.webOrigin = webOrigin
        self.token = token
        self.tlsSpkiPins = tlsSpkiPins
        self.isURI = isURI
    }
}

public enum GlassgateURLs {
    /// Normalizes a user-entered self-hosted instance URL (adds `https://` for remote domains, `http://` for loopback).
    public static func normalizeServerURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return "" }
        if trimmed.contains("://") {
            return trimmed
        }
        let lower = trimmed.lowercased()
        let isLocal = lower.hasPrefix("localhost") || lower.hasPrefix("127.0.0.1") || lower.hasPrefix("[::1]") || lower.hasPrefix("::1")
        return (isLocal ? "http://" : "https://") + trimmed
    }

    /// Validates and normalizes a server-reported Web Cockpit origin (`scheme://host[:port]`).
    /// Rejects non-HTTP(S) schemes, embedded credentials, non-loopback HTTP, and HTTP downgrades for HTTPS servers.
    public static func normalizeWebOrigin(_ raw: String?, forApiURL apiURL: String? = nil) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let parsed = URL(string: trimmed),
              let scheme = parsed.scheme?.lowercased(),
              let rawHost = parsed.host,
              !rawHost.isEmpty else {
            return nil
        }
        if parsed.user != nil || parsed.password != nil {
            return nil
        }

        let cleanHost = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        guard !cleanHost.isEmpty else { return nil }

        let apiAllowsLoopbackHTTP: Bool
        if let apiURL, !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let normApi = normalizeServerURL(apiURL)
            if let parsedApi = URL(string: normApi),
               parsedApi.scheme?.lowercased() == "http",
               MacGlassgateSPKI.isLoopbackHost(parsedApi.host) {
                apiAllowsLoopbackHTTP = true
            } else {
                apiAllowsLoopbackHTTP = false
            }
        } else {
            apiAllowsLoopbackHTTP = true
        }

        if scheme == "https" {
            // Always allowed
        } else if scheme == "http" && apiAllowsLoopbackHTTP && MacGlassgateSPKI.isLoopbackHost(cleanHost) {
            // Allowed only for local loopback development
        } else {
            return nil
        }

        let formattedHost = cleanHost.contains(":") ? "[\(cleanHost)]" : cleanHost
        let origin = parsed.port.map { "\(scheme)://\(formattedHost):\($0)" } ?? "\(scheme)://\(formattedHost)"
        guard URL(string: origin)?.host != nil else { return nil }
        return origin
    }

    public static func parsePairingInput(
        raw: String,
        serverURL: String,
        extraPinsRaw: String = ""
    ) -> MacResolvedPairing? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let extraPins = extraPinsRaw
            .split(separator: ",")
            .compactMap { MacGlassgateSPKI.normalizePin(String($0)) }

        if let url = URL(string: trimmed),
           url.scheme == "glassgate",
           let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
           let token = comps.queryItems?.first(where: { $0.name == "token" })?.value,
           !token.isEmpty {
            let uriURL = comps.queryItems?.first(where: { $0.name == "url" })?.value ?? ""
            let resolvedURL = normalizeServerURL(uriURL.isEmpty ? serverURL : uriURL)
            let uriWeb = comps.queryItems?.first(where: { $0.name == "web" })?.value
            let normalizedWeb = normalizeWebOrigin(uriWeb, forApiURL: resolvedURL)
            let uriPins = (comps.queryItems?.first(where: { $0.name == "pins" })?.value ?? "")
                .split(separator: ",")
                .compactMap { MacGlassgateSPKI.normalizePin(String($0)) }
            let mergedPins = Array(NSOrderedSet(array: uriPins + extraPins)) as? [String] ?? (uriPins + extraPins)
            guard !resolvedURL.isEmpty else { return nil }
            return MacResolvedPairing(
                apiURL: resolvedURL,
                webOrigin: normalizedWeb,
                token: token,
                tlsSpkiPins: mergedPins,
                isURI: true
            )
        }

        let resolvedURL = normalizeServerURL(serverURL)
        guard !resolvedURL.isEmpty else { return nil }
        return MacResolvedPairing(apiURL: resolvedURL, webOrigin: nil, token: trimmed, tlsSpkiPins: extraPins, isURI: false)
    }

    public static func webCockpitURL(
        from apiURL: String?,
        webOrigin: String? = nil,
        path: String = "",
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL? {
        var base = ""
        if let explicitOrigin = normalizeWebOrigin(webOrigin, forApiURL: apiURL) {
            base = explicitOrigin
        } else if let rawInput = apiURL, !rawInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let raw = normalizeServerURL(rawInput)
            if let parsed = URL(string: raw), let host = parsed.host {
                let scheme = parsed.scheme ?? "https"
                let lowerHost = host.lowercased()
                if lowerHost == "localhost" || lowerHost == "127.0.0.1" {
                    let webPort = (parsed.port == 4000) ? 3000 : 3100
                    base = "http://localhost:\(webPort)"
                } else if lowerHost.hasPrefix("glassgate-api.") {
                    let webHost = lowerHost.replacingOccurrences(of: "glassgate-api.", with: "glassgate.")
                    base = "\(scheme)://\(webHost)"
                } else if lowerHost.hasPrefix("api.") {
                    let webHost = String(lowerHost.dropFirst(4))
                    base = "\(scheme)://\(webHost)"
                } else if parsed.port == 4100 {
                    base = "\(scheme)://\(host):3100"
                } else if parsed.port == 4000 {
                    base = "\(scheme)://\(host):3000"
                } else {
                    base = raw
                }
            } else {
                base = raw
            }
        } else if let envOrigin = normalizeWebOrigin(environment["GLASSGATE_WEB_ORIGIN"], forApiURL: nil) {
            base = envOrigin
        }
        let trimmedBase = base.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmedBase.isEmpty else { return nil }
        let strippedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
            .drop(while: { $0 == "/" })
        let cleanPath = strippedPath.isEmpty ? "" : "/\(strippedPath)"
        return URL(string: trimmedBase + cleanPath)
    }

    public static func friendlyHost(from apiURL: String?) -> String {
        guard let raw = apiURL, !raw.isEmpty,
              let url = URL(string: normalizeServerURL(raw)),
              let host = url.host else {
            return "Not connected"
        }
        if let port = url.port {
            return "\(host):\(port)"
        }
        return host
    }
}
