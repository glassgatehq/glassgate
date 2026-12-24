import XCTest
import CryptoKit
@testable import Glassgate

final class GlassgateTests: XCTestCase {
    func testDeviceP256KeyFormatsSPKIPEMAndSignsChallenge() throws {
        let priv = P256.Signing.PrivateKey()
        let store = DeviceCryptoStore()
        let formatted = store.formatPublicKey(priv.publicKey)

        XCTAssertTrue(formatted.publicKeyPEM.hasPrefix("-----BEGIN PUBLIC KEY-----"))
        XCTAssertTrue(formatted.fingerprint.hasPrefix("SHA256:"))

        let challenge = "glassgate:approval:v1:{\"approvalId\":\"test\"}"
        let sig = try priv.signature(for: Data(challenge.utf8))
        XCTAssertTrue(priv.publicKey.isValidSignature(sig, for: Data(challenge.utf8)))
        XCTAssertFalse(priv.publicKey.isValidSignature(sig, for: Data((challenge + "x").utf8)))
    }

    @MainActor
    func testClientProfileDefaults() {
        UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.profiles.v2")
        UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.selectedProfileID.v2")
        let client = GlassgateClient()
        XCTAssertEqual(client.activeProfile.name, "glassgate")
        XCTAssertEqual(GlassgateClient.appVersion, GlassgateAppVersion.current)
        XCTAssertFalse(GlassgateClient.appVersion.isEmpty)
        XCTAssertFalse(client.security.lockedDown)
        XCTAssertEqual(client.pendingApprovalsCount, 0)
    }

    @MainActor
    func testDeviceTokenHexEncoding() {
        let client = GlassgateClient()
        let tokenBytes = Data([0x01, 0xAB, 0xFF, 0x00, 0x42])
        client.handleDeviceToken(tokenBytes)
        XCTAssertEqual(client.apnsTokenHex, "01abff0042")
        XCTAssertEqual(GlassgateClient.detectApnsEnvironment(), "sandbox")
    }

    func testPairingPayloadParsesDeepLinkAndRawCode() {
        let uri = "glassgate://pair?url=https%3A%2F%2Fglassgate.example.com&ws=33333333-3333-4333-8333-333333333333&token=gg_pair_abc123"
        let parsed = PairingPayload.parse(uri)
        XCTAssertEqual(parsed?.instanceURL, "https://glassgate.example.com")
        XCTAssertEqual(parsed?.workspaceID, "33333333-3333-4333-8333-333333333333")
        XCTAssertEqual(parsed?.pairingToken, "gg_pair_abc123")

        let raw = PairingPayload.parse("gg_pair_manual", defaultBaseURL: "http://192.168.1.5:4100", defaultWorkspaceID: "ws-1")
        XCTAssertEqual(raw?.instanceURL, "http://192.168.1.5:4100")
        XCTAssertEqual(raw?.workspaceID, "ws-1")
        XCTAssertEqual(raw?.pairingToken, "gg_pair_manual")

        XCTAssertNil(PairingPayload.parse("   "))
    }

    func testApprovalReceiptAndDeviceDecodingIncludingStringifiedBigInts() throws {
        let approvalJSON = """
        {
          "id": "11111111-1111-4111-8111-111111111111",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "action": "profile.access.request",
          "resource_summary": "Linear (View only)",
          "destination": "linear",
          "key_fingerprint": null,
          "operation_digest": "abcd1234",
          "policy_revision": "2",
          "security_epoch": "1",
          "status": "pending",
          "trusted_facts": {
            "service": "Linear",
            "provider": "linear",
            "accessLevel": "read",
            "plainImpacts": ["Can read issues in Work"]
          },
          "agent_reported_reason": "Need to read sprint tickets",
          "expires_at": "2026-12-04T20:00:00Z"
        }
        """.data(using: .utf8)!
        let item = try JSONDecoder().decode(ApprovalItem.self, from: approvalJSON)
        XCTAssertEqual(item.workspace_name, "Work")
        XCTAssertEqual(item.policy_revision, 2)
        XCTAssertEqual(item.security_epoch, 1)
        XCTAssertEqual(item.trusted_facts?.service, "Linear")
        XCTAssertEqual(item.trusted_facts?.accessLevel, "read")
        XCTAssertEqual(item.trusted_facts?.plainImpacts, ["Can read issues in Work"])

        let receiptJSON = """
        {
          "id": "88888888-8888-4888-8888-888888888888",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "agent_name": "Claude Desktop",
          "adapter": "github",
          "action": "github.issue.create",
          "stage": "executed",
          "plain_summary": "Created GitHub issue #42",
          "destination": "github.com/org/repo",
          "policy_revision": "4",
          "created_at": "2026-12-05T00:00:00Z"
        }
        """.data(using: .utf8)!
        let receipt = try JSONDecoder().decode(ReceiptItem.self, from: receiptJSON)
        XCTAssertEqual(receipt.agent_name, "Claude Desktop")
        XCTAssertEqual(receipt.stage, "executed")
        XCTAssertEqual(receipt.policy_revision, 4)

        let deviceJSON = """
        {
          "id": "55555555-5555-4555-8555-555555555555",
          "name": "Test iPhone",
          "platform": "ios",
          "status": "active",
          "assign_mode": "all_spaces",
          "capabilities": ["biometric_approval", "apns"],
          "purpose": "approval",
          "algorithm": "ecdsa-p256-sha256",
          "fingerprint": "SHA256:abc",
          "has_push": true,
          "apns_environment": "sandbox",
          "last_seen_at": null,
          "created_at": "2026-12-05T00:00:00Z",
          "bindings": [
            {
              "id": "66666666-6666-4666-8666-666666666666",
              "workspace_id": "33333333-3333-4333-8333-333333333333",
              "workspace_name": "Work",
              "user_device_id": "55555555-5555-4555-8555-555555555555",
              "device_id": "77777777-7777-4777-8777-777777777777",
              "enabled": true,
              "device_status": "active",
              "acknowledged_epoch": "7",
              "has_push": true
            }
          ]
        }
        """.data(using: .utf8)!
        let userDevice = try JSONDecoder().decode(UserDeviceSummary.self, from: deviceJSON)
        XCTAssertEqual(userDevice.name, "Test iPhone")
        XCTAssertEqual(userDevice.assign_mode, "all_spaces")
        XCTAssertEqual(userDevice.bindings.count, 1)
        XCTAssertEqual(userDevice.bindings.first?.acknowledged_epoch, 7)
    }

    func testExpiryCountdownFormatting() {
        let now = ISO8601DateFormatter().date(from: "2026-12-05T10:00:00Z")!

        let normal = GlassDateFormatter.countdown(until: "2026-12-05T10:04:15Z", now: now)
        XCTAssertEqual(normal.text, "4m 15s left")
        XCTAssertFalse(normal.isExpired)
        XCTAssertFalse(normal.isUrgent)

        let urgent = GlassDateFormatter.countdown(until: "2026-12-05T10:00:45Z", now: now)
        XCTAssertEqual(urgent.text, "45s left")
        XCTAssertFalse(urgent.isExpired)
        XCTAssertTrue(urgent.isUrgent)

        let expired = GlassDateFormatter.countdown(until: "2026-12-05T09:59:59Z", now: now)
        XCTAssertEqual(expired.text, "Expired")
        XCTAssertTrue(expired.isExpired)
        XCTAssertTrue(expired.isUrgent)
    }

    func testBrandCatalogResolvesAgentsAndApps() {
        let claude = BrandCatalog.agent(clientType: "claude", name: "Claude Desktop")
        XCTAssertEqual(claude.name, "Claude Desktop")
        XCTAssertTrue(claude.imageURLs.contains { $0.absoluteString.contains("claude.ai") })

        let cursorByName = BrandCatalog.agent(clientType: nil, name: "Cursor IDE")
        XCTAssertTrue(cursorByName.imageURLs.contains { $0.absoluteString.contains("cursor.com") })

        let github = BrandCatalog.app(provider: "github", service: "GitHub", action: "github.issue.create", destination: "github.com/org/repo")
        XCTAssertEqual(github.name, "GitHub")
        XCTAssertTrue(github.imageURLs.contains { $0.absoluteString.contains("github.com") })

        let testApp = BrandCatalog.app(provider: nil, action: "glassgate.test.approval", destination: "glassgate.local")
        XCTAssertEqual(testApp.kind, .glassgate)
    }

    func testFirewallOverviewAndPushStatusDecoding() throws {
        let fwJSON = """
        {
          "windowDays": 30,
          "enabledSpacesCount": 1,
          "totalSpacesCount": 2,
          "activeMode": "enforce",
          "engines": {
            "heuristic": true,
            "sidecarConfigured": true,
            "sidecarReachable": true,
            "sidecarModel": "prompt-injection-guard-small",
            "cloudflareClef": true,
            "typesafeJev": false
          },
          "summary": {
            "totalCalls": "42",
            "blockedCount": "3",
            "approvalCount": 2,
            "redactedCount": 5,
            "avgLatencyMs": "18"
          },
          "coverage": {
            "activeConnectionsCount": 4,
            "cleanToolsCount": 24,
            "flaggedToolsCount": 1
          },
          "flaggedTools": [
            {
              "id": "tool-1",
              "workspace_id": "ws-1",
              "workspace_name": "Work",
              "name": "send_email",
              "provider": "gmail",
              "firewall_status": "suspicious"
            }
          ],
          "recentEvents": [
            {
              "id": "ev-1",
              "workspace_id": "ws-1",
              "workspace_name": "Work",
              "stage": "before_execute",
              "provider": "cloudflare_clef",
              "model": "@cf/cloudflare/clef-flash",
              "outcome": "block",
              "hook_id": "prompt_injection",
              "score": 0.94,
              "latency_ms": "21",
              "created_at": "2026-12-05T10:00:00Z"
            }
          ],
          "spaces": []
        }
        """.data(using: .utf8)!
        let fw = try JSONDecoder().decode(FirewallOverview.self, from: fwJSON)
        XCTAssertEqual(fw.activeMode, "enforce")
        XCTAssertEqual(fw.summary.totalCalls, 42)
        XCTAssertEqual(fw.summary.blockedCount, 3)
        XCTAssertEqual(fw.summary.avgLatencyMs, 18)
        XCTAssertEqual(fw.flaggedTools.first?.provider, "gmail")
        XCTAssertEqual(fw.recentEvents.first?.latency_ms, 21)

        let pushJSON = """
        {
          "apnsConfigured": false,
          "apnsBundleId": "com.glassgate.companion",
          "apnsSandboxDefault": true,
          "thisDeviceHasPush": true,
          "thisDeviceEnvironment": "sandbox",
          "pushSubscriptionsCount": "1",
          "lastApnsJob": {
            "status": "completed",
            "last_error": "apns_unconfigured_opaque_skipped",
            "updated_at": "2026-12-05T10:00:00Z"
          }
        }
        """.data(using: .utf8)!
        let push = try JSONDecoder().decode(ServerPushStatus.self, from: pushJSON)
        XCTAssertFalse(push.apnsConfigured)
        XCTAssertTrue(push.thisDeviceHasPush)
        XCTAssertEqual(push.pushSubscriptionsCount, 1)
        XCTAssertEqual(push.lastApnsJob?.last_error, "apns_unconfigured_opaque_skipped")
    }

    func testPlainLanguageExplainerCoversApprovalsAndSafety() throws {
        let ghIssueJSON = """
        {
          "id": "app-1",
          "action": "github.issue.create",
          "resource_summary": "Create issue in acme/app",
          "destination": "github.com/acme/app",
          "operation_digest": "deadbeef12345678",
          "status": "pending",
          "trusted_facts": { "repo": "acme/app", "branch": "main" },
          "expires_at": "2026-12-06T20:00:00Z"
        }
        """.data(using: .utf8)!
        let ghItem = try JSONDecoder().decode(ApprovalItem.self, from: ghIssueJSON)
        let ghSummary = PlainLanguageExplainer.approvalSummary(for: ghItem, appName: "GitHub", agentName: "Claude Desktop")
        XCTAssertEqual(ghSummary.title, "Create GitHub Issue")
        XCTAssertEqual(ghSummary.scopeHint, "One-Time")
        XCTAssertTrue(ghSummary.plainExplanation.contains("Claude Desktop"))

        let accessJSON = """
        {
          "id": "app-2",
          "action": "profile.access.request",
          "resource_summary": "Linear (View only)",
          "destination": "linear",
          "operation_digest": "cafebabe12345678",
          "status": "pending",
          "trusted_facts": { "service": "Linear", "provider": "linear", "accessLevel": "read" },
          "expires_at": "2026-12-06T20:00:00Z"
        }
        """.data(using: .utf8)!
        let accessItem = try JSONDecoder().decode(ApprovalItem.self, from: accessJSON)
        let accessSummary = PlainLanguageExplainer.approvalSummary(for: accessItem, appName: "Linear", agentName: "Cursor")
        XCTAssertEqual(accessSummary.title, "Allow Linear (View Only)")
        XCTAssertEqual(accessSummary.scopeHint, "View Only")
        XCTAssertTrue(accessSummary.plainExplanation.contains("without making any changes"))

        let eventJSON = """
        {
          "id": "ev-block",
          "stage": "before_execute",
          "provider": "heuristic",
          "outcome": "block",
          "latency_ms": 4,
          "created_at": "2026-12-06T10:00:00Z"
        }
        """.data(using: .utf8)!
        let blockedEvent = try JSONDecoder().decode(FirewallEventItem.self, from: eventJSON)
        let eventSummary = PlainLanguageExplainer.firewallEventSummary(for: blockedEvent)
        XCTAssertEqual(eventSummary.title, "Stopped suspicious request")
        XCTAssertTrue(eventSummary.plainExplanation.contains("blocked"))

        XCTAssertTrue(PlainLanguageExplainer.safetyCeilingDescription("read_only").contains("only view"))
        XCTAssertTrue(PlainLanguageExplainer.safetyCeilingDescription("ask_writes").contains("Face ID"))
        XCTAssertTrue(PlainLanguageExplainer.profileDescription(preset: "read-only", name: "Reader").contains("never makes changes"))
    }

    func testPairingPayloadParsesSpkiPinsAndGrantModeDecoding() throws {
        let uri = "glassgate://pair?url=https%3A%2F%2Fglassgate.example.com&ws=33333333-3333-4333-8333-333333333333&token=gg_pair_abc123&pins=sha256%2Fabc%3D%2Csha256%2Fdef%3D"
        let parsed = PairingPayload.parse(uri)
        XCTAssertEqual(parsed?.tlsSpkiPins, ["sha256/abc=", "sha256/def="])

        let pinStore = GlassgatePinStore()
        let host = "pin-test-\(UUID().uuidString.lowercased()).example.invalid"
        let profileId = "test-prof-\(UUID().uuidString.lowercased())"
        defer { pinStore.deleteRecord(profileID: profileId, host: host) }

        // TOFU stores leaf + intermediate
        let r1 = pinStore.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/leaf1=",
            intermediatePin: "sha256/inter1="
        )
        guard case .success = r1 else { return XCTFail("Expected initial TOFU pin to succeed") }

        // Renewed leaf with matching intermediate succeeds and rotates leaf pin
        let r2 = pinStore.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/leaf2=",
            intermediatePin: "sha256/inter1="
        )
        guard case .success(let rotated) = r2 else { return XCTFail("Expected intermediate-backed rotation to succeed") }
        XCTAssertEqual(rotated.leafPin, "sha256/leaf2=")

        // Mismatched leaf + intermediate fails closed
        let r3 = pinStore.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/rogue=",
            intermediatePin: "sha256/rogueInter="
        )
        guard case .failure(let mismatch) = r3 else { return XCTFail("Expected mismatched pin to fail closed") }
        XCTAssertEqual(mismatch.receivedLeafPin, "sha256/rogue=")

        // Strict leaf mode rejects even if intermediate matches
        pinStore.setStrictLeafMode(true, profileID: profileId, host: host)
        let r4 = pinStore.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/leaf3=",
            intermediatePin: "sha256/inter1="
        )
        guard case .failure = r4 else { return XCTFail("Expected strict leaf mode to reject leaf rotation") }
    }

    func testTelemetrySanitizationAndOptOutFlags() {
        XCTAssertTrue(GlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY": "false"]))
        XCTAssertTrue(GlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY_DISABLED": "true"]))
        XCTAssertTrue(GlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY_ENABLED": "false"]))
        XCTAssertTrue(GlassgateTelemetry.isEnvOptedOut(["DO_NOT_TRACK": "1"]))
        XCTAssertFalse(GlassgateTelemetry.isEnvOptedOut([:]))

        let syntheticPath = ["", "Users", "synthetic", "secrets"].joined(separator: "/")
        let sanitized = GlassgateTelemetry.sanitizeProperties([
            "decision": "approved",
            "grant_mode": "lease_15m",
            "email": "alice@example.com",
            "workspaceName": "Private Space",
            "outcome": "https://secret.internal/mcp",
            "platform": syntheticPath
        ])
        XCTAssertEqual(sanitized["decision"] as? String, "approved")
        XCTAssertEqual(sanitized["grant_mode"] as? String, "lease_15m")
        XCTAssertEqual(GrantMode(rawValue: "lease_calls_5"), .leaseCalls5)
        XCTAssertEqual(GrantMode(rawValue: "trust_connection"), .trustConnection)
        XCTAssertEqual(GrantMode.lease15m.label(for: "write"), "Allow · 15 min")
        XCTAssertEqual(GrantMode.trustConnection.label(for: "write", appName: "tldraw"), "Always · Trust tldraw")
        XCTAssertEqual(sanitized["$process_person_profile"] as? Bool, false)
        XCTAssertEqual(sanitized["$geoip_disable"] as? Bool, true)
        XCTAssertNil(sanitized["email"])
        XCTAssertNil(sanitized["workspaceName"])
        XCTAssertNil(sanitized["outcome"])
        XCTAssertEqual(sanitized["platform"] as? String, "ios")
    }

    func testFeatureFlagsDefaultsDiagnosticsOff() throws {
        let empty = try JSONDecoder().decode(FeatureFlags.self, from: Data("{}".utf8))
        XCTAssertFalse(empty.enableDiagnostics)

        let off = try JSONDecoder().decode(FeatureFlags.self, from: Data("{\"enableDiagnostics\":false}".utf8))
        XCTAssertFalse(off.enableDiagnostics)

        let on = try JSONDecoder().decode(FeatureFlags.self, from: Data("{\"enableDiagnostics\":true}".utf8))
        XCTAssertTrue(on.enableDiagnostics)
    }

    func testSecurityStatusCapabilitiesAndSpaceRolesDecode() throws {
        let hosted = try JSONDecoder().decode(
            SecurityStatus.self,
            from: Data(#"{"securityEpoch":"7","lockedDown":false,"reason":null,"instanceLockdownAvailable":false,"instanceRestoreAvailable":true}"#.utf8)
        )
        XCTAssertEqual(hosted.securityEpoch, 7)
        XCTAssertEqual(hosted.instanceLockdownAvailable, false)
        XCTAssertEqual(hosted.instanceRestoreAvailable, true)

        let legacy = try JSONDecoder().decode(SecurityStatus.self, from: Data(#"{"securityEpoch":1,"lockedDown":true}"#.utf8))
        XCTAssertNil(legacy.instanceLockdownAvailable)
        XCTAssertNil(legacy.instanceRestoreAvailable)

        let spaces = try JSONDecoder().decode(
            [WorkspaceSummary].self,
            from: Data(#"[{"id":"a","name":"Work","slug":"work","suspended":true,"role":"owner"},{"id":"b","name":"Team","slug":"team","role":"member"},{"id":"c","name":"Old","slug":"old"}]"#.utf8)
        )
        XCTAssertTrue(spaces[0].isOwner)
        XCTAssertTrue(spaces[0].suspended)
        XCTAssertFalse(spaces[1].isOwner)
        XCTAssertFalse(spaces[1].suspended)
        XCTAssertTrue(spaces[2].isOwner)
    }

    @MainActor
    func testServerUrlNormalizationAndTlsErrorDescriptions() {
        XCTAssertEqual(GlassgateSPKI.normalizeServerURL("api.example.com/"), "https://api.example.com")
        XCTAssertEqual(GlassgateSPKI.normalizeServerURL("http://api.example.com/"), "https://api.example.com")
        XCTAssertEqual(GlassgateSPKI.normalizeServerURL("localhost:4100/"), "http://localhost:4100")
        XCTAssertEqual(GlassgateSPKI.normalizeServerURL("http://127.0.0.1:4000"), "http://127.0.0.1:4000")
        XCTAssertNil(GlassgateSPKI.normalizeServerURL("   "))

        let parsedBare = PairingPayload.parse("gg_pair_tok", defaultBaseURL: "api.example.com/", defaultWorkspaceID: "ws-1")
        XCTAssertEqual(parsedBare?.instanceURL, "https://api.example.com")
        XCTAssertEqual(parsedBare?.pairingToken, "gg_pair_tok")

        let pinStore = GlassgatePinStore()
        let host = "clear-tofu-\(UUID().uuidString.lowercased()).example.invalid"
        let prof = "prof-\(UUID().uuidString.lowercased())"
        defer { pinStore.deleteRecord(profileID: prof, host: host) }
        _ = pinStore.evaluatePins(profileID: prof, host: host, leafPin: "sha256/a=", intermediatePin: "sha256/b=")
        XCTAssertNotNil(pinStore.loadRecord(profileID: prof, host: host))
        pinStore.clearNonStrictTofuPin(profileID: prof, host: host)
        XCTAssertNil(pinStore.loadRecord(profileID: prof, host: host))

        let client = GlassgateClient()
        let tlsMsg = client.describeError(URLError(.secureConnectionFailed), host: "api.example.com")
        XCTAssertTrue(tlsMsg.contains("TLS connection failed"))
        XCTAssertTrue(tlsMsg.contains("api.example.com"))
    }

    func testDemoPairingPayloadDetectionAndRejectionOfRealServers() {
        let acceptedDemoInputs = [
            GlassgateDemoMode.pairingLink,
            GlassgateDemoMode.shortDemoLink,
            GlassgateDemoMode.shortcutLink,
            GlassgateDemoMode.pairingCode,
            GlassgateDemoMode.shortDemoCode,
            "  GG_PAIR_4F9A2C7E8B1D4063A5C2E9F1  ",
            "  GG_PAIR_DEMO  ",
            "GLASSGATE://PAIR?DEMO=true",
            "glassgate://pair?demo=yes",
            "https://sandbox.glassgate.local/pair?token=gg_pair_4f9a2c7e8b1d4063a5c2e9f1",
            "https://demo.glassgate.local/pair?token=gg_pair_demo"
        ]

        for input in acceptedDemoInputs {
            XCTAssertTrue(GlassgateDemoMode.isDemoPairingInput(input), "Expected demo input to match: \(input)")
            let parsed = PairingPayload.parse(input, defaultBaseURL: "", defaultWorkspaceID: "")
            XCTAssertNotNil(parsed, "Expected demo input to parse: \(input)")
            XCTAssertEqual(parsed?.isDemo, true, "Expected isDemo=true for: \(input)")
            XCTAssertEqual(parsed?.pairingToken, GlassgateDemoMode.pairingCode)
            XCTAssertEqual(parsed?.instanceURL, GlassgateDemoMode.instanceURL)
            XCTAssertEqual(parsed?.workspaceID, GlassgateDemoMode.workspaceID)
        }

        let nonDemoInputs = [
            "",
            "   ",
            "gg_pair_real_12345",
            "glassgate://pair?url=https%3A%2F%2Fdemo.example.com&ws=ws-1&token=gg_pair_real_12345",
            "glassgate://pair?url=https%3A%2F%2Fsandbox.example.com&ws=ws-1&token=gg_pair_real_12345",
            "glassgate://pair?url=https%3A%2F%2Fapi.example.com&token=gg_pair_abc&demo=0",
            "https://demo.example.com/pair?token=gg_pair_abc"
        ]

        for input in nonDemoInputs {
            XCTAssertFalse(GlassgateDemoMode.isDemoPairingInput(input), "Expected non-demo input NOT to match: \(input)")
            if let parsed = PairingPayload.parse(input, defaultBaseURL: "https://api.example.com", defaultWorkspaceID: "ws-1") {
                XCTAssertFalse(parsed.isDemo, "Expected isDemo=false for: \(input)")
            }
        }
    }

    @MainActor
    func testDemoModeInteractiveLifecycleAndSessionIsolation() async throws {
        UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.profiles.v2")
        UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.selectedProfileID.v2")
        let client = GlassgateClient()
        client.cryptoStore.deleteSessionToken(profileID: client.selectedProfileID)

        XCTAssertFalse(client.isPaired)
        XCTAssertFalse(client.isDemoMode)
        XCTAssertFalse(client.isRealPaired)

        // Enter via QR code
        XCTAssertTrue(client.enterDemoMode(source: .qrCode))
        XCTAssertTrue(client.isDemoMode)
        XCTAssertTrue(client.isPaired)
        XCTAssertFalse(client.isRealPaired)
        XCTAssertNil(client.cryptoStore.loadSessionToken(profileID: client.selectedProfileID))
        XCTAssertEqual(client.friendlyServerHost, "Demo Mode (Offline)")
        XCTAssertEqual(client.statusNotice, "Demo mode started from QR code")
        XCTAssertEqual(client.pendingApprovals.count, 3)
        XCTAssertEqual(client.unlinkedFlaggedToolsForReview.count, 1)
        XCTAssertEqual(client.pendingApprovalsCount, 4)
        XCTAssertTrue(client.sseConnected)

        let connStatus = await client.checkServerConnection()
        XCTAssertEqual(connStatus, "Demo Mode (Offline)")

        // Approve one pending item with lease15m
        let linearItem = try XCTUnwrap(client.pendingApprovals.first(where: { $0.id == "demo-approval-linear-read" }))
        let initialReceiptCount = client.receipts.count
        await client.approve(item: linearItem, grantMode: .lease15m)
        XCTAssertEqual(client.approvals.first(where: { $0.id == linearItem.id })?.status, "approved")
        XCTAssertEqual(client.statusNotice, "Reads allowed for 15 min")
        XCTAssertEqual(client.receipts.count, initialReceiptCount + 1)

        // Decline another pending item
        let slackItem = try XCTUnwrap(client.pendingApprovals.first(where: { $0.id == "demo-approval-slack-post" }))
        await client.deny(item: slackItem)
        XCTAssertEqual(client.approvals.first(where: { $0.id == slackItem.id })?.status, "denied")
        XCTAssertEqual(client.receipts.first?.stage, "blocked")

        // Delete a history item
        await client.deleteApproval(slackItem)
        XCTAssertNil(client.approvals.first(where: { $0.id == slackItem.id }))

        // Review flagged tool (block -> hides from Approvals inbox, stays blocked in Safety)
        let flagged = try XCTUnwrap(client.firewallOverview?.flaggedTools.first)
        await client.reviewFlaggedTool(tool: flagged, decision: "block")
        XCTAssertEqual(client.unlinkedFlaggedToolsForReview.count, 0)
        XCTAssertEqual(client.firewallOverview?.flaggedTools.first?.firewall_status, "blocked")

        // Update harness profile and revoke a harness
        let claude = try XCTUnwrap(client.harnesses.first(where: { $0.id == "demo-harness-claude" }))
        await client.updateHarnessProfile(
            harnessID: claude.id,
            workspaceID: GlassgateDemoMode.workspaceID,
            profileID: "demo-profile-readonly",
            enabled: true
        )
        XCTAssertEqual(
            client.harnesses.first(where: { $0.id == claude.id })?.effective_binding?.profile_id,
            "demo-profile-readonly"
        )
        await client.revokeHarness(harnessID: claude.id)
        XCTAssertEqual(client.harnesses.first(where: { $0.id == claude.id })?.status, "revoked")

        // Safety ceiling + Emergency Pause & Resume
        await client.updateWorkspaceSafety(workspaceID: GlassgateDemoMode.workspaceID, safetyCeiling: "read_only")
        XCTAssertEqual(client.workspaces.first?.safety_ceiling, "read_only")

        let epochBefore = client.security.securityEpoch
        await client.triggerLockdown()
        XCTAssertTrue(client.security.lockedDown)
        XCTAssertEqual(client.security.securityEpoch, epochBefore + 1)
        XCTAssertEqual(client.workspaces.first?.suspended, true)

        await client.triggerRestore()
        XCTAssertFalse(client.security.lockedDown)
        XCTAssertEqual(client.security.securityEpoch, epochBefore + 2)
        XCTAssertEqual(client.workspaces.first?.suspended, false)

        // Add sample approval + test approval
        let pendingBeforeAdd = client.pendingApprovals.count
        client.addDemoSampleApproval()
        await client.sendTestApproval()
        XCTAssertEqual(client.pendingApprovals.count, pendingBeforeAdd + 2)

        // Reset demo data
        client.resetDemoMode()
        XCTAssertEqual(client.pendingApprovals.count, 3)
        XCTAssertEqual(client.unlinkedFlaggedToolsForReview.count, 1)
        XCTAssertFalse(client.security.lockedDown)

        // Exit demo mode cleanly
        await client.disconnectCurrentDevice()
        XCTAssertFalse(client.isDemoMode)
        XCTAssertFalse(client.isPaired)
        XCTAssertTrue(client.approvals.isEmpty)
        XCTAssertTrue(client.receipts.isEmpty)
        XCTAssertNil(client.firewallOverview)

        // Entering via pairDevice with demo token works when unpaired
        try await client.pairDevice(
            pairingToken: GlassgateDemoMode.pairingCode,
            instanceURL: GlassgateDemoMode.instanceURL,
            workspaceID: GlassgateDemoMode.workspaceID
        )
        XCTAssertTrue(client.isDemoMode)
        client.exitDemoMode()

        // Guard: Real paired sessions must NOT be overwritten by demo mode
        let testProfileID = client.selectedProfileID
        defer {
            client.cryptoStore.deleteSessionToken(profileID: testProfileID)
            UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.profiles.v2")
            UserDefaults.standard.removeObject(forKey: "com.glassgate.companion.selectedProfileID.v2")
        }
        if let idx = client.profiles.firstIndex(where: { $0.id == testProfileID }) {
            client.profiles[idx].userDeviceID = "real-device-1"
            client.profiles[idx].deviceID = "real-device-1"
        }
        try client.cryptoStore.saveSessionToken("real-session-token-for-test", profileID: testProfileID)
        XCTAssertTrue(client.isRealPaired)
        XCTAssertFalse(client.enterDemoMode(source: .pairingLink))
        XCTAssertFalse(client.isDemoMode)
        XCTAssertEqual(client.cryptoStore.loadSessionToken(profileID: testProfileID), "real-session-token-for-test")
    }

    @MainActor
    func testMemorySuggestionDecodingAndInboxBadgeAccounting() async throws {
        let json = """
        {
          "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "vault_id": "44444444-4444-4444-8444-444444444444",
          "vault_name": "Engineering",
          "scope": "memory-bank",
          "category": "memory_bank_doc",
          "classification": "general",
          "trust_status": "proposed",
          "source_origin": "agent",
          "source_ref": "agent:OpenCode",
          "title": "activeContext.md",
          "content": "Working on memory suggestion notifications.",
          "entities": ["OpenCode", "Glassgate"],
          "contains_secret_warning": true,
          "revision": "2",
          "created_at": "2026-12-06T12:00:00Z",
          "updated_at": "2026-12-06T12:00:00Z"
        }
        """.data(using: .utf8)!

        let item = try JSONDecoder().decode(MemorySuggestionItem.self, from: json)
        XCTAssertEqual(item.workspace_name, "Work")
        XCTAssertEqual(item.displayVaultName, "Engineering")
        XCTAssertEqual(item.sourceAgentName, "OpenCode")
        XCTAssertTrue(item.isMemoryBankDoc)
        XCTAssertTrue(item.contains_secret_warning)
        XCTAssertEqual(item.revision, 2)

        let client = GlassgateClient()
        client.enterDemoMode(source: .button)
        let baselineCount = client.pendingApprovalsCount
        client.memorySuggestions = [
            item,
            MemorySuggestionItem(
                id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                trust_status: "confirmed",
                title: "Already saved",
                content: "Should not count as pending."
            )
        ]
        XCTAssertEqual(client.pendingMemorySuggestions.count, 1)
        XCTAssertEqual(client.pendingApprovalsCount, baselineCount + 1)

        await client.confirmMemorySuggestion(item, decision: "confirmed")
        XCTAssertEqual(client.pendingMemorySuggestions.count, 0)
        XCTAssertEqual(client.pendingApprovalsCount, baselineCount)
        XCTAssertEqual(client.statusNotice, "Saved to Memory")
        client.exitDemoMode()
        XCTAssertTrue(client.memorySuggestions.isEmpty)
    }

    func testAppStoreCompliancePrivacyManifestAndInfoPlist() throws {
        let appBundle = Bundle(for: GlassgateClient.self)

        // 1. PrivacyInfo.xcprivacy must be bundled and declare Required Reason APIs + non-tracking telemetry
        let manifestURL = try XCTUnwrap(
            appBundle.url(forResource: "PrivacyInfo", withExtension: "xcprivacy"),
            "PrivacyInfo.xcprivacy must be bundled in Glassgate.app"
        )
        let manifestData = try Data(contentsOf: manifestURL)
        let manifest = try XCTUnwrap(
            PropertyListSerialization.propertyList(from: manifestData, format: nil) as? [String: Any],
            "PrivacyInfo.xcprivacy must be a valid property list dictionary"
        )
        XCTAssertEqual(manifest["NSPrivacyTracking"] as? Bool, false)
        XCTAssertEqual(manifest["NSPrivacyTrackingDomains"] as? [String], [])

        let accessedAPIs = try XCTUnwrap(manifest["NSPrivacyAccessedAPITypes"] as? [[String: Any]])
        let userDefaultsDecl = accessedAPIs.first {
            ($0["NSPrivacyAccessedAPIType"] as? String) == "NSPrivacyAccessedAPICategoryUserDefaults"
        }
        let userDefaultsReasons = try XCTUnwrap(userDefaultsDecl?["NSPrivacyAccessedAPITypeReasons"] as? [String])
        XCTAssertTrue(userDefaultsReasons.contains("CA92.1"))

        let collectedData = try XCTUnwrap(manifest["NSPrivacyCollectedDataTypes"] as? [[String: Any]])
        let productInteraction = collectedData.first {
            ($0["NSPrivacyCollectedDataType"] as? String) == "NSPrivacyCollectedDataTypeProductInteraction"
        }
        XCTAssertEqual(productInteraction?["NSPrivacyCollectedDataTypeLinked"] as? Bool, false)
        XCTAssertEqual(productInteraction?["NSPrivacyCollectedDataTypeTracking"] as? Bool, false)
        XCTAssertEqual(
            productInteraction?["NSPrivacyCollectedDataTypePurposes"] as? [String],
            ["NSPrivacyCollectedDataTypePurposeAnalytics"]
        )

        // 2. Info.plist export compliance, purpose strings, URL scheme, and ATS hardening
        let info = try XCTUnwrap(appBundle.infoDictionary)
        XCTAssertEqual(info["ITSAppUsesNonExemptEncryption"] as? Bool, false)

        let faceIDUsage = try XCTUnwrap(info["NSFaceIDUsageDescription"] as? String)
        XCTAssertFalse(faceIDUsage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        XCTAssertFalse(faceIDUsage.localizedCaseInsensitiveContains("git commit"))

        let cameraUsage = try XCTUnwrap(info["NSCameraUsageDescription"] as? String)
        XCTAssertFalse(cameraUsage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        let localNetworkUsage = try XCTUnwrap(info["NSLocalNetworkUsageDescription"] as? String)
        XCTAssertFalse(localNetworkUsage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        let ats = try XCTUnwrap(info["NSAppTransportSecurity"] as? [String: Any])
        XCTAssertEqual(ats["NSAllowsLocalNetworking"] as? Bool, true)
        XCTAssertNotEqual(ats["NSAllowsArbitraryLoads"] as? Bool, true)

        let urlTypes = try XCTUnwrap(info["CFBundleURLTypes"] as? [[String: Any]])
        let schemes = urlTypes.flatMap { $0["CFBundleURLSchemes"] as? [String] ?? [] }
        XCTAssertTrue(schemes.contains("glassgate"))
    }

    func testTelemetryLocalOptOutPersistence() {
        let telemetry = GlassgateTelemetry.shared
        let original = telemetry.localOptOut
        defer { telemetry.localOptOut = original }

        telemetry.localOptOut = true
        XCTAssertTrue(telemetry.localOptOut)
        telemetry.localOptOut = false
        XCTAssertFalse(telemetry.localOptOut)
    }
}
