import XCTest
import CryptoKit
import Darwin
@testable import GlassgateCore

final class GlassgateCoreTests: XCTestCase {
    func testBigIntSafeApprovalAndReceiptDecoding() throws {
        let approvalJSON = """
        {
          "id": "11111111-1111-4111-8111-111111111111",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "action": "github.issue.create",
          "resource_summary": "Create GitHub issue in org/repo",
          "destination": "github.com/org/repo",
          "key_fingerprint": "SHA256:abcdef",
          "operation_digest": "deadbeef1234",
          "policy_revision": "3",
          "security_epoch": "9",
          "status": "pending",
          "trusted_facts": {
            "repo": "org/repo",
            "branch": "main",
            "messagePreview": "fix: tighten firewall rule"
          },
          "agent_reported_reason": "Issue requested by user",
          "expires_at": "2026-12-05T10:05:00Z"
        }
        """.data(using: .utf8)!

        let item = try JSONDecoder().decode(MacApprovalItem.self, from: approvalJSON)
        XCTAssertEqual(item.policy_revision, 3)
        XCTAssertEqual(item.security_epoch, 9)
        XCTAssertEqual(item.workspace_name, "Work")
        XCTAssertEqual(item.trusted_facts?.branch, "main")
        XCTAssertEqual(item.friendlyTitle, "Create GitHub Issue?")

        let receiptJSON = """
        {
          "id": "88888888-8888-4888-8888-888888888888",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "agent_name": "Claude Desktop",
          "adapter": "github",
          "action": "github.pr.merge",
          "stage": "blocked",
          "plain_summary": "Blocked PR merge in org/repo",
          "policy_revision": "5",
          "created_at": "2026-12-05T10:00:00Z"
        }
        """.data(using: .utf8)!
        let receipt = try JSONDecoder().decode(MacReceiptItem.self, from: receiptJSON)
        XCTAssertEqual(receipt.policy_revision, 5)
        XCTAssertEqual(receipt.stage, "blocked")
    }

    func testWebCockpitURLResolution() {
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(from: "http://localhost:4100", path: "/devices")?.absoluteString,
            "http://localhost:3100/devices"
        )
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(from: "https://glassgate-api.example.com")?.absoluteString,
            "https://glassgate.example.com"
        )
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(from: "https://api.example.com", path: "/approvals")?.absoluteString,
            "https://example.com/approvals"
        )
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(from: "http://192.168.1.25:4100", path: "/devices")?.absoluteString,
            "http://192.168.1.25:3100/devices"
        )
    }

    func testServerReportedWebOriginValidationAndResolution() throws {
        // Server-reported webOrigin takes precedence over heuristic api.* stripping
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(
                from: "https://api.example.com",
                webOrigin: "https://app.example.com/"
            )?.absoluteString,
            "https://app.example.com"
        )
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(
                from: "https://api.example.com",
                webOrigin: "https://app.example.com/ignored/path?foo=1#bar",
                path: "/devices"
            )?.absoluteString,
            "https://app.example.com/devices"
        )
        // Protocol-relative paths must never hijack the destination host
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(
                from: "https://api.example.com",
                webOrigin: "https://app.example.com",
                path: "//evil.example/phish"
            )?.absoluteString,
            "https://app.example.com/evil.example/phish"
        )

        // Loopback HTTP web origins are allowed for local loopback servers (including IPv6)
        XCTAssertEqual(
            GlassgateURLs.normalizeWebOrigin("http://localhost:3000/dashboard", forApiURL: "http://localhost:4000"),
            "http://localhost:3000"
        )
        XCTAssertEqual(
            GlassgateURLs.normalizeWebOrigin("http://127.0.0.1:3100", forApiURL: "http://127.0.0.1:4100"),
            "http://127.0.0.1:3100"
        )
        XCTAssertEqual(
            GlassgateURLs.normalizeWebOrigin("http://[::1]:3000", forApiURL: "http://[::1]:4000"),
            "http://[::1]:3000"
        )

        // Fail closed on unsafe schemes, userinfo, non-loopback HTTP, or HTTP downgrade from HTTPS API
        XCTAssertNil(GlassgateURLs.normalizeWebOrigin("http://app.example.com", forApiURL: "https://api.example.com"))
        XCTAssertNil(GlassgateURLs.normalizeWebOrigin("http://localhost:3000", forApiURL: "https://api.example.com"))
        XCTAssertNil(GlassgateURLs.normalizeWebOrigin("javascript:alert(1)", forApiURL: "https://api.example.com"))
        XCTAssertNil(GlassgateURLs.normalizeWebOrigin("file:///Applications/Glassgate.app", forApiURL: nil))
        XCTAssertNil(GlassgateURLs.normalizeWebOrigin("https://user:pass@app.example.com", forApiURL: "https://api.example.com"))

        // Invalid webOrigin is ignored rather than opened
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(
                from: "https://api.example.com",
                webOrigin: "javascript:alert(1)"
            )?.absoluteString,
            "https://example.com"
        )

        // Environment fallback works when apiURL is nil
        XCTAssertEqual(
            GlassgateURLs.webCockpitURL(
                from: nil,
                webOrigin: nil,
                path: "/devices",
                environment: ["GLASSGATE_WEB_ORIGIN": "https://app.example.com"]
            )?.absoluteString,
            "https://app.example.com/devices"
        )

        // Pairing URI optional `web` parameter is validated
        let pairWithWeb = GlassgateURLs.parsePairingInput(
            raw: "glassgate://pair?url=https%3A%2F%2Fapi.example.com&web=https%3A%2F%2Fapp.example.com&token=gg_pair_abc",
            serverURL: ""
        )
        XCTAssertEqual(pairWithWeb?.webOrigin, "https://app.example.com")

        let pairWithUnsafeWeb = GlassgateURLs.parsePairingInput(
            raw: "glassgate://pair?url=https%3A%2F%2Fapi.example.com&web=http%3A%2F%2Fevil.example&token=gg_pair_abc",
            serverURL: ""
        )
        XCTAssertNil(pairWithUnsafeWeb?.webOrigin)

        // StoredMacConfig remains backwards-compatible with older configs lacking webOrigin
        let legacyJSON = """
        {
          "apiUrl": "https://api.example.com",
          "workspaceId": "ws-1",
          "deviceId": "dev-1"
        }
        """.data(using: .utf8)!
        let decodedLegacy = try JSONDecoder().decode(StoredMacConfig.self, from: legacyJSON)
        XCTAssertNil(decodedLegacy.webOrigin)

        let modern = StoredMacConfig(
            apiUrl: "https://api.example.com",
            webOrigin: "https://app.example.com",
            workspaceId: "ws-1",
            deviceId: "dev-1"
        )
        let roundTripped = try JSONDecoder().decode(StoredMacConfig.self, from: JSONEncoder().encode(modern))
        XCTAssertEqual(roundTripped.webOrigin, "https://app.example.com")

        // Discovery DTOs decode cleanly
        let pub = try JSONDecoder().decode(
            MacPublicServerConfigResp.self,
            from: Data(#"{"webOrigin":"https://app.example.com","signupOpen":false}"#.utf8)
        )
        XCTAssertEqual(pub.webOrigin, "https://app.example.com")

        let cimd = try JSONDecoder().decode(
            MacOAuthClientMetadataResp.self,
            from: Data(#"{"client_id":"https://api.example.com/.well-known/oauth-client.json","client_uri":"https://app.example.com"}"#.utf8)
        )
        XCTAssertEqual(cimd.client_uri, "https://app.example.com")
    }

    func testSelfHostedServerNormalizationAndPairingInput() {
        XCTAssertEqual(
            GlassgateURLs.normalizeServerURL("api.glassgate.example.com/"),
            "https://api.glassgate.example.com"
        )
        XCTAssertEqual(
            GlassgateURLs.normalizeServerURL("localhost:4100/"),
            "http://localhost:4100"
        )

        let rawPair = GlassgateURLs.parsePairingInput(
            raw: "gg_pair_abc123",
            serverURL: "api.glassgate.example.com",
            extraPinsRaw: "sha256/pin1=, pin2="
        )
        XCTAssertEqual(rawPair?.apiURL, "https://api.glassgate.example.com")
        XCTAssertEqual(rawPair?.token, "gg_pair_abc123")
        XCTAssertEqual(rawPair?.isURI, false)
        XCTAssertEqual(rawPair?.tlsSpkiPins, ["sha256/pin1=", "sha256/pin2="])

        let uriPair = GlassgateURLs.parsePairingInput(
            raw: "glassgate://pair?url=https%3A%2F%2Fselfhosted.example.com&token=gg_pair_xyz&pins=sha256%2Fabc%3D",
            serverURL: "",
            extraPinsRaw: ""
        )
        XCTAssertEqual(uriPair?.apiURL, "https://selfhosted.example.com")
        XCTAssertEqual(uriPair?.token, "gg_pair_xyz")
        XCTAssertEqual(uriPair?.isURI, true)
        XCTAssertEqual(uriPair?.tlsSpkiPins, ["sha256/abc="])
        XCTAssertEqual(GlassgateURLs.friendlyHost(from: nil), "Not connected")
        XCTAssertNil(GlassgateURLs.parsePairingInput(raw: "gg_pair_only", serverURL: ""))
    }

    func testExpiryCountdownFormatting() {
        let now = ISO8601DateFormatter().date(from: "2026-12-05T10:00:00Z")!

        let normal = MacDateFormatter.countdown(until: "2026-12-05T10:04:10Z", now: now)
        XCTAssertEqual(normal.text, "4m 10s left")
        XCTAssertFalse(normal.isExpired)
        XCTAssertFalse(normal.isUrgent)

        let urgent = MacDateFormatter.countdown(until: "2026-12-05T10:00:30Z", now: now)
        XCTAssertEqual(urgent.text, "30s left")
        XCTAssertFalse(urgent.isExpired)
        XCTAssertTrue(urgent.isUrgent)

        let expired = MacDateFormatter.countdown(until: "2026-12-05T09:59:58Z", now: now)
        XCTAssertEqual(expired.text, "Expired")
        XCTAssertTrue(expired.isExpired)
        XCTAssertTrue(expired.isUrgent)
    }

    func testSpkiPinningTofuRotationAndStrictLeaf() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-mac-pins-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = MacGlassgatePinStore(fileURL: tmpDir.appendingPathComponent("tls_pins.json"))
        let host = "mac-pin-test-\(UUID().uuidString.lowercased()).example.invalid"
        let profileId = "mac-prof-\(UUID().uuidString.lowercased())"
        defer { store.deleteRecord(profileID: profileId, host: host) }

        let r1 = store.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/macLeaf1=",
            intermediatePin: "sha256/macInter1="
        )
        guard case .success = r1 else { return XCTFail("Expected TOFU pin to succeed") }

        let r2 = store.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/macLeaf2=",
            intermediatePin: "sha256/macInter1="
        )
        guard case .success(let rotated) = r2 else { return XCTFail("Expected intermediate rotation to succeed") }
        XCTAssertEqual(rotated.leafPin, "sha256/macLeaf2=")

        let r3 = store.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/macRogue=",
            intermediatePin: "sha256/macRogueInter="
        )
        guard case .failure = r3 else { return XCTFail("Expected mismatched pin to fail closed") }

        store.setStrictLeafMode(true, profileID: profileId, host: host)
        let r4 = store.evaluatePins(
            profileID: profileId,
            host: host,
            leafPin: "sha256/macLeaf3=",
            intermediatePin: "sha256/macInter1="
        )
        guard case .failure = r4 else { return XCTFail("Expected strict leaf mode to reject rotation") }
    }

    func testPlainApprovalSummaryAndDirectOptOutSigning() async throws {
        let json = """
        {
          "id": "11111111-1111-4111-8111-111111111111",
          "action": "profile.access.request",
          "resource_summary": "Read Linear issues",
          "destination": "linear.app",
          "operation_digest": "deadbeef",
          "policy_revision": 1,
          "security_epoch": 1,
          "status": "pending",
          "trusted_facts": {
            "service": "Linear",
            "accessLevel": "read"
          },
          "expires_at": "2026-12-05T10:05:00Z"
        }
        """.data(using: .utf8)!
        let item = try JSONDecoder().decode(MacApprovalItem.self, from: json)
        let summary = MacPlainLanguageExplainer.approvalSummary(
            for: item,
            appName: "Linear",
            agentName: "Claude",
            useTouchID: false
        )
        XCTAssertEqual(summary.title, "Allow Linear (View Only)")
        XCTAssertEqual(summary.scopeHint, "View Only")
        XCTAssertTrue(summary.plainExplanation.contains("Claude"))

        let store = MacCryptoStore()
        let keyInfo = try store.ensureApprovalKey(requireBiometrics: false)
        XCTAssertTrue(keyInfo.publicKeyPEM.contains("BEGIN PUBLIC KEY"))
        let sigB64 = try await store.signChallenge("glassgate:direct-test", requireBiometrics: false)
        XCTAssertFalse(sigB64.isEmpty)
    }

    func testLegacyNodeJsonTokenMigrationStripsTokenAndSets0600() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-mac-migrate-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let devId = "99999999-9999-4999-8999-\(UUID().uuidString.prefix(12).lowercased())"
        let nodeJson = """
        {
          "apiUrl": "https://api.example.invalid",
          "workspaceId": "20000000-0000-4000-8000-000000000001",
          "deviceId": "\(devId)",
          "sessionToken": "gg_hs_plaintext_secret_test",
          "tlsSpkiPins": ["sha256/abc="]
        }
        """
        let cfgURL = tmpDir.appendingPathComponent("node.json")
        try nodeJson.write(to: cfgURL, atomically: true, encoding: .utf8)

        let store = MacCryptoStore()
        defer { store.deleteSessionToken(deviceId: devId) }
        let res = store.migrateNodeConfigDirectory(tmpDir)
        XCTAssertEqual(res.config?.deviceId, devId)
        XCTAssertEqual(res.config?.tlsSpkiPins, ["sha256/abc="])
        XCTAssertEqual(res.sessionToken, "gg_hs_plaintext_secret_test")

        let rewritten = try String(contentsOf: cfgURL, encoding: .utf8)
        XCTAssertFalse(rewritten.contains("gg_hs_plaintext_secret_test"))

        let attrs = try FileManager.default.attributesOfItem(atPath: cfgURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(perms, 0o600)
    }

    func testTelemetrySanitizationAndOptOutFlags() {
        XCTAssertTrue(MacGlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY": "false"]))
        XCTAssertTrue(MacGlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY_DISABLED": "true"]))
        XCTAssertTrue(MacGlassgateTelemetry.isEnvOptedOut(["GLASSGATE_TELEMETRY_ENABLED": "false"]))
        XCTAssertTrue(MacGlassgateTelemetry.isEnvOptedOut(["DO_NOT_TRACK": "1"]))
        XCTAssertFalse(MacGlassgateTelemetry.isEnvOptedOut([:]))

        let syntheticPat = ["ghp", "12345678901234567890"].joined(separator: "_")
        let sanitized = MacGlassgateTelemetry.sanitizeProperties([
            "decision": "approved",
            "grant_mode": "once",
            "email": "alice@example.com",
            "workspaceName": "Secret Corp",
            "outcome": "https://evil.example/leak",
            "platform": syntheticPat
        ])
        XCTAssertEqual(sanitized["decision"] as? String, "approved")
        XCTAssertEqual(sanitized["grant_mode"] as? String, "once")
        XCTAssertEqual(MacGrantMode(rawValue: "lease_calls_5"), .leaseCalls5)
        XCTAssertEqual(MacGrantMode(rawValue: "trust_connection"), .trustConnection)
        XCTAssertEqual(MacGrantMode.lease15m.label(for: "write"), "Allow · 15 min")
        XCTAssertEqual(MacGrantMode.trustConnection.label(for: "write", appName: "tldraw"), "Always · Trust tldraw")
        XCTAssertEqual(sanitized["$process_person_profile"] as? Bool, false)
        XCTAssertEqual(sanitized["$geoip_disable"] as? Bool, true)
        XCTAssertNil(sanitized["email"])
        XCTAssertNil(sanitized["workspaceName"])
        XCTAssertNil(sanitized["outcome"])
        XCTAssertEqual(sanitized["platform"] as? String, "macos")
    }

    func testSecurityStateCapabilitiesAndSpaceRolesDecode() throws {
        let hosted = try JSONDecoder().decode(
            MacSecurityState.self,
            from: Data(#"{"securityEpoch":"7","lockedDown":false,"reason":null,"instanceLockdownAvailable":false,"instanceRestoreAvailable":true}"#.utf8)
        )
        XCTAssertEqual(hosted.securityEpoch, 7)
        XCTAssertEqual(hosted.instanceLockdownAvailable, false)
        XCTAssertEqual(hosted.instanceRestoreAvailable, true)

        let legacy = try JSONDecoder().decode(MacSecurityState.self, from: Data(#"{"securityEpoch":1,"lockedDown":true}"#.utf8))
        XCTAssertNil(legacy.instanceLockdownAvailable)
        XCTAssertNil(legacy.instanceRestoreAvailable)

        let spaces = try JSONDecoder().decode(
            [MacWorkspaceSummary].self,
            from: Data(#"[{"id":"a","name":"Work","slug":"work","suspended":true,"role":"owner"},{"id":"b","name":"Team","slug":"team","role":"member"},{"id":"c","name":"Old","slug":"old"}]"#.utf8)
        )
        XCTAssertTrue(spaces[0].isOwner)
        XCTAssertEqual(spaces[0].suspended, true)
        XCTAssertFalse(spaces[1].isOwner)
        XCTAssertNil(spaces[1].suspended)
        XCTAssertTrue(spaces[2].isOwner)
    }

    func testSemVerParsingAndPrecedence() {
        let a0 = GlassgateSemVer("v0.1.0-alpha.0")!
        let a1 = GlassgateSemVer("0.1.0-alpha.1")!
        let a10 = GlassgateSemVer("0.1.0-alpha.10")!
        let b0 = GlassgateSemVer("0.1.0-beta.0")!
        let stable = GlassgateSemVer("0.1.0")!
        let patch = GlassgateSemVer("0.1.1")!

        XCTAssertTrue(a0.isPrerelease)
        XCTAssertFalse(stable.isPrerelease)
        XCTAssertTrue(a0 < a1)
        XCTAssertTrue(a1 < a10) // numeric prerelease comparison (2 < 10)
        XCTAssertTrue(a10 < b0)
        XCTAssertTrue(b0 < stable)
        XCTAssertTrue(stable < patch)
        XCTAssertEqual(GlassgateSemVer("0.1.0+build.42"), stable)
        XCTAssertNil(GlassgateSemVer("not-a-version"))
    }

    func testGitHubReleaseSelectorFiltersAndValidatesHosts() {
        let current = GlassgateSemVer("0.1.0-alpha.0")!
        let validZip = GitHubReleaseAssetDTO(
            name: "Glassgate-0.1.0-alpha.2-macos-universal.zip",
            browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/v0.1.0-alpha.2/Glassgate-0.1.0-alpha.2-macos-universal.zip",
            size: 12_345_678
        )
        let validSums = GitHubReleaseAssetDTO(
            name: "SHA256SUMS.txt",
            browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/v0.1.0-alpha.2/SHA256SUMS.txt"
        )
        let draftRelease = GitHubReleaseDTO(
            tag_name: "v0.9.0",
            draft: true,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/v0.9.0",
            assets: [validZip, validSums]
        )
        let nightlyRelease = GitHubReleaseDTO(
            tag_name: "nightly",
            draft: false,
            prerelease: true,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/nightly",
            assets: [validZip, validSums]
        )
        let untrustedAssetRelease = GitHubReleaseDTO(
            tag_name: "v0.5.0",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/v0.5.0",
            assets: [
                GitHubReleaseAssetDTO(
                    name: "Glassgate-0.5.0-macos-universal.zip",
                    browser_download_url: "https://evil.example.invalid/Glassgate.zip",
                    digest: "sha256:" + String(repeating: "a", count: 64)
                )
            ]
        )
        let missingDigestRelease = GitHubReleaseDTO(
            tag_name: "v0.4.0",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/v0.4.0",
            assets: [
                GitHubReleaseAssetDTO(
                    name: "Glassgate-0.4.0-macos-universal.zip",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/v0.4.0/Glassgate.zip"
                )
            ]
        )
        let alphaRelease = GitHubReleaseDTO(
            tag_name: "v0.1.0-alpha.2",
            name: "Glassgate 0.1.0-alpha.2",
            body: "Added automatic updater.",
            draft: false,
            prerelease: true,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/v0.1.0-alpha.2",
            assets: [validZip, validSums]
        )

        let selected = GitHubReleaseSelector.selectLatestUpdate(
            from: [draftRelease, nightlyRelease, untrustedAssetRelease, missingDigestRelease, alphaRelease],
            currentVersion: current,
            includePrereleases: true
        )
        XCTAssertEqual(selected?.tagName, "v0.1.0-alpha.2")
        XCTAssertEqual(selected?.zipAssetName, "Glassgate-0.1.0-alpha.2-macos-universal.zip")

        // Rolling nightly tag must never be offered by the SemVer updater
        let nightlyOnly = GitHubReleaseSelector.selectLatestUpdate(
            from: [nightlyRelease],
            currentVersion: current,
            includePrereleases: true
        )
        XCTAssertNil(nightlyOnly)

        // When prereleases are excluded, alphaRelease is skipped
        let stableOnly = GitHubReleaseSelector.selectLatestUpdate(
            from: [alphaRelease],
            currentVersion: current,
            includePrereleases: false
        )
        XCTAssertNil(stableOnly)
    }

    func testGitHubReleaseSelectorSupportsIndependentMacTagTrackAndSkipsServerOrIosTags() {
        XCTAssertEqual(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "macos-v0.4.0"), GlassgateSemVer("0.4.0"))
        XCTAssertEqual(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "macos-v0.4.1-beta.2"), GlassgateSemVer("0.4.1-beta.2"))
        XCTAssertEqual(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "v0.3.0"), GlassgateSemVer("0.3.0"))
        XCTAssertNil(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "ios-v0.9.0"))
        XCTAssertNil(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "nightly"))
        XCTAssertNil(GitHubReleaseSelector.parseMacReleaseVersion(tagName: "macos-nightly"))

        let current = GlassgateSemVer("0.3.0")!
        let serverOnlyRelease = GitHubReleaseDTO(
            tag_name: "v0.5.0",
            name: "Glassgate v0.5.0",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/v0.5.0",
            assets: []
        )
        let iosRelease = GitHubReleaseDTO(
            tag_name: "ios-v0.9.0",
            name: "Glassgate iOS v0.9.0",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/ios-v0.9.0",
            assets: [
                GitHubReleaseAssetDTO(
                    name: "Glassgate-0.9.0-macos-universal.zip",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/ios-v0.9.0/Glassgate-0.9.0-macos-universal.zip",
                    digest: "sha256:" + String(repeating: "a", count: 64)
                )
            ]
        )
        let macStable = GitHubReleaseDTO(
            tag_name: "macos-v0.3.1",
            name: "Glassgate for Mac v0.3.1",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/macos-v0.3.1",
            assets: [
                GitHubReleaseAssetDTO(
                    name: "Glassgate-0.3.1-macos-universal.zip",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/macos-v0.3.1/Glassgate-0.3.1-macos-universal.zip",
                    size: 9_876_543
                ),
                GitHubReleaseAssetDTO(
                    name: "SHA256SUMS.txt",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/macos-v0.3.1/SHA256SUMS.txt"
                )
            ]
        )
        let macBeta = GitHubReleaseDTO(
            tag_name: "macos-v0.4.0-beta.1",
            name: "Glassgate for Mac v0.4.0-beta.1",
            draft: false,
            prerelease: true,
            html_url: "https://github.com/glassgatehq/glassgate/releases/tag/macos-v0.4.0-beta.1",
            assets: [
                GitHubReleaseAssetDTO(
                    name: "Glassgate-0.4.0-beta.1-macos-universal.zip",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/macos-v0.4.0-beta.1/Glassgate-0.4.0-beta.1-macos-universal.zip",
                    size: 9_999_999
                ),
                GitHubReleaseAssetDTO(
                    name: "SHA256SUMS.txt",
                    browser_download_url: "https://github.com/glassgatehq/glassgate/releases/download/macos-v0.4.0-beta.1/SHA256SUMS.txt"
                )
            ]
        )

        let stableChoice = GitHubReleaseSelector.selectLatestUpdate(
            from: [serverOnlyRelease, iosRelease, macBeta, macStable],
            currentVersion: current,
            includePrereleases: false
        )
        XCTAssertEqual(stableChoice?.tagName, "macos-v0.3.1")
        XCTAssertEqual(stableChoice?.version, GlassgateSemVer("0.3.1"))

        let betaChoice = GitHubReleaseSelector.selectLatestUpdate(
            from: [serverOnlyRelease, iosRelease, macBeta, macStable],
            currentVersion: current,
            includePrereleases: true
        )
        XCTAssertEqual(betaChoice?.tagName, "macos-v0.4.0-beta.1")
        XCTAssertEqual(betaChoice?.version, GlassgateSemVer("0.4.0-beta.1"))
    }

    func testSha256SumsParsingAndFailClosedVerification() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-mac-upd-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let zipURL = tmpDir.appendingPathComponent("Glassgate-0.1.0-macos-universal.zip")
        try Data("synthetic-zip-payload".utf8).write(to: zipURL)
        let expectedHex = try MacUpdateVerification.sha256Hex(ofFileAt: zipURL)

        let sumsText = """
        \(expectedHex.uppercased())  Glassgate-0.1.0-macos-universal.zip
        \(String(repeating: "0", count: 64)) *Glassgate-0.1.0-macos-universal.dmg
        """
        let parsed = MacUpdateVerification.parseSha256Sums(sumsText)
        XCTAssertEqual(parsed["Glassgate-0.1.0-macos-universal.zip"], expectedHex)

        // Matching checksum passes
        let verified = try MacUpdateVerification.verifyZipChecksum(
            zipURL: zipURL,
            fileName: "Glassgate-0.1.0-macos-universal.zip",
            sha256SumsText: sumsText,
            apiDigest: "sha256:\(expectedHex)"
        )
        XCTAssertEqual(verified, expectedHex)

        // Missing digest fails closed
        XCTAssertThrowsError(
            try MacUpdateVerification.verifyZipChecksum(
                zipURL: zipURL,
                fileName: "Glassgate-0.1.0-macos-universal.zip",
                sha256SumsText: nil,
                apiDigest: nil
            )
        )

        // Tampered file fails closed
        try Data("tampered-payload".utf8).write(to: zipURL)
        XCTAssertThrowsError(
            try MacUpdateVerification.verifyZipChecksum(
                zipURL: zipURL,
                fileName: "Glassgate-0.1.0-macos-universal.zip",
                sha256SumsText: sumsText,
                apiDigest: nil
            )
        )
    }

    func testMemorySuggestionDecodingAndMetadataHelpers() throws {
        let json = """
        {
          "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          "workspace_id": "33333333-3333-4333-8333-333333333333",
          "workspace_name": "Work",
          "vault_id": "44444444-4444-4444-8444-444444444444",
          "vault_name": "Engineering",
          "scope": "default",
          "category": "preference",
          "classification": "general",
          "trust_status": "proposed",
          "source_origin": "agent",
          "source_ref": "agent:Claude Desktop",
          "title": "Preferred test runner",
          "content": "Use Vitest for TypeScript packages and SwiftPM for macOS.",
          "entities": ["Vitest", "SwiftPM"],
          "contains_secret_warning": false,
          "revision": "3",
          "created_at": "2026-12-06T12:00:00Z",
          "updated_at": "2026-12-06T12:00:00Z"
        }
        """.data(using: .utf8)!

        let item = try JSONDecoder().decode(MacMemorySuggestionItem.self, from: json)
        XCTAssertEqual(item.workspace_name, "Work")
        XCTAssertEqual(item.displayVaultName, "Engineering")
        XCTAssertEqual(item.sourceAgentName, "Claude Desktop")
        XCTAssertFalse(item.isMemoryBankDoc)
        XCTAssertFalse(item.contains_secret_warning)
        XCTAssertEqual(item.revision, 3)

        let doc = MacMemorySuggestionItem(
            id: "doc-1",
            scope: "memory-bank",
            category: "memory_bank_doc",
            source_ref: nil,
            title: "projectbrief.md",
            content: "# Project Brief"
        )
        XCTAssertTrue(doc.isMemoryBankDoc)
        XCTAssertEqual(doc.sourceAgentName, "AI Agent")
        XCTAssertEqual(doc.displayVaultName, "General")
    }

    func testDetachedRelaunchWaitsForParentPIDExitAndRunsInNewSession() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-relaunch-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Ensure bundle path with spaces is safely passed as positional arg $2
        let markerFile = tmpDir.appendingPathComponent("relaunch marker.txt")
        let publicArgs = MacUpdateVerification.makeRelaunchArguments(
            bundlePath: "/Applications/My Glassgate.app",
            parentPID: 42424
        )
        XCTAssertEqual(publicArgs.count, 5)
        XCTAssertEqual(publicArgs[0], "-c")
        XCTAssertEqual(publicArgs[2], "_")
        XCTAssertEqual(publicArgs[3], "42424")
        XCTAssertEqual(publicArgs[4], "/Applications/My Glassgate.app")
        XCTAssertTrue(publicArgs[1].contains("kill -0 \"$old_pid\""))
        XCTAssertTrue(publicArgs[1].contains("/usr/bin/open -n \"$app_path\""))

        // Spawn a short-lived dummy process representing the old app instance
        let dummy = Process()
        dummy.executableURL = URL(fileURLWithPath: "/bin/sleep")
        dummy.arguments = ["0.25"]
        try dummy.run()
        let dummyPID = dummy.processIdentifier

        let testArgs = MacUpdateVerification.makeRelaunchArguments(
            bundlePath: markerFile.path,
            parentPID: dummyPID,
            launchCommand: "printf 'relaunched' > \"$app_path\""
        )
        let helperPID = try MacUpdateVerification.spawnDetachedProcess(
            executablePath: "/bin/sh",
            arguments: testArgs
        )

        // Detached helper must run in its own session (POSIX_SPAWN_SETSID)
        let parentSID = getsid(0)
        let helperSID = getsid(helperPID)
        XCTAssertGreaterThan(helperPID, 0)
        XCTAssertNotEqual(helperSID, -1)
        XCTAssertNotEqual(helperSID, parentSID)

        // While the dummy "old app" is still alive, relaunch must NOT have fired yet
        usleep(80_000)
        XCTAssertTrue(dummy.isRunning)
        XCTAssertFalse(FileManager.default.fileExists(atPath: markerFile.path))

        // Wait for both dummy and relaunch helper to finish cleanly
        dummy.waitUntilExit()
        var status: Int32 = 0
        waitpid(helperPID, &status, 0)

        XCTAssertTrue(FileManager.default.fileExists(atPath: markerFile.path))
        let content = try String(contentsOf: markerFile, encoding: .utf8)
        XCTAssertEqual(content, "relaunched")
    }
}
