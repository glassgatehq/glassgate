import Foundation
import AppKit
import Combine
import LocalAuthentication
import UserNotifications
import GlassgateCore

public enum MacCompanionSection: String, CaseIterable, Identifiable, Sendable {
    case approvals = "Approvals"
    case activity = "Activity"
    case device = "This Mac"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .approvals: return "checkmark.shield.fill"
        case .activity: return "clock.arrow.circlepath"
        case .device: return "laptopcomputer"
        }
    }
}

private struct MacStatusResponse: Decodable {
    let status: String?
    let ok: Bool?
}

private final class MacDeviceIDBox: @unchecked Sendable {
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

private final class MacDiscoveryRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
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

@MainActor
final class MacCompanionStore: ObservableObject {
    @Published var selectedSection: MacCompanionSection = .approvals

    // Local Pairing State
    @Published var isLinked = false
    @Published var pairedApiURL: String?
    @Published var pairedWebOrigin: String?
    @Published var storedConfig: StoredMacConfig?
    @Published var sseConnected = false
    @Published var hasApiSession = false

    // Cryptographic Approver & TLS Pinning State
    @Published var hasApprovalKeyEnrolled = false
    @Published var approvalKeyFingerprint: String?
    @Published var tlsPinMismatch: MacTlsPinMismatchInfo?
    @Published var currentPinnedTLS: MacPinnedTLSRecord?

    // Control Plane State
    @Published var securityEpoch: Int = 1
    @Published var isPaused = false
    @Published var isInstanceLockedDown = false
    @Published var canPauseInstance = false
    @Published var canRestoreInstance = true
    @Published var activeWorkspaceID: String = ""
    @Published var activeWorkspaceName: String = "Space"
    @Published var workspaces: [MacWorkspaceSummary] = []
    @Published var approvals: [MacApprovalItem] = []
    @Published var memorySuggestions: [MacMemorySuggestionItem] = []
    @Published var receipts: [MacReceiptItem] = []

    // UI Feedback & Busy Tracking
    @Published var busyApprovalIDs: Set<String> = []
    @Published var busyMemoryIDs: Set<String> = []
    @Published var isPairing = false
    @Published var isSendingTestApproval = false
    @Published var serverURLInput = ""
    @Published var tlsPinsInput = ""
    @Published var pairingInput = ""
    @Published var pairingError: String?
    @Published var statusNotice: String?
    @Published var lastError: String?
    @Published var isSessionExpired = false
    @Published var showRelinkSheet = false
    @Published var notificationsAuthorized = false
    @Published var requireTouchID: Bool = (UserDefaults.standard.object(forKey: "com.glassgate.macos.requireTouchID") as? Bool) ?? true
    @Published var activePopupApprovalID: String?

    private static let requireTouchIDKey = "com.glassgate.macos.requireTouchID"
    private var dismissedPopupIDs: Set<String> = []
    var onPopupChange: ((MacApprovalItem?) -> Void)?

    let cryptoStore = MacCryptoStore()
    let pinStore = MacGlassgatePinStore()
    let updater = MacAppUpdater()

    private var sessionToken: String?
    private var sseTask: Task<Void, Never>?
    private var updaterCancellable: AnyCancellable?
    private let deviceIDBox = MacDeviceIDBox("mac-default")
    private var notificationsRequested = false
    private var didDiscoverWebOriginForAPI: String?
    private let discoveryRedirectDelegate = MacDiscoveryRedirectDelegate()

    private nonisolated static func makePinnedDelegate(
        pinStore: MacGlassgatePinStore,
        deviceIDBox: MacDeviceIDBox,
        onMismatchMain: @escaping @MainActor (MacTlsPinMismatchInfo) -> Void
    ) -> GlassgatePinnedSessionDelegate {
        GlassgatePinnedSessionDelegate(
            pinStore: pinStore,
            profileIDProvider: { deviceIDBox.get() },
            onMismatch: { mismatch in
                Task { @MainActor in
                    onMismatchMain(mismatch)
                }
            }
        )
    }

    private lazy var pinnedDelegate: GlassgatePinnedSessionDelegate = {
        Self.makePinnedDelegate(pinStore: pinStore, deviceIDBox: deviceIDBox) { [weak self] mismatch in
            self?.tlsPinMismatch = mismatch
        }
    }()

    private lazy var apiSession: URLSession = {
        MacGlassgateSessionFactory.makeHardenedSession(delegate: pinnedDelegate, requestTimeout: 20, resourceTimeout: 45)
    }()

    private lazy var sseSession: URLSession = {
        MacGlassgateSessionFactory.makeHardenedSession(delegate: pinnedDelegate, requestTimeout: 120, resourceTimeout: 60 * 60 * 24)
    }()

    private lazy var discoverySession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        cfg.timeoutIntervalForRequest = 4
        cfg.timeoutIntervalForResource = 6
        return URLSession(configuration: cfg, delegate: discoveryRedirectDelegate, delegateQueue: nil)
    }()

    init() {
        loadLocalConfig()
        requestNotificationAuthorizationIfBundled()
        if isLinked {
            startLiveStream()
        }
        updaterCancellable = updater.objectWillChange.sink { [weak self] _ in
            self?.objectWillChange.send()
        }
        updater.startAutomaticSchedule()
        MacGlassgateTelemetry.shared.capture("macos_app_launched", properties: [
            "outcome": isLinked ? "paired" : "unpaired"
        ])
        Task {
            await refreshAll()
        }
    }

    var glassgateDir: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".glassgate")
    }

    var friendlyServerHost: String {
        GlassgateURLs.friendlyHost(from: pairedApiURL)
    }

    var friendlyWebCockpitHost: String? {
        guard let origin = pairedWebOrigin, !origin.isEmpty else { return nil }
        return GlassgateURLs.friendlyHost(from: origin)
    }

    var isLoopbackServer: Bool {
        guard let raw = pairedApiURL, let url = URL(string: raw), let host = url.host else { return false }
        return MacGlassgateSPKI.isLoopbackHost(host) && raw.lowercased().hasPrefix("http://")
    }

    var pendingApprovals: [MacApprovalItem] {
        approvals.filter { $0.status == "pending" }
    }

    var pendingApprovalsCount: Int {
        pendingApprovals.count
    }

    var pendingMemorySuggestions: [MacMemorySuggestionItem] {
        memorySuggestions.filter { $0.trust_status == "proposed" }
    }

    var totalPendingInboxCount: Int {
        pendingApprovalsCount + pendingMemorySuggestions.count
    }

    var overallStatusLabel: String {
        if isPaused { return "AI Paused" }
        if !isLinked { return "Not Linked" }
        if sseConnected { return "Connected" }
        if hasApiSession { return "Standby" }
        return "Re-link Required"
    }

    var ownedSpaces: [MacWorkspaceSummary] { workspaces.filter(\.isOwner) }

    var pausedOwnedSpaces: [MacWorkspaceSummary] { ownedSpaces.filter { $0.suspended == true } }

    var activeOwnedSpaces: [MacWorkspaceSummary] { ownedSpaces.filter { $0.suspended != true } }

    var overallStatusDetail: String {
        if isPaused {
            return isInstanceLockedDown ? "All AI access on this server is paused." : "All AI access is paused."
        }
        if !isLinked { return "Link this Mac to approve AI actions with Touch ID." }
        if sseConnected { return "Live stream connected to \(friendlyServerHost)." }
        if hasApiSession { return "Linked to \(friendlyServerHost)." }
        return "Re-link this Mac to reconnect."
    }

    var overallStatusSymbol: String {
        if isPaused { return "pause.circle.fill" }
        if !isLinked { return "link.badge.plus" }
        if sseConnected { return "checkmark.circle.fill" }
        if hasApiSession { return "bolt.horizontal.circle" }
        return "circle.dotted"
    }

    // MARK: - Local Config, Keychain Token Migration & TLS Pinning

    func loadLocalConfig() {
        let migrated = cryptoStore.migrateNodeConfigDirectory(glassgateDir)
        if let cfg = migrated.config {
            storedConfig = cfg
            isLinked = true
            pairedApiURL = cfg.apiUrl
            pairedWebOrigin = GlassgateURLs.normalizeWebOrigin(cfg.webOrigin, forApiURL: cfg.apiUrl)
            deviceIDBox.set(cfg.deviceId)
            if activeWorkspaceID.isEmpty {
                activeWorkspaceID = cfg.workspaceId
            }
            if let wsName = cfg.workspaceName, !wsName.isEmpty, activeWorkspaceName == "Space" {
                activeWorkspaceName = wsName
            }
            if let pins = cfg.tlsSpkiPins, !pins.isEmpty,
               let host = URL(string: cfg.apiUrl)?.host,
               !MacGlassgateSPKI.isLoopbackHost(host) {
                pinStore.seedExplicitPins(pins, profileID: cfg.deviceId, host: host)
            }
            sessionToken = migrated.sessionToken
            hasApiSession = (migrated.sessionToken?.isEmpty == false)
            refreshTlsPinState()
            if let fp = cryptoStore.enrolledApprovalKeyFingerprint(deviceId: cfg.deviceId) {
                approvalKeyFingerprint = fp
                hasApprovalKeyEnrolled = true
            }
        } else {
            storedConfig = nil
            isLinked = false
            pairedApiURL = nil
            pairedWebOrigin = nil
            didDiscoverWebOriginForAPI = nil
            sessionToken = nil
            hasApiSession = false
            currentPinnedTLS = nil
            hasApprovalKeyEnrolled = false
            approvalKeyFingerprint = nil
        }
    }

    func refreshTlsPinState() {
        guard let raw = pairedApiURL,
              let url = URL(string: raw),
              let host = url.host,
              let devId = storedConfig?.deviceId,
              !MacGlassgateSPKI.isLoopbackHost(host) else {
            currentPinnedTLS = nil
            return
        }
        currentPinnedTLS = pinStore.loadRecord(profileID: devId, host: host)
    }

    func setStrictLeafPin(_ strict: Bool) {
        guard let raw = pairedApiURL,
              let host = URL(string: raw)?.host,
              let devId = storedConfig?.deviceId else { return }
        pinStore.setStrictLeafMode(strict, profileID: devId, host: host)
        refreshTlsPinState()
    }

    func setRequireTouchID(_ enabled: Bool) {
        requireTouchID = enabled
        UserDefaults.standard.set(enabled, forKey: Self.requireTouchIDKey)
        if !enabled && hasApiSession {
            Task {
                try? await ensureApprovalKeyEnrolled()
            }
        }
    }

    var activePopupApproval: MacApprovalItem? {
        guard let id = activePopupApprovalID else { return pendingApprovals.first }
        return pendingApprovals.first(where: { $0.id == id }) ?? pendingApprovals.first
    }

    func dismissPopup(for id: String) {
        dismissedPopupIDs.insert(id)
        if activePopupApprovalID == id {
            activePopupApprovalID = nil
        }
        if let next = pendingApprovals.first(where: { !dismissedPopupIDs.contains($0.id) }) {
            activePopupApprovalID = next.id
            onPopupChange?(next)
        } else {
            onPopupChange?(nil)
        }
    }

    func showPopupForPending() {
        guard let first = pendingApprovals.first else {
            onPopupChange?(nil)
            return
        }
        dismissedPopupIDs.remove(first.id)
        activePopupApprovalID = first.id
        onPopupChange?(first)
    }

    private func syncPopupWithApprovals(_ items: [MacApprovalItem]) {
        let pending = items.filter { $0.status == "pending" }
        let pendingIDs = Set(pending.map(\.id))
        dismissedPopupIDs = dismissedPopupIDs.intersection(pendingIDs)

        if let currentID = activePopupApprovalID,
           let current = pending.first(where: { $0.id == currentID }) {
            onPopupChange?(current)
            return
        }

        if let next = pending.first(where: { !dismissedPopupIDs.contains($0.id) }) {
            activePopupApprovalID = next.id
            onPopupChange?(next)
        } else {
            activePopupApprovalID = nil
            onPopupChange?(nil)
        }
    }

    func acceptNewTlsPin(_ mismatch: MacTlsPinMismatchInfo) async {
        guard let devId = storedConfig?.deviceId else { return }
        do {
            _ = try await cryptoStore.signChallenge(
                "trust-tls:\(mismatch.host)",
                requireBiometrics: requireTouchID,
                reason: "Trust new TLS certificate for \(mismatch.host)"
            )
            let rec = MacPinnedTLSRecord(
                host: mismatch.host,
                leafPin: mismatch.receivedLeafPin,
                intermediatePin: mismatch.receivedIntermediatePin,
                explicitPins: [],
                strictLeafMode: currentPinnedTLS?.strictLeafMode ?? false
            )
            pinStore.saveRecord(rec, profileID: devId)
            tlsPinMismatch = nil
            refreshTlsPinState()
            statusNotice = "Updated TLS pin for \(mismatch.host)"
            await refreshRemoteState()
            startLiveStream()
        } catch {
            lastError = describeError(error)
        }
    }

    private func ensureApprovalKeyEnrolled() async throws {
        guard let apiURL = pairedApiURL,
              let token = sessionToken,
              !token.isEmpty,
              let deviceID = storedConfig?.deviceId else {
            return
        }
        let useBiometrics = requireTouchID
        let keyInfo = try cryptoStore.ensureApprovalKey(requireBiometrics: useBiometrics)
        if cryptoStore.enrolledApprovalKeyFingerprint(deviceId: deviceID) == keyInfo.fingerprint {
            approvalKeyFingerprint = keyInfo.fingerprint
            hasApprovalKeyEnrolled = true
            return
        }

        let challenge = "glassgate:approval-key:v1:\(deviceID)"
        let possessionSig = try await cryptoStore.signChallenge(
            challenge,
            requireBiometrics: useBiometrics,
            reason: "Set up Mac approval key"
        )
        struct EnrollKeyResp: Decodable {
            let fingerprint: String
        }
        let caps = useBiometrics
            ? ["biometric_approval", "macos_secure_enclave"]
            : ["device_approval", "macos_companion"]
        let resp: EnrollKeyResp = try await apiRequest(
            baseURL: apiURL,
            path: "/v1/user-devices/\(deviceID)/approval-key",
            method: "POST",
            token: token,
            jsonBody: [
                "publicKeyPem": keyInfo.publicKeyPEM,
                "algorithm": "ecdsa-p256-sha256",
                "possessionSignatureBase64": possessionSig,
                "challenge": challenge,
                "capabilities": caps
            ]
        )
        cryptoStore.markApprovalKeyEnrolled(deviceId: deviceID, fingerprint: resp.fingerprint)
        approvalKeyFingerprint = resp.fingerprint
        hasApprovalKeyEnrolled = true
    }

    // MARK: - Live Updates (SSE), Local Notifications & Remote Sync

    private func requestNotificationAuthorizationIfBundled() {
        guard !notificationsRequested, Bundle.main.bundleIdentifier != nil else { return }
        notificationsRequested = true
        let center = UNUserNotificationCenter.current()
        let approvalCategory = UNNotificationCategory(
            identifier: "APPROVAL_REQUEST",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        let memoryCategory = UNNotificationCategory(
            identifier: "MEMORY_SUGGESTION",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([approvalCategory, memoryCategory])
        Task { [weak self] in
            let granted = (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
            self?.notificationsAuthorized = granted
        }
    }

    private func postLocalApprovalNotificationIfBundled() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = "Glassgate Approval Requested"
        content.body = "Review and authorize a pending AI request with Touch ID."
        content.sound = .default
        content.categoryIdentifier = "APPROVAL_REQUEST"
        let req = UNNotificationRequest(
            identifier: "glassgate.approval.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req)
    }

    private func postLocalMemorySuggestionNotificationIfBundled(count: Int = 1) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = count > 1 ? "Glassgate Memory Suggestions" : "Glassgate Memory Suggestion"
        content.body = count > 1
            ? "Open Glassgate to review \(count) new memory suggestions."
            : "Open Glassgate to review a new memory suggestion."
        content.sound = .default
        content.categoryIdentifier = "MEMORY_SUGGESTION"
        let req = UNNotificationRequest(
            identifier: "glassgate.memory.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req)
    }

    func startLiveStream() {
        sseTask?.cancel()
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        if apiURL.lowercased().hasPrefix("http://"),
           let host = URL(string: apiURL)?.host,
           !MacGlassgateSPKI.isLoopbackHost(host) {
            return
        }
        guard var comps = URLComponents(string: apiURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/v1/events") else {
            return
        }
        comps.queryItems = [
            URLQueryItem(name: "scope", value: "all"),
        ]
        guard let url = comps.url else { return }
        let session = sseSession

        sseTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 120)
                    req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                    req.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
                    req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                    let (bytes, response) = try await session.bytes(for: req)
                    if let http = response as? HTTPURLResponse, http.statusCode == 200 {
                        await MainActor.run { self?.sseConnected = true }
                    }
                    var awaitingMemoryData = false
                    for try await line in bytes.lines {
                        if Task.isCancelled { break }
                        if line.hasPrefix("event:") {
                            if awaitingMemoryData {
                                awaitingMemoryData = false
                                await MainActor.run { self?.postLocalMemorySuggestionNotificationIfBundled(count: 1) }
                                await self?.refreshRemoteState()
                            }
                            let evName = line.dropFirst(6).trimmingCharacters(in: .whitespacesAndNewlines)
                            if evName == "approval.created" {
                                await MainActor.run { self?.postLocalApprovalNotificationIfBundled() }
                                await self?.refreshRemoteState()
                            } else if evName == "memory.suggested" {
                                awaitingMemoryData = true
                            } else {
                                await self?.refreshRemoteState()
                            }
                        } else if awaitingMemoryData && line.hasPrefix("data:") {
                            awaitingMemoryData = false
                            let rawData = line.dropFirst(5).trimmingCharacters(in: .whitespacesAndNewlines)
                            var count = 1
                            if let data = rawData.data(using: .utf8),
                               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                               let n = obj["count"] as? Int, n > 1 {
                                count = n
                            }
                            await MainActor.run { self?.postLocalMemorySuggestionNotificationIfBundled(count: count) }
                            await self?.refreshRemoteState()
                        }
                    }
                    if awaitingMemoryData {
                        await MainActor.run { self?.postLocalMemorySuggestionNotificationIfBundled(count: 1) }
                        await self?.refreshRemoteState()
                    }
                } catch {
                    await MainActor.run { self?.sseConnected = false }
                }
                try? await Task.sleep(nanoseconds: 2_500_000_000)
            }
        }
    }

    func stopLiveStream() {
        sseTask?.cancel()
        sseTask = nil
        sseConnected = false
    }

    func reconnectLiveStream() {
        stopLiveStream()
        startLiveStream()
    }

    func authenticateForSensitiveAction(reason: String) async -> Bool {
        if !requireTouchID { return true }
        do {
            _ = try await cryptoStore.signChallenge(
                "auth:\(UUID().uuidString)",
                requireBiometrics: true,
                reason: reason
            )
            return true
        } catch {
            lastError = describeError(error)
            return false
        }
    }

    func refreshAll() async {
        if storedConfig == nil {
            loadLocalConfig()
        }
        if hasApiSession {
            await refreshRemoteState()
        }
    }

    func refreshRemoteState() async {
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        do {
            let overview: MacAccountOverviewResp = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/account/overview",
                method: "GET",
                token: token
            )
            if let serverWebOrigin = GlassgateURLs.normalizeWebOrigin(overview.webOrigin, forApiURL: apiURL) {
                updatePairedWebOrigin(serverWebOrigin)
                didDiscoverWebOriginForAPI = apiURL
            } else if didDiscoverWebOriginForAPI != apiURL {
                didDiscoverWebOriginForAPI = apiURL
                if let discovered = await discoverWebOrigin(for: apiURL, usePinnedSession: true) {
                    updatePairedWebOrigin(discovered)
                }
            }
            self.securityEpoch = overview.security.securityEpoch
            self.workspaces = overview.workspaces
            applySecurityState(overview.security)

            if let activeWs = overview.activeWorkspaceId,
               let match = overview.workspaces.first(where: { $0.id == activeWs }) {
                self.activeWorkspaceID = match.id
                self.activeWorkspaceName = match.name
            } else if let match = overview.workspaces.first(where: { $0.id == activeWorkspaceID }) {
                self.activeWorkspaceName = match.name
            } else if let first = overview.workspaces.first {
                self.activeWorkspaceID = first.id
                self.activeWorkspaceName = first.name
            }

            async let globalAppsReq: [String: [MacApprovalItem]]? = try? apiRequest(
                baseURL: apiURL,
                path: "/v1/approvals?scope=all",
                method: "GET",
                token: token
            )
            async let globalMemReq: [String: [MacMemorySuggestionItem]]? = try? apiRequest(
                baseURL: apiURL,
                path: "/v1/memory?scope=all&trustStatus=proposed",
                method: "GET",
                token: token
            )
            async let globalLogsReq: [String: [MacReceiptItem]]? = try? apiRequest(
                baseURL: apiURL,
                path: "/v1/activity?scope=all&limit=80",
                method: "GET",
                token: token
            )
            let (gApps, gMem, gLogs) = await (globalAppsReq, globalMemReq, globalLogsReq)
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
            if let logs = gLogs?["receipts"] {
                self.receipts = logs
            } else if let ovLogs = overview.receipts {
                self.receipts = ovLogs
            }
            self.syncPopupWithApprovals(self.approvals)
            self.lastError = nil
            self.isSessionExpired = false
            if let telCfg: MacTelemetryRemoteConfig = try? await apiRequest(
                baseURL: apiURL,
                path: "/v1/telemetry/config",
                method: "GET",
                token: token
            ) {
                MacGlassgateTelemetry.shared.updateRemoteConfig(telCfg)
            }
        } catch let apiErr as NSError where apiErr.code == 404 {
            do {
                async let wsResp: [String: [MacWorkspaceSummary]] = apiRequest(baseURL: apiURL, path: "/v1/workspaces", method: "GET", token: token)
                async let secResp: MacSecurityState = apiRequest(baseURL: apiURL, path: "/v1/security/state", method: "GET", token: token)
                let (wsData, secData) = try await (wsResp, secResp)

                let wsList = wsData["workspaces"] ?? []
                self.workspaces = wsList
                if let match = wsList.first(where: { $0.id == activeWorkspaceID }) {
                    self.activeWorkspaceName = match.name
                } else if let first = wsList.first {
                    self.activeWorkspaceID = first.id
                    self.activeWorkspaceName = first.name
                }
                self.securityEpoch = secData.securityEpoch
                applySecurityState(secData)

                if !activeWorkspaceID.isEmpty {
                    let apps: [String: [MacApprovalItem]] = try await apiRequest(
                        baseURL: apiURL,
                        path: "/v1/approvals?workspaceId=\(activeWorkspaceID)",
                        method: "GET",
                        token: token
                    )
                    let logs: [String: [MacReceiptItem]] = try await apiRequest(
                        baseURL: apiURL,
                        path: "/v1/activity?workspaceId=\(activeWorkspaceID)&limit=80",
                        method: "GET",
                        token: token
                    )
                    let mems: [String: [MacMemorySuggestionItem]]? = try? await apiRequest(
                        baseURL: apiURL,
                        path: "/v1/memory?workspaceId=\(activeWorkspaceID)&trustStatus=proposed",
                        method: "GET",
                        token: token
                    )
                    self.approvals = apps["approvals"] ?? []
                    self.receipts = logs["receipts"] ?? []
                    self.memorySuggestions = (mems?["memories"] ?? []).filter { $0.trust_status == "proposed" }
                }
                self.syncPopupWithApprovals(self.approvals)
                self.lastError = nil
                self.isSessionExpired = false
                if didDiscoverWebOriginForAPI != apiURL {
                    didDiscoverWebOriginForAPI = apiURL
                    if let discovered = await discoverWebOrigin(for: apiURL, usePinnedSession: true) {
                        updatePairedWebOrigin(discovered)
                    }
                }
            } catch {
                self.isSessionExpired = (error as NSError).code == 401
                self.lastError = describeError(error)
            }
        } catch {
            self.isSessionExpired = (error as NSError).code == 401
            self.lastError = describeError(error)
        }
    }

    // MARK: - Active Space Switching

    func switchSpace(to workspace: MacWorkspaceSummary) {
        activeWorkspaceID = workspace.id
        activeWorkspaceName = workspace.name
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        Task {
            struct SwitchResp: Decodable {
                let activeWorkspaceId: String
                let affectedHarnessesCount: Int
            }
            do {
                let resp: SwitchResp = try await apiRequest(
                    baseURL: apiURL,
                    path: "/v1/users/me/active-workspace",
                    method: "POST",
                    token: token,
                    jsonBody: [
                        "workspaceId": workspace.id,
                        "verification": [
                            "method": "explicit_confirm",
                            "acknowledgedContextReset": true
                        ]
                    ]
                )
                statusNotice = resp.affectedHarnessesCount > 0
                    ? "Switched \(resp.affectedHarnessesCount) AI app\(resp.affectedHarnessesCount == 1 ? "" : "s")"
                    : "Active context updated"
                lastError = nil
                await refreshRemoteState()
            } catch {
                lastError = describeError(error)
            }
        }
    }

    // MARK: - Cryptographic Touch ID Approvals & Leases

    func approveWithTouchID(
        _ item: MacApprovalItem,
        grantMode: MacGrantMode = .once,
        grantTarget: String? = nil
    ) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let apiURL = pairedApiURL,
              let token = sessionToken,
              !token.isEmpty,
              let deviceID = storedConfig?.deviceId else {
            lastError = "Mac session unavailable. Re-link this Mac."
            return
        }
        let targetWorkspaceID = item.workspace_id ?? activeWorkspaceID
        guard !targetWorkspaceID.isEmpty else {
            lastError = "Unable to verify this approval request."
            return
        }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            try await ensureApprovalKeyEnrolled()

            var chBody: [String: Any] = [
                "workspaceId": targetWorkspaceID,
                "grantMode": grantMode.rawValue
            ]
            if let grantTarget, !grantTarget.isEmpty {
                chBody["grantTarget"] = grantTarget
            }
            let ch: MacApprovalChallengeResponse = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/approvals/\(item.id)/challenge",
                method: "POST",
                token: token,
                jsonBody: chBody
            )

            let sig = try await cryptoStore.signChallenge(
                ch.canonicalChallenge,
                requireBiometrics: requireTouchID,
                reason: "Approve \(item.resource_summary) in glassgate"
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

            let _: MacStatusResponse = try await apiRequest(
                baseURL: apiURL,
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
                statusNotice = requireTouchID ? "Approved with Touch ID" : "Approved"
            }
            await refreshRemoteState()
            MacGlassgateTelemetry.shared.capture("macos_approval_decided", properties: [
                "decision": "approved",
                "grant_mode": grantMode.rawValue
            ])
        } catch let laErr as MacKeyStoreError {
            if case .biometryFailed(let m) = laErr, m.localizedCaseInsensitiveContains("cancelled") {
                return
            }
            lastError = laErr.localizedDescription
        } catch {
            lastError = describeError(error)
        }
    }

    func recoverExpiredReadLease(_ item: MacApprovalItem, grantMode: MacGrantMode = .lease15m) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let apiURL = pairedApiURL,
              let token = sessionToken,
              !token.isEmpty,
              let deviceID = storedConfig?.deviceId else {
            lastError = "Mac session unavailable."
            return
        }
        let targetWorkspaceID = item.workspace_id ?? activeWorkspaceID
        guard !targetWorkspaceID.isEmpty else { return }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            try await ensureApprovalKeyEnrolled()
            let resolvedMode: MacGrantMode =
                (grantMode == .lease15m || grantMode == .lease1h || grantMode == .agentAlways)
                    ? grantMode
                    : .lease15m
            let ch: MacApprovalChallengeResponse = try await apiRequest(
                baseURL: apiURL,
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
                requireBiometrics: requireTouchID,
                reason: "Allow reads for \(item.resource_summary)"
            )
            struct RecoverResp: Decodable { let recovered: Bool? }
            let _: RecoverResp = try await apiRequest(
                baseURL: apiURL,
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
            await refreshRemoteState()
        } catch {
            lastError = describeError(error)
        }
    }

    func declineApproval(_ item: MacApprovalItem) async {
        guard !busyApprovalIDs.contains(item.id) else { return }
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        let targetWorkspaceID = item.workspace_id ?? activeWorkspaceID
        guard !targetWorkspaceID.isEmpty else { return }

        busyApprovalIDs.insert(item.id)
        defer { busyApprovalIDs.remove(item.id) }

        do {
            var body: [String: Any] = ["workspaceId": targetWorkspaceID]
            if let devID = storedConfig?.deviceId {
                body["deviceId"] = devID
            }
            let _: MacStatusResponse = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/approvals/\(item.id)/deny",
                method: "POST",
                token: token,
                jsonBody: body
            )
            lastError = nil
            statusNotice = "Declined"
            MacGlassgateTelemetry.shared.capture("macos_approval_decided", properties: [
                "decision": "denied"
            ])
            await refreshRemoteState()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - Memory Suggestions

    func confirmMemorySuggestion(_ item: MacMemorySuggestionItem, decision: String) async {
        guard !busyMemoryIDs.contains(item.id) else { return }
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else {
            lastError = "Mac session unavailable. Re-link this Mac."
            return
        }
        let targetWorkspaceID = item.workspace_id ?? activeWorkspaceID
        guard !targetWorkspaceID.isEmpty else {
            lastError = "Missing Space context for this memory suggestion."
            return
        }

        busyMemoryIDs.insert(item.id)
        defer { busyMemoryIDs.remove(item.id) }

        struct ConfirmResp: Decodable {
            let id: String?
            let trustStatus: String?
        }

        do {
            let _: ConfirmResp = try await apiRequest(
                baseURL: apiURL,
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
            await refreshRemoteState()
        } catch {
            lastError = describeError(error)
        }
    }

    func confirmAllMemorySuggestions(workspaceID: String, decision: String = "confirmed") async {
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        struct ConfirmAllResp: Decodable {
            let updatedCount: Int
        }
        do {
            let resp: ConfirmAllResp = try await apiRequest(
                baseURL: apiURL,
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
            await refreshRemoteState()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - Emergency Kill Switch

    /// Instance-wide lockdown exists only on self-hosted servers (instance owner). Everyone else pauses the Spaces they own.
    private func applySecurityState(_ sec: MacSecurityState) {
        isInstanceLockedDown = sec.lockedDown
        canPauseInstance = sec.instanceLockdownAvailable == true
        canRestoreInstance = sec.instanceRestoreAvailable ?? true
        isPaused = sec.lockedDown || (!ownedSpaces.isEmpty && activeOwnedSpaces.isEmpty)
    }

    func triggerLockdown() async {
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        guard canPauseInstance else {
            await pauseOwnedSpaces(apiURL: apiURL, token: token)
            return
        }
        do {
            let sec: MacSecurityState = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/security/lockdown",
                method: "POST",
                token: token,
                jsonBody: ["reason": "Paused from glassgate Mac"]
            )
            self.securityEpoch = sec.securityEpoch
            self.isInstanceLockedDown = sec.lockedDown
            self.isPaused = sec.lockedDown
            self.lastError = nil
            self.statusNotice = "All AI access paused"
            MacGlassgateTelemetry.shared.capture("macos_lockdown_toggled", properties: [
                "locked_down": true
            ])
            await refreshRemoteState()
        } catch {
            self.lastError = describeError(error)
        }
    }

    private func pauseOwnedSpaces(apiURL: String, token: String) async {
        let targets = activeOwnedSpaces
        guard !targets.isEmpty else {
            lastError = ownedSpaces.isEmpty ? "Only owners can pause AI access." : nil
            return
        }
        var failed: [String] = []
        for ws in targets {
            do {
                let _: MacSecurityState = try await apiRequest(
                    baseURL: apiURL,
                    path: "/v1/workspaces/\(ws.id)/lockdown",
                    method: "POST",
                    token: token,
                    jsonBody: ["reason": "Paused from glassgate Mac"]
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
        MacGlassgateTelemetry.shared.capture("macos_lockdown_toggled", properties: [
            "locked_down": true,
            "scope": "workspace"
        ])
        await refreshRemoteState()
    }

    func triggerRestore() async {
        guard let apiURL = pairedApiURL,
              let token = sessionToken,
              !token.isEmpty,
              let deviceID = storedConfig?.deviceId else { return }
        do {
            try await ensureApprovalKeyEnrolled()
            let state: MacSecurityState = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/security/state",
                method: "GET",
                token: token
            )
            let instanceId = state.instanceId ?? "glassgate-local-alpha"
            guard state.lockedDown else {
                try await resumeOwnedSpaces(apiURL: apiURL, token: token, deviceID: deviceID, instanceId: instanceId, epoch: state.securityEpoch)
                return
            }
            guard state.instanceRestoreAvailable ?? true else {
                lastError = "Only the instance owner can lift an instance-wide lockdown."
                return
            }
            let challenge = "glassgate:restore:\(instanceId):\(state.securityEpoch)"
            let sig = try await cryptoStore.signChallenge(
                challenge,
                requireBiometrics: requireTouchID,
                reason: "Resume AI access in glassgate"
            )
            let sec: MacSecurityState = try await apiRequest(
                baseURL: apiURL,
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
            self.securityEpoch = sec.securityEpoch
            self.isInstanceLockedDown = sec.lockedDown
            self.isPaused = sec.lockedDown
            self.lastError = nil
            self.statusNotice = "AI access resumed"
            MacGlassgateTelemetry.shared.capture("macos_lockdown_toggled", properties: [
                "locked_down": false
            ])
            await refreshRemoteState()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Resuming a paused Space needs a signed device proof; one signature covers every paused Space the user owns.
    private func resumeOwnedSpaces(apiURL: String, token: String, deviceID: String, instanceId: String, epoch: Int) async throws {
        let spaces = pausedOwnedSpaces
        guard !spaces.isEmpty else { return }
        let challenge = spaces.count == 1
            ? "glassgate:workspace-restore:\(instanceId):\(spaces[0].id):\(epoch)"
            : "glassgate:restore:\(instanceId):\(epoch)"
        let sig = try await cryptoStore.signChallenge(
            challenge,
            requireBiometrics: requireTouchID,
            reason: "Resume AI access in glassgate"
        )
        var failed: [String] = []
        for ws in spaces {
            do {
                let _: MacSecurityState = try await apiRequest(
                    baseURL: apiURL,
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
        } else {
            lastError = "Could not resume: \(failed.joined(separator: ", "))"
        }
        MacGlassgateTelemetry.shared.capture("macos_lockdown_toggled", properties: [
            "locked_down": false,
            "scope": "workspace"
        ])
        await refreshRemoteState()
    }

    func sendTestApproval() async {
        guard let apiURL = pairedApiURL, let token = sessionToken, !token.isEmpty else { return }
        let wsID = !activeWorkspaceID.isEmpty ? activeWorkspaceID : (workspaces.first?.id ?? "")
        guard !wsID.isEmpty else { return }
        isSendingTestApproval = true
        defer { isSendingTestApproval = false }
        struct TestAppResp: Decodable { let approvalId: String }
        do {
            let _: TestAppResp = try await apiRequest(
                baseURL: apiURL,
                path: "/v1/approvals/test",
                method: "POST",
                token: token,
                jsonBody: ["workspaceId": wsID]
            )
            lastError = nil
            statusNotice = "Test approval created"
            selectedSection = .approvals
            await refreshRemoteState()
        } catch {
            lastError = describeError(error)
        }
    }

    // MARK: - Pairing & Disconnect

    func applyPastedPairingInput(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("glassgate://"),
              let url = URL(string: trimmed),
              let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return
        }
        if let qURL = comps.queryItems?.first(where: { $0.name == "url" })?.value, !qURL.isEmpty {
            serverURLInput = qURL
        }
        if let qPins = comps.queryItems?.first(where: { $0.name == "pins" })?.value, !qPins.isEmpty {
            tlsPinsInput = qPins
        }
    }

    func linkWithInput(_ raw: String, serverURL: String? = nil, tlsPins: String? = nil) async {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isPairing else { return }

        let fallbackServer = (serverURL ?? serverURLInput).trimmingCharacters(in: .whitespacesAndNewlines)
        let candidateServer = fallbackServer.isEmpty ? (pairedApiURL ?? "") : fallbackServer
        let candidatePins = (tlsPins ?? tlsPinsInput).trimmingCharacters(in: .whitespacesAndNewlines)

        guard let resolved = GlassgateURLs.parsePairingInput(
            raw: trimmed,
            serverURL: candidateServer,
            extraPinsRaw: candidatePins
        ) else {
            pairingError = "Enter your Server URL and pairing link or code."
            return
        }

        if let parsed = URL(string: resolved.apiURL),
           parsed.scheme?.lowercased() == "http",
           !MacGlassgateSPKI.isLoopbackHost(parsed.host) {
            pairingError = "HTTPS is required for non-local self-hosted servers."
            return
        }

        serverURLInput = ""
        tlsPinsInput = ""

        isPairing = true
        pairingError = nil
        defer { isPairing = false }

        do {
            let enrollProfileID = "enroll-\(UUID().uuidString.lowercased())"
            deviceIDBox.set(enrollProfileID)
            if !resolved.tlsSpkiPins.isEmpty,
               let host = URL(string: resolved.apiURL)?.host,
               !MacGlassgateSPKI.isLoopbackHost(host) {
                pinStore.seedExplicitPins(resolved.tlsSpkiPins, profileID: enrollProfileID, host: host)
            }

            let useBiometrics = requireTouchID
            let keyInfo = try cryptoStore.ensureApprovalKey(requireBiometrics: useBiometrics)
            let possessionSig = try await cryptoStore.signChallenge(
                resolved.token,
                requireBiometrics: useBiometrics,
                reason: "Pair this Mac with glassgate"
            )
            let caps = useBiometrics
                ? ["biometric_approval", "macos_secure_enclave"]
                : ["device_approval", "macos_companion"]

            struct EnrollDeviceResp: Decodable {
                let deviceId: String
                let userDeviceId: String?
                let workspaceId: String?
                let workspaceName: String?
                let webOrigin: String?
                let fingerprint: String?
                let sessionToken: String
            }

            let resp: EnrollDeviceResp = try await apiRequest(
                baseURL: resolved.apiURL,
                path: "/v1/devices/enroll",
                method: "POST",
                token: nil,
                jsonBody: [
                    "pairingToken": resolved.token,
                    "publicKeyPem": keyInfo.publicKeyPEM,
                    "algorithm": "ecdsa-p256-sha256",
                    "purpose": "approval",
                    "possessionSignatureBase64": possessionSig,
                    "capabilities": caps
                ]
            )

            let effectiveDeviceID = resp.userDeviceId ?? resp.deviceId
            let fp = resp.fingerprint ?? keyInfo.fingerprint
            try cryptoStore.saveSessionToken(resp.sessionToken, deviceId: effectiveDeviceID)
            cryptoStore.markApprovalKeyEnrolled(deviceId: effectiveDeviceID, fingerprint: fp)

            let resolvedWebOrigin = GlassgateURLs.normalizeWebOrigin(
                resp.webOrigin ?? resolved.webOrigin,
                forApiURL: resolved.apiURL
            )
            let cfg = StoredMacConfig(
                apiUrl: resolved.apiURL,
                webOrigin: resolvedWebOrigin,
                workspaceId: resp.workspaceId ?? "",
                workspaceName: resp.workspaceName,
                deviceId: effectiveDeviceID,
                keyPath: nil,
                fingerprint: fp,
                sessionToken: nil,
                tlsSpkiPins: resolved.tlsSpkiPins.isEmpty ? nil : resolved.tlsSpkiPins
            )
            try cryptoStore.saveMacConfig(cfg, to: glassgateDir)

            if let host = URL(string: resolved.apiURL)?.host,
               !MacGlassgateSPKI.isLoopbackHost(host),
               let record = pinStore.loadRecord(profileID: enrollProfileID, host: host) {
                pinStore.saveRecord(record, profileID: effectiveDeviceID)
                pinStore.deleteRecord(profileID: enrollProfileID, host: host)
            }

            pairingInput = ""
            pairingError = nil
            showRelinkSheet = false
            didDiscoverWebOriginForAPI = nil
            statusNotice = "Linked to \(GlassgateURLs.friendlyHost(from: resolved.apiURL))"
            stopLiveStream()
            loadLocalConfig()
            startLiveStream()
            await refreshAll()
            MacGlassgateTelemetry.shared.capture("macos_pairing_completed", properties: [
                "outcome": "succeeded",
                "tls_pinned": !resolved.tlsSpkiPins.isEmpty
            ])
        } catch {
            pairingError = describeError(error)
        }
    }

    func disconnectMac() async {
        let cfg = storedConfig
        let token = sessionToken
        if let apiURL = cfg?.apiUrl, let token, !token.isEmpty, let deviceID = cfg?.deviceId {
            do {
                let _: MacStatusResponse = try await apiRequest(
                    baseURL: apiURL,
                    path: "/v1/user-devices/\(deviceID)/revoke",
                    method: "POST",
                    token: token,
                    jsonBody: [:]
                )
            } catch {
                if let wsID = cfg?.workspaceId, !wsID.isEmpty {
                    let _: MacStatusResponse? = try? await apiRequest(
                        baseURL: apiURL,
                        path: "/v1/devices/\(deviceID)/revoke",
                        method: "POST",
                        token: token,
                        jsonBody: ["workspaceId": wsID]
                    )
                }
            }
            cryptoStore.deleteSessionToken(deviceId: deviceID)
        }

        stopLiveStream()

        let fm = FileManager.default
        try? fm.removeItem(at: glassgateDir.appendingPathComponent("macos.json"))
        try? fm.removeItem(at: glassgateDir.appendingPathComponent("node.json"))
        try? fm.removeItem(at: glassgateDir.appendingPathComponent("node_key.pem"))
        try? fm.removeItem(at: glassgateDir.appendingPathComponent("node.sock"))

        storedConfig = nil
        isLinked = false
        pairedApiURL = nil
        pairedWebOrigin = nil
        didDiscoverWebOriginForAPI = nil
        sessionToken = nil
        hasApiSession = false
        hasApprovalKeyEnrolled = false
        approvalKeyFingerprint = nil
        currentPinnedTLS = nil
        workspaces = []
        approvals = []
        memorySuggestions = []
        receipts = []
        activeWorkspaceID = ""
        activeWorkspaceName = "Space"
        isPaused = false
        isInstanceLockedDown = false
        canPauseInstance = false
        canRestoreInstance = true
        serverURLInput = ""
        tlsPinsInput = ""
        pairingInput = ""
        statusNotice = nil
        lastError = nil
        isSessionExpired = false
    }

    private func updatePairedWebOrigin(_ raw: String?) {
        guard let normalized = GlassgateURLs.normalizeWebOrigin(raw, forApiURL: pairedApiURL) else { return }
        if pairedWebOrigin != normalized {
            pairedWebOrigin = normalized
        }
        if var cfg = storedConfig, cfg.webOrigin != normalized {
            cfg.webOrigin = normalized
            storedConfig = cfg
            try? cryptoStore.saveMacConfig(cfg, to: glassgateDir)
        }
    }

    /// Queries the API server for its canonical Web Cockpit origin (`GLASSGATE_WEB_ORIGIN`):
    /// 1) `GET /v1/auth/public-config` (`webOrigin`, supported on all updated servers including local dev)
    /// 2) `GET /.well-known/oauth-client.json` (`client_uri`, already supported on deployed HTTPS servers)
    private func discoverWebOrigin(for rawApiURL: String, usePinnedSession: Bool) async -> String? {
        let base = GlassgateURLs.normalizeServerURL(rawApiURL)
        guard !base.isEmpty, let parsed = URL(string: base) else { return nil }
        if parsed.scheme?.lowercased() == "http", !MacGlassgateSPKI.isLoopbackHost(parsed.host) {
            return nil
        }
        let session = usePinnedSession ? apiSession : discoverySession

        if let pubURL = URL(string: base + "/v1/auth/public-config") {
            var req = URLRequest(url: pubURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4)
            req.httpMethod = "GET"
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse,
               (200..<300).contains(http.statusCode),
               let decoded = try? JSONDecoder().decode(MacPublicServerConfigResp.self, from: data),
               let origin = GlassgateURLs.normalizeWebOrigin(decoded.webOrigin, forApiURL: base) {
                return origin
            }
        }

        if let cimdURL = URL(string: base + "/.well-known/oauth-client.json") {
            var req = URLRequest(url: cimdURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4)
            req.httpMethod = "GET"
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse,
               (200..<300).contains(http.statusCode),
               let decoded = try? JSONDecoder().decode(MacOAuthClientMetadataResp.self, from: data),
               let origin = GlassgateURLs.normalizeWebOrigin(decoded.client_uri, forApiURL: base) {
                return origin
            }
        }

        return nil
    }

    func openWebCockpit(path: String = "", customApiURL: String? = nil) {
        let candidate = customApiURL?.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetAPI = (candidate?.isEmpty == false ? candidate : nil)
            ?? pairedApiURL
            ?? (serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : serverURLInput)

        guard let targetAPI, !targetAPI.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            if let url = GlassgateURLs.webCockpitURL(from: nil, webOrigin: nil, path: path) {
                NSWorkspace.shared.open(url)
            }
            return
        }

        let normalizedTarget = GlassgateURLs.normalizeServerURL(targetAPI)
        let normalizedPaired = pairedApiURL.map(GlassgateURLs.normalizeServerURL)
        let isPairedTarget = (normalizedPaired != nil && normalizedTarget.lowercased() == normalizedPaired?.lowercased())

        if isPairedTarget, let knownOrigin = pairedWebOrigin,
           let url = GlassgateURLs.webCockpitURL(from: normalizedTarget, webOrigin: knownOrigin, path: path) {
            NSWorkspace.shared.open(url)
            return
        }

        Task { [weak self] in
            guard let self else { return }
            let discovered = await self.discoverWebOrigin(for: normalizedTarget, usePinnedSession: isPairedTarget)
            if isPairedTarget, let discovered {
                self.updatePairedWebOrigin(discovered)
                self.didDiscoverWebOriginForAPI = self.pairedApiURL
            }
            if let url = GlassgateURLs.webCockpitURL(from: normalizedTarget, webOrigin: discovered, path: path) {
                NSWorkspace.shared.open(url)
            }
        }
    }

    func copyFingerprintToPasteboard() {
        guard let fp = storedConfig?.fingerprint, !fp.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(fp, forType: .string)
        statusNotice = "Fingerprint copied"
    }

    // MARK: - Helpers

    private func describeError(_ error: Error) -> String {
        if let dec = error as? DecodingError {
            switch dec {
            case .typeMismatch(_, let ctx),
                 .valueNotFound(_, let ctx),
                 .keyNotFound(_, let ctx),
                 .dataCorrupted(let ctx):
                let path = ctx.codingPath.map(\.stringValue).joined(separator: ".")
                return path.isEmpty
                    ? "Response format error: \(ctx.debugDescription)"
                    : "Response format error at \(path): \(ctx.debugDescription)"
            @unknown default:
                return error.localizedDescription
            }
        }
        return error.localizedDescription
    }

    private func apiRequest<T: Decodable>(
        baseURL: String,
        path: String,
        method: String,
        token: String?,
        jsonBody: [String: Any]? = nil
    ) async throws -> T {
        guard let url = URL(string: baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path) else {
            throw URLError(.badURL)
        }
        if url.scheme?.lowercased() == "http", !MacGlassgateSPKI.isLoopbackHost(url.host) {
            throw NSError(
                domain: "GlassgateTLS",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "HTTPS is required for non-local servers."]
            )
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if let token, !token.isEmpty {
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
                    userInfo: [NSLocalizedDescriptionKey: "Mac session expired or revoked. Re-link this Mac to reconnect."]
                )
            }
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let message = obj["message"] as? String, !message.isEmpty {
                throw NSError(domain: "GlassgateAPI", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: message])
            }
            let msg = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            throw NSError(domain: "GlassgateAPI", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
