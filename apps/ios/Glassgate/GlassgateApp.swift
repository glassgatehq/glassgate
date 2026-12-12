import OSLog
import SwiftUI
import UIKit
import UserNotifications

@MainActor
final class GlassgateAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    weak var client: GlassgateClient?
    private var pendingDeviceToken: Data?
    private var pendingError: Error?

    func attach(client: GlassgateClient) {
        self.client = client
        if let token = pendingDeviceToken {
            pendingDeviceToken = nil
            client.handleDeviceToken(token)
        }
        if let err = pendingError {
            pendingError = nil
            client.handlePushRegistrationError(err)
        }
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    nonisolated func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let client = self.client {
                client.handleDeviceToken(deviceToken)
            } else {
                self.pendingDeviceToken = deviceToken
            }
        }
    }

    nonisolated func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let client = self.client {
                client.handlePushRegistrationError(error)
            } else {
                self.pendingError = error
            }
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor [weak self] in
            await self?.client?.refreshAll()
        }
        completionHandler([.banner, .sound, .list])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor [weak self] in
            self?.client?.handleNotificationTap()
        }
        completionHandler()
    }
}

@main
struct GlassgateApp: App {
    @UIApplicationDelegateAdaptor(GlassgateAppDelegate.self) private var appDelegate
    @StateObject private var client = GlassgateClient()

    var body: some Scene {
        WindowGroup {
            ContentView(client: client, appDelegate: appDelegate)
                .tint(.accentColor)
                .onOpenURL { url in
                    guard url.scheme?.lowercased() == "glassgate" else { return }
                    if GlassgateDemoMode.isDemoPairingInput(url.absoluteString) {
                        client.enterDemoMode(source: .pairingLink)
                        return
                    }
                    if url.host?.lowercased() == "pair",
                       let payload = PairingPayload.parse(
                        url.absoluteString,
                        defaultBaseURL: client.activeProfile.baseURL,
                        defaultWorkspaceID: client.activeProfile.workspaceID
                       ) {
                        if payload.isDemo {
                            client.enterDemoMode(source: .pairingLink)
                            return
                        }
                        Task {
                            do {
                                try await client.pairDevice(
                                    pairingToken: payload.pairingToken,
                                    instanceURL: payload.instanceURL,
                                    workspaceID: payload.workspaceID,
                                    tlsSpkiPins: payload.tlsSpkiPins
                                )
                            } catch {
                                client.lastError = error.localizedDescription
                                client.hapticWarningCount += 1
                            }
                        }
                    } else {
                        Task { await client.refreshAll() }
                    }
                }
        }
    }
}

struct ContentView: View {
    @ObservedObject var client: GlassgateClient
    let appDelegate: GlassgateAppDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedTab = 0
    @State private var showPairingSheet = false

    var body: some View {
        ZStack {
            Group {
                if !client.isPaired {
                    ConnectDeviceView(client: client)
                } else {
                    pairedTabView
                }
            }
            .blur(radius: scenePhase != .active ? 18 : 0)

            if scenePhase != .active {
                ZStack {
                    Color(.systemBackground).opacity(0.85)
                        .ignoresSafeArea()
                    VStack(spacing: 12) {
                        BrandMarkView(size: 44)
                        Text("glassgate")
                            .font(.title3.monospaced().bold())
                    }
                }
                .transition(.opacity)
            }
        }
        .tlsPinMismatchAlert(client: client)
        .sensoryFeedback(.success, trigger: client.hapticSuccessCount)
        .sensoryFeedback(.warning, trigger: client.hapticWarningCount)
        .onChange(of: client.openApprovalsSignal) { _, _ in
            selectedTab = 0
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .active:
                if client.isPaired {
                    Task {
                        await client.refreshAll()
                        client.ensureLiveStreamRunning(forceReconnect: !client.sseConnected)
                    }
                }
            case .background:
                client.stopLiveStream()
            default:
                break
            }
        }
        .task {
            appDelegate.attach(client: client)
            GlassgateTelemetry.shared.capture("ios_app_launched", properties: [
                "outcome": client.isDemoMode ? "demo" : (client.isRealPaired ? "paired" : "unpaired")
            ])
            await client.requestPushNotifications()
            if client.isPaired {
                await client.refreshAll()
                client.ensureLiveStreamRunning()
            }
        }
    }

    @ViewBuilder
    private var pairedTabView: some View {
        TabView(selection: $selectedTab) {
            ApprovalsInboxView(client: client) {
                showPairingSheet = true
            }
            .tabItem { Label("Approvals", systemImage: "checkmark.shield.fill") }
            .badge(client.pendingApprovalsCount)
            .tag(0)

            FirewallView(client: client)
                .tabItem { Label("Safety", systemImage: "shield.lefthalf.filled") }
                .badge(client.firewallOverview?.coverage.flaggedToolsCount ?? 0)
                .tag(1)

            LogsView(client: client)
                .tabItem { Label("Activity", systemImage: "clock.arrow.circlepath") }
                .tag(2)

            DeviceView(client: client, showPairingSheet: $showPairingSheet)
                .tabItem { Label("Device", systemImage: "iphone") }
                .tag(3)
        }
        .sheet(isPresented: $showPairingSheet) {
            PairingSheet(client: client)
        }
    }
}

// MARK: - Unpaired Onboarding (Connect Device)

struct ConnectDeviceView: View {
    @ObservedObject var client: GlassgateClient

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 12) {
                        BrandMarkView(size: 52)
                            .padding(18)
                            .background(Color.accentColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 24, style: .continuous))

                        BrandWordmarkView(font: .largeTitle.monospaced().bold())

                        Text("Scan the QR code in your Glassgate web cockpit to approve AI actions with Face ID.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 12)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 22)
                    .listRowBackground(Color.clear)
                }

                PairingFormSections(client: client)

                Section {
                    Button {
                        client.enterDemoMode(source: .button)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "play.circle.fill")
                            Text("Try Demo Mode")
                        }
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                    }
                    .secondaryActionButtonStyle()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                } footer: {
                    Text("Explore sample approvals, Safety Shield, and activity locally without connecting a server.")
                }

                if let err = client.lastError {
                    Section {
                        Label {
                            Text(err)
                                .font(.subheadline)
                                .foregroundStyle(.red)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .toolbar(.hidden, for: .navigationBar)
        }
    }
}

// MARK: - Pairing Sheet (Re-pair)

struct PairingSheet: View {
    @ObservedObject var client: GlassgateClient
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                PairingFormSections(client: client) {
                    dismiss()
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(client.isDemoMode ? "Pair Real Server" : "Pair iPhone")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .tlsPinMismatchAlert(client: client)
        }
    }
}

private extension View {
    func tlsPinMismatchAlert(client: GlassgateClient) -> some View {
        self.alert("TLS Certificate Changed", isPresented: Binding(
            get: { client.tlsPinMismatch != nil },
            set: { if !$0 { client.tlsPinMismatch = nil } }
        )) {
            if let mismatch = client.tlsPinMismatch {
                Button("Trust New Certificate (Face ID)") {
                    Task { await client.acceptNewTlsPin(mismatch) }
                }
                Button("Keep Blocked", role: .cancel) {
                    client.tlsPinMismatch = nil
                }
            }
        } message: {
            if let mismatch = client.tlsPinMismatch {
                Text("The TLS certificate for \(mismatch.host) changed (for example after a certificate renewal).\n\nExpected: \(mismatch.expectedPins.first ?? "none")\nReceived: \(mismatch.receivedLeafPin)")
            }
        }
    }
}

private struct PairingFormSections: View {
    private static let logger = Logger(subsystem: "com.glassgate.companion", category: "pairing")
    @ObservedObject var client: GlassgateClient
    var onPaired: (() -> Void)? = nil

    @State private var instanceURL = ""
    @State private var pairingInput = ""
    @State private var errorMsg: String?
    @State private var connectionCheckResult: String?
    @State private var isCheckingConnection = false
    @State private var showScanner = false
    @State private var showManual = false
    @State private var isPairing = false

    private var defaultFallbackURL: String {
        let base = client.activeProfile.baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !client.isRealPaired && base == "http://localhost:4100" {
            return ""
        }
        return base
    }

    var body: some View {
        Section {
            Button {
                showScanner = true
            } label: {
                HStack(spacing: 8) {
                    if isPairing {
                        ProgressView()
                            .controlSize(.small)
                        Text("Connecting…")
                    } else {
                        Image(systemName: "qrcode.viewfinder")
                        Text("Scan QR Code")
                    }
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .primaryActionButtonStyle()
            .disabled(isPairing)
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        }

        if let mismatch = client.tlsPinMismatch {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Label("TLS Certificate Changed for \(mismatch.host)", systemImage: "lock.trianglebadge.exclamationmark.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text("If your server or proxy recently renewed its TLS certificate, confirm with Face ID to trust it and continue.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button {
                        Task {
                            isPairing = true
                            defer { isPairing = false }
                            await client.acceptNewTlsPin(mismatch)
                            if client.isRealPaired {
                                onPaired?()
                            }
                        }
                    } label: {
                        Label("Trust New Certificate (Face ID)", systemImage: "faceid")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .primaryActionButtonStyle()
                    .disabled(isPairing)
                }
                .padding(.vertical, 4)
            }
        }

        Section {
            DisclosureGroup("Enter Link or Code Manually", isExpanded: $showManual) {
                TextField("Server URL", text: $instanceURL, prompt: Text("https://api.example.com"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .textContentType(.URL)

                TextField("Pairing link or code", text: $pairingInput, prompt: Text("glassgate://pair?… or gg_pair_…"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit {
                        if !pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            handlePayload(pairingInput)
                        }
                    }

                if let errorMsg {
                    Text(errorMsg)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }

                if let check = connectionCheckResult {
                    Text(check)
                        .font(.footnote)
                        .foregroundStyle(
                            check.hasPrefix("Connected")
                                ? Color.green
                                : (check.hasPrefix("Demo") ? Color.accentColor : Color.orange)
                        )
                }

                Button {
                    let target = instanceURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? "https://api.example.com"
                        : instanceURL
                    isCheckingConnection = true
                    connectionCheckResult = nil
                    Task {
                        connectionCheckResult = await client.checkServerConnection(baseURL: target)
                        isCheckingConnection = false
                    }
                } label: {
                    HStack(spacing: 8) {
                        if isCheckingConnection {
                            ProgressView().controlSize(.small)
                            Text("Checking Server…")
                        } else {
                            Label("Test Server Connection", systemImage: "network")
                        }
                    }
                    .font(.subheadline.weight(.medium))
                    .frame(maxWidth: .infinity)
                }
                .secondaryActionButtonStyle()
                .disabled(isCheckingConnection || instanceURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button {
                    handlePayload(pairingInput)
                } label: {
                    HStack(spacing: 8) {
                        if isPairing {
                            ProgressView()
                                .controlSize(.small)
                            Text("Connecting…")
                        } else {
                            Text("Connect iPhone")
                        }
                    }
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity)
                }
                .primaryActionButtonStyle()
                .disabled(isPairing || pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .onAppear {
            if instanceURL.isEmpty {
                instanceURL = defaultFallbackURL
            }
        }
        .sheet(isPresented: $showScanner) {
            QRScannerView { code in
                handlePayload(code, fromQR: true)
            }
        }
    }

    private func handlePayload(_ raw: String, fromQR: Bool = false) {
        let trimmedRaw = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if GlassgateDemoMode.isDemoPairingInput(trimmedRaw) {
            errorMsg = nil
            if client.enterDemoMode(source: fromQR ? .qrCode : .pairingLink) {
                onPaired?()
            } else {
                errorMsg = client.lastError
                showManual = true
            }
            return
        }

        let enteredURL = instanceURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let isLinkPayload = trimmedRaw.lowercased().hasPrefix("glassgate://") ||
            ((trimmedRaw.lowercased().hasPrefix("https://") || trimmedRaw.lowercased().hasPrefix("http://")) && trimmedRaw.contains("token="))

        let fallbackURL: String
        if !enteredURL.isEmpty {
            fallbackURL = GlassgateSPKI.normalizeServerURL(enteredURL) ?? enteredURL
        } else if !isLinkPayload && defaultFallbackURL.isEmpty {
            errorMsg = "Enter your Glassgate API URL (for example, https://api.example.com) or paste the full glassgate:// pairing link."
            showManual = true
            return
        } else {
            fallbackURL = defaultFallbackURL
        }

        guard let payload = PairingPayload.parse(
            trimmedRaw,
            defaultBaseURL: fallbackURL,
            defaultWorkspaceID: client.activeProfile.workspaceID
        ) else {
            return
        }

        if payload.isDemo {
            errorMsg = nil
            if client.enterDemoMode(source: fromQR ? .qrCode : .pairingLink) {
                onPaired?()
            } else {
                errorMsg = client.lastError
                showManual = true
            }
            return
        }

        instanceURL = payload.instanceURL
        pairingInput = payload.pairingToken
        errorMsg = nil
        isPairing = true

        Task {
            defer { isPairing = false }
            do {
                try await client.pairDevice(
                    pairingToken: payload.pairingToken,
                    instanceURL: payload.instanceURL,
                    workspaceID: payload.workspaceID,
                    tlsSpkiPins: payload.tlsSpkiPins
                )
                onPaired?()
            } catch {
                Self.logger.error("Pairing failed: \(error.localizedDescription, privacy: .public)")
                errorMsg = error.localizedDescription
                showManual = true
                client.hapticWarningCount += 1
            }
        }
    }
}
