import SwiftUI
import UIKit

struct DeviceView: View {
    @ObservedObject var client: GlassgateClient
    @Binding var showPairingSheet: Bool
    @State private var confirmDisconnect = false
    @State private var confirmPause = false
    @State private var anonymousTelemetryEnabled = !GlassgateTelemetry.shared.localOptOut

    private var deviceName: String {
        client.currentUserDevice?.name ?? UIDevice.current.name
    }

    private var notificationsMeta: (label: String, color: Color) {
        if client.pushPermissionDenied {
            return ("Off", .red)
        }
        if let serverPush = client.serverPushStatus {
            if !serverPush.apnsConfigured {
                return ("In App Only", .secondary)
            }
            if let lastJob = serverPush.lastApnsJob, lastJob.status == "failed" {
                return ("Issue", .red)
            }
            if serverPush.thisDeviceHasPush || client.pushStatus.hasPrefix("Active") {
                return ("On", .green)
            }
            return ("Setting Up", .orange)
        }
        if client.pushStatus.hasPrefix("Active") {
            return ("On", .green)
        }
        return ("Setting Up", .secondary)
    }

    private var emergencyFooter: String {
        if client.security.lockedDown {
            return client.canRestoreInstance
                ? "All AI access on this server is paused. Verify with Face ID to resume."
                : "Your administrator paused all AI access on this server. Only they can resume it."
        }
        if client.canPauseInstance {
            return "Immediately stop every connected AI app on this server."
        }
        if client.ownedSpaces.isEmpty {
            return "Only owners can pause AI access. Ask an owner if something looks wrong."
        }
        if client.activeOwnedSpaces.isEmpty {
            return "AI access is paused. Verify with Face ID to resume."
        }
        return "Immediately stop all connected AI apps."
    }

    var body: some View {
        NavigationStack {
            List {
                // Clean Device Header
                Section {
                    HStack(spacing: 14) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(Color.accentColor.opacity(0.12))
                            Image(systemName: "iphone.gen3")
                                .font(.title2.weight(.medium))
                                .foregroundStyle(.tint)
                        }
                        .frame(width: 48, height: 48)
                        .accessibilityHidden(true)

                        VStack(alignment: .leading, spacing: 3) {
                            Text(deviceName)
                                .font(.headline)
                            Text(client.friendlyServerHost)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

                        Spacer()

                        if client.isDemoMode {
                            StatusTag(text: "Demo", color: .accentColor, systemImage: "play.circle.fill")
                        }
                    }
                    .padding(.vertical, 4)

                    if let notice = client.statusNotice {
                        HStack(spacing: 10) {
                            Label(notice, systemImage: "checkmark.circle.fill")
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(.primary, .green)
                            Spacer()
                            Button {
                                client.statusNotice = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .frame(minWidth: 44, minHeight: 44)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Dismiss notice")
                        }
                        .listRowInsets(EdgeInsets(top: 2, leading: 16, bottom: 2, trailing: 4))
                    }
                }

                if client.isDemoMode {
                    Section {
                        Button {
                            showPairingSheet = true
                        } label: {
                            Label("Pair Real Server", systemImage: "qrcode.viewfinder")
                        }

                        Button {
                            client.resetDemoMode()
                        } label: {
                            Label("Reset Demo Data", systemImage: "arrow.counterclockwise")
                        }
                    } header: {
                        Text("Demo Mode")
                    } footer: {
                        Text("You are exploring glassgate with local sample data. No server connection or account is required.")
                    }
                }

                // Simple, Human Essentials
                Section {
                    if client.enableDiagnostics {
                        HStack {
                            Label {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Notifications")
                                    Text("Alerts for approvals and memory suggestions")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            } icon: {
                                Image(systemName: "bell.badge.fill")
                                    .foregroundStyle(notificationsMeta.color)
                            }
                            Spacer()
                            Text(notificationsMeta.label)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(notificationsMeta.color)
                        }

                        if client.pushPermissionDenied {
                            Button("Enable in iOS Settings") {
                                if let url = URL(string: UIApplication.openSettingsURLString) {
                                    UIApplication.shared.open(url)
                                }
                            }
                        }
                    }

                    HStack {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Face ID Lock")
                                Text(
                                    client.isDemoMode
                                        ? "Simulated locally in Demo Mode"
                                        : "Hardware key stays on this iPhone"
                                )
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "faceid")
                                .foregroundStyle(.tint)
                        }
                        Spacer()
                        Text(client.isDemoMode ? "Demo" : "Active")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("This iPhone")
                } footer: {
                    Text(
                        client.isDemoMode
                            ? "Pair with a Glassgate server to create a hardware-backed Secure Enclave key on this iPhone."
                            : (
                                client.enableDiagnostics && client.serverPushStatus?.apnsConfigured == false
                                    ? "This server doesn't send push alerts to iPhone. New requests appear when you open glassgate, in the Web Cockpit, and in the Mac menu bar app. Your Face ID key stays on this iPhone."
                                    : "Your Face ID key stays on this iPhone and is never shared."
                            )
                    )
                }

                // Emergency Stop (confirmation anchored directly to the button!)
                Section {
                    if client.security.lockedDown {
                        if client.canRestoreInstance {
                            Button {
                                Task { await client.triggerRestore() }
                            } label: {
                                Label("Resume AI with Face ID", systemImage: "faceid")
                                    .font(.body.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                            }
                            .primaryActionButtonStyle()
                        } else {
                            Label("Paused by your administrator", systemImage: "pause.circle.fill")
                                .foregroundStyle(.red)
                        }
                    } else {
                        if client.canPauseInstance || !client.activeOwnedSpaces.isEmpty {
                            Button(role: .destructive) {
                                confirmPause = true
                            } label: {
                                Label("Pause All AI Access", systemImage: "hand.raised.fill")
                            }
                            .confirmationDialog(
                                "Pause all AI access?",
                                isPresented: $confirmPause,
                                titleVisibility: .visible
                            ) {
                                Button("Pause All AI", role: .destructive) {
                                    Task { await client.triggerLockdown() }
                                }
                                Button("Cancel", role: .cancel) {}
                            } message: {
                                Text(
                                    client.canPauseInstance
                                        ? "Every AI app on this server will be blocked until you resume with Face ID."
                                        : "Every connected AI app will be blocked until you resume with Face ID."
                                )
                            }
                        }
                        if !client.pausedOwnedSpaces.isEmpty {
                            Button {
                                Task { await client.resumeSpaces(client.pausedOwnedSpaces) }
                            } label: {
                                Label("Resume AI with Face ID", systemImage: "faceid")
                            }
                        }
                    }
                } header: {
                    Text("Emergency")
                } footer: {
                    Text(emergencyFooter)
                }

                // Privacy & Telemetry Preference
                Section {
                    Toggle(isOn: $anonymousTelemetryEnabled) {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Anonymous Telemetry")
                                Text("Metadata-only launch and approval counts")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "hand.raised.shield.fill")
                                .foregroundStyle(.tint)
                        }
                    }
                    .onChange(of: anonymousTelemetryEnabled) { _, enabled in
                        GlassgateTelemetry.shared.localOptOut = !enabled
                    }
                } header: {
                    Text("Privacy")
                } footer: {
                    Text("Never sends server URLs, emails, prompts, secrets, or personal data. You can turn this off anytime.")
                }

                // Technical Diagnostics tucked neatly into a detail screen
                Section {
                    NavigationLink {
                        DeviceDiagnosticsView(client: client, showPairingSheet: $showPairingSheet)
                    } label: {
                        Label(
                            client.enableDiagnostics ? "Diagnostics & Pairing" : "Connection & Pairing",
                            systemImage: "wrench.and.screwdriver"
                        )
                    }

                    Button(client.isDemoMode ? "Exit Demo Mode" : "Disconnect This iPhone", role: .destructive) {
                        confirmDisconnect = true
                    }
                    .confirmationDialog(
                        client.isDemoMode ? "Exit Demo Mode?" : "Disconnect this iPhone?",
                        isPresented: $confirmDisconnect,
                        titleVisibility: .visible
                    ) {
                        Button(client.isDemoMode ? "Exit Demo Mode" : "Disconnect iPhone", role: .destructive) {
                            Task { await client.disconnectCurrentDevice() }
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text(
                            client.isDemoMode
                                ? "Returns to the pairing screen and clears temporary demo changes."
                                : "This removes this iPhone's pairing. You can pair again anytime with a QR code."
                        )
                    }
                } footer: {
                    Text("glassgate v\(GlassgateClient.appVersion)")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Device")
            .refreshable {
                await client.refreshAll()
                client.ensureLiveStreamRunning(forceReconnect: !client.sseConnected)
            }
        }
    }
}

// MARK: - Technical Diagnostics & Pairing (Detail Screen)

struct DeviceDiagnosticsView: View {
    @ObservedObject var client: GlassgateClient
    @Binding var showPairingSheet: Bool
    @State private var isTestingPush = false
    @State private var isTestingApproval = false
    @State private var isCheckingConnection = false
    @State private var connectionCheckStatus: String?
    @State private var isFingerprintRevealed = false
    @State private var copiedFingerprint = false

    private var currentBuildEnvironment: String {
        GlassgateClient.detectApnsEnvironment()
    }

    var body: some View {
        List {
            Section {
                HStack {
                    Label("Live Stream (SSE)", systemImage: "bolt.horizontal.circle.fill")
                        .foregroundStyle(.primary, client.isDemoMode ? Color.accentColor : (client.sseConnected ? Color.green : (client.sseConnecting ? Color.orange : Color.secondary)))
                    Spacer()
                    if client.isDemoMode {
                        Text("Demo (Simulated)")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.tint)
                    } else if client.sseConnected {
                        Text("Connected")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.green)
                    } else if client.sseConnecting {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.mini)
                            Text("Connecting…")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Button("Reconnect") {
                            client.reconnectLiveStream()
                        }
                        .font(.subheadline.weight(.semibold))
                    }
                }

                if !client.sseConnected, let err = client.sseLastError, !err.isEmpty {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                AdaptiveFactRow(label: "Server", value: client.friendlyServerHost)
                if client.isLoopbackServer {
                    AdaptiveFactRow(
                        label: "Transport",
                        value: "Local Dev (Unencrypted)",
                        valueColor: .orange
                    )
                } else if let tls = client.currentPinnedTLS {
                    AdaptiveFactRow(
                        label: "TLS Leaf Pin",
                        value: String(tls.leafPin.prefix(24)) + "…",
                        valueColor: .green,
                        isMonospaced: true
                    )
                    if let inter = tls.intermediatePin {
                        AdaptiveFactRow(
                            label: "Intermediate Pin",
                            value: String(inter.prefix(24)) + "…",
                            isMonospaced: true
                        )
                    }
                    Toggle("Strict Leaf Pinning", isOn: Binding(
                        get: { tls.strictLeafMode },
                        set: { next in
                            Task {
                                if await client.authenticateForSensitiveAction(reason: "Update TLS pinning mode") {
                                    client.setStrictLeafPin(next)
                                }
                            }
                        }
                    ))
                }
                AdaptiveFactRow(label: "Security Epoch", value: "\(client.security.securityEpoch)")

                Button {
                    isCheckingConnection = true
                    Task {
                        connectionCheckStatus = await client.checkServerConnection()
                        isCheckingConnection = false
                    }
                } label: {
                    HStack {
                        Label("Check Server Connection", systemImage: "network")
                        Spacer()
                        if isCheckingConnection {
                            ProgressView().controlSize(.small)
                        } else if let status = connectionCheckStatus {
                            Text(status)
                                .font(.caption)
                                .foregroundStyle(
                                    status.hasPrefix("Connected")
                                        ? Color.green
                                        : (status.hasPrefix("Demo") ? Color.accentColor : Color.orange)
                                )
                                .lineLimit(1)
                        }
                    }
                }
                .disabled(isCheckingConnection)

                if client.currentPinnedTLS != nil {
                    Button(role: .destructive) {
                        Task { await client.resetTlsPinForCurrentServer() }
                    } label: {
                        Label("Reset Saved TLS Pin (Face ID)", systemImage: "lock.rotation")
                    }
                }
            } header: {
                Text("Connection")
            } footer: {
                Text("Keeps approval requests synced in real time while the app is open. Security Epoch increments whenever AI access is paused or restored.")
            }

            if client.enableDiagnostics {
                Section {
                    AdaptiveFactRow(label: "iPhone Status", value: client.pushStatus)
                    if let sp = client.serverPushStatus {
                        AdaptiveFactRow(
                            label: "Server APNs",
                            value: sp.apnsConfigured ? "Configured" : "Off on This Server",
                            valueColor: sp.apnsConfigured ? .green : .secondary
                        )
                        AdaptiveFactRow(
                            label: "Environment",
                            value: (sp.thisDeviceEnvironment ?? currentBuildEnvironment).capitalized
                        )
                        if let job = sp.lastApnsJob {
                            AdaptiveFactRow(
                                label: "Last Delivery",
                                value: job.last_error ?? job.status.capitalized,
                                valueColor: job.status == "failed" ? .red : .secondary
                            )
                        }
                    }

                    Button {
                        Task {
                            await client.requestPushNotifications()
                            await client.registerPushTokenIfReady(force: true)
                            await client.refreshAll()
                        }
                    } label: {
                        Label("Refresh Push Token", systemImage: "arrow.clockwise")
                    }
                } header: {
                    Text("Push Notifications (APNs)")
                } footer: {
                    if client.serverPushStatus?.apnsConfigured == false {
                        Text("Push notifications are off on this server. Enable iPhone Push Relay in your Glassgate Web Cockpit under Settings → General → iPhone Push Notifications, or configure Direct APNs. Without push, approvals still arrive live while the app is open.")
                    }
                }
            }

            Section("Tests & Pairing") {
                if client.enableDiagnostics {
                    Button {
                        isTestingPush = true
                        Task {
                            await client.sendTestNotification()
                            isTestingPush = false
                        }
                    } label: {
                        HStack {
                            Label("Send Test Push", systemImage: "paperplane.fill")
                            Spacer()
                            if isTestingPush { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(isTestingPush)
                }

                Button {
                    isTestingApproval = true
                    Task {
                        await client.sendTestApproval()
                        isTestingApproval = false
                    }
                } label: {
                    HStack {
                        Label("Send Test Approval", systemImage: "checkmark.shield.fill")
                        Spacer()
                        if isTestingApproval { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(isTestingApproval)

                Button {
                    if client.isDemoMode {
                        showPairingSheet = true
                    } else {
                        Task {
                            if await client.authenticateForSensitiveAction(reason: "Re-pair this iPhone with glassgate") {
                                showPairingSheet = true
                            }
                        }
                    }
                } label: {
                    Label(client.isDemoMode ? "Pair Real Server" : "Re-pair iPhone", systemImage: "qrcode.viewfinder")
                }
            }

            if let dev = client.currentUserDevice {
                Section("Hardware Key") {
                    AdaptiveFactRow(
                        label: "Key Storage",
                        value: client.isDemoMode
                            ? "Demo Mode (No Key Stored)"
                            : (client.cryptoStore.usesSecureEnclave ? "Secure Enclave (P-256)" : "Keychain P-256")
                    )
                    if client.isDemoMode {
                        AdaptiveFactRow(
                            label: "Fingerprint",
                            value: "Not created in Demo Mode",
                            valueColor: .secondary
                        )
                    } else if isFingerprintRevealed {
                        Button {
                            UIPasteboard.general.string = dev.fingerprint
                            copiedFingerprint = true
                            client.hapticSuccessCount += 1
                            Task {
                                try? await Task.sleep(nanoseconds: 2_000_000_000)
                                copiedFingerprint = false
                            }
                        } label: {
                            AdaptiveFactRow(
                                label: "Fingerprint",
                                value: copiedFingerprint ? "Copied" : String(dev.fingerprint.prefix(20)) + "…",
                                valueColor: copiedFingerprint ? .accentColor : .secondary,
                                isMonospaced: !copiedFingerprint
                            )
                        }
                        .buttonStyle(.plain)
                    } else {
                        Button {
                            Task {
                                if await client.authenticateForSensitiveAction(reason: "Reveal hardware key fingerprint") {
                                    isFingerprintRevealed = true
                                }
                            }
                        } label: {
                            Label("Reveal Fingerprint with Face ID", systemImage: "faceid")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(client.enableDiagnostics ? "Diagnostics" : "Connection & Pairing")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            isFingerprintRevealed = false
        }
    }
}
