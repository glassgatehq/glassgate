import SwiftUI
import GlassgateCore

// MARK: - Root Companion Window

struct MacCompanionRootView: View {
    @ObservedObject var store: MacCompanionStore
    @ObservedObject private var updater: MacAppUpdater

    init(store: MacCompanionStore) {
        self.store = store
        self.updater = store.updater
    }

    var body: some View {
        Group {
            if !store.isLinked {
                MacConnectView(store: store)
            } else {
                MacMainWindowView(store: store)
            }
        }
        .frame(minWidth: 360, minHeight: 460)
        .sheet(isPresented: $store.showRelinkSheet) {
            MacRelinkSheet(store: store)
        }
        .sheet(isPresented: $updater.showUpdateSheet) {
            MacUpdateSheet(updater: updater)
        }
        .alert("TLS Certificate Changed", isPresented: Binding(
            get: { store.tlsPinMismatch != nil },
            set: { if !$0 { store.tlsPinMismatch = nil } }
        )) {
            if let mismatch = store.tlsPinMismatch {
                Button("Trust New Certificate (Touch ID)") {
                    Task { await store.acceptNewTlsPin(mismatch) }
                }
                Button("Keep Blocked", role: .cancel) {
                    store.tlsPinMismatch = nil
                }
            }
        } message: {
            if let mismatch = store.tlsPinMismatch {
                Text("The TLS certificate for \(mismatch.host) does not match your pinned SPKI key.\n\nExpected: \(mismatch.expectedPins.first ?? "none")\nReceived: \(mismatch.receivedLeafPin)")
            }
        }
    }
}

// MARK: - Self-Hosted Connection & Pairing Form

private struct MacPairingFormCard: View {
    @ObservedObject var store: MacCompanionStore
    var actionButtonTitle: String = "Connect Mac"
    var onCancel: (() -> Void)? = nil

    @State private var showTlsOptions = false

    private var canSubmit: Bool {
        !store.isPairing && !store.pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var hasServerURL: Bool {
        !store.serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.pairedApiURL != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Server URL")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextField("https://api.glassgate.example", text: $store.serverURLInput)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Pairing Link or Code")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextField("glassgate://pair?… or gg_pair_…", text: $store.pairingInput)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: store.pairingInput) { _, next in
                        store.applyPastedPairingInput(next)
                    }
                    .onSubmit {
                        if canSubmit {
                            Task { await store.linkWithInput(store.pairingInput) }
                        }
                    }
            }

            DisclosureGroup("TLS SPKI Pinning", isExpanded: $showTlsOptions) {
                TextField("sha256/…", text: $store.tlsPinsInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption.monospaced())
                    .padding(.top, 6)
            }
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)

            if let err = store.pairingError {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack(spacing: 10) {
                if hasServerURL {
                    Button {
                        store.openWebCockpit(path: "/devices", customApiURL: store.serverURLInput)
                    } label: {
                        Label("Web Devices", systemImage: "arrow.up.forward.square")
                    }
                    .macSecondaryButtonStyle()
                }

                Spacer()

                if let onCancel {
                    Button("Cancel", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }

                Button {
                    Task { await store.linkWithInput(store.pairingInput) }
                } label: {
                    if store.isPairing {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Connecting…")
                        }
                    } else {
                        Text(actionButtonTitle)
                    }
                }
                .macPrimaryButtonStyle()
                .disabled(!canSubmit)
            }
        }
    }
}

struct MacConnectView: View {
    @ObservedObject var store: MacCompanionStore

    var body: some View {
        ZStack {
            Color(nsColor: .windowBackgroundColor)
                .ignoresSafeArea()

            VStack(spacing: 24) {
                Spacer(minLength: 12)

                VStack(spacing: 12) {
                    BrandMarkView(size: 48)
                        .padding(14)
                        .background(
                            Color.glassgateAccent.opacity(0.11),
                            in: RoundedRectangle(cornerRadius: 18, style: .continuous)
                        )

                    BrandWordmarkView(font: .largeTitle.monospaced().bold())
                }

                MacPairingFormCard(store: store, actionButtonTitle: "Connect Mac")
                    .padding(18)
                    .macContentCard(cornerRadius: 14)
                    .frame(maxWidth: 360)

                Spacer(minLength: 12)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

// MARK: - Main Linked Companion Window

struct MacMainWindowView: View {
    @ObservedObject var store: MacCompanionStore

    private var watermarkEmphasis: GlassgateWatermarkBackground.Emphasis {
        switch store.selectedSection {
        case .approvals:
            return (store.pendingApprovals.isEmpty && store.pendingMemorySuggestions.isEmpty) ? .prominent : .subtle
        case .activity:
            return store.receipts.isEmpty ? .prominent : .subtle
        case .device:
            return .subtle
        }
    }

    var body: some View {
        ZStack {
            Color(nsColor: .windowBackgroundColor)
                .ignoresSafeArea()

            GlassgateWatermarkBackground(emphasis: watermarkEmphasis, logoSize: 240)

            VStack(spacing: 0) {
                if store.isPaused {
                    HStack(spacing: 12) {
                        Image(systemName: "pause.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("All AI Access Paused")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.red)
                            Text(
                                store.isInstanceLockedDown && !store.canRestoreInstance
                                    ? "Your administrator paused all AI access on this server."
                                    : "Your AI apps are paused until you resume with Touch ID."
                            )
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !store.isInstanceLockedDown || store.canRestoreInstance {
                            Button {
                                Task { await store.triggerRestore() }
                            } label: {
                                Label("Resume AI with Touch ID", systemImage: "touchid")
                            }
                            .macPrimaryButtonStyle()
                            .controlSize(.small)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(Color.red.opacity(0.08))
                    Divider()
                }

                if let err = store.lastError {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .lineLimit(2)
                        Spacer()
                        if store.isSessionExpired {
                            Button("Re-pair Mac") {
                                store.showRelinkSheet = true
                            }
                            .controlSize(.small)
                            .macPrimaryButtonStyle()
                        }
                        Button {
                            store.lastError = nil
                        } label: {
                            Image(systemName: "xmark")
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                        .help("Dismiss error")
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Color.red.opacity(0.06))
                    Divider()
                } else if let notice = store.statusNotice {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                        Text(notice)
                            .font(.caption.weight(.medium))
                        Spacer()
                        Button {
                            store.statusNotice = nil
                        } label: {
                            Image(systemName: "xmark")
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                        .help("Dismiss notice")
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 7)
                    .background(Color.green.opacity(0.06))
                    Divider()
                }

                Group {
                    switch store.selectedSection {
                    case .approvals:
                        MacApprovalsView(store: store)
                    case .activity:
                        MacActivityView(store: store)
                    case .device:
                        MacDeviceView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(store.selectedSection.rawValue)
        .navigationSubtitle(store.friendlyServerHost)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Section", selection: $store.selectedSection) {
                    ForEach(MacCompanionSection.allCases) { sec in
                        if sec == .approvals && store.totalPendingInboxCount > 0 {
                            Text("Approvals (\(store.totalPendingInboxCount))").tag(sec)
                        } else {
                            Text(sec.rawValue).tag(sec)
                        }
                    }
                }
                .pickerStyle(.segmented)
                .frame(minWidth: 195, maxWidth: 250)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    Task { await store.refreshAll() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .help("Refresh (⌘R)")

                Menu {
                    if !store.pendingApprovals.isEmpty {
                        Button {
                            store.showPopupForPending()
                        } label: {
                            Label("Show Approval Popup", systemImage: "macwindow.on.rectangle")
                        }
                    }

                    Button {
                        store.openWebCockpit()
                    } label: {
                        Label("Open Web Cockpit", systemImage: "arrow.up.forward.square")
                    }

                    Divider()

                    Button {
                        if store.updater.availableRelease != nil {
                            store.updater.showUpdateSheet = true
                        } else {
                            Task { await store.updater.checkForUpdates(userInitiated: true) }
                        }
                    } label: {
                        Label(
                            store.updater.availableRelease.map { "Update Available (v\($0.version.displayString))…" }
                                ?? "Check for Updates…",
                            systemImage: "arrow.down.circle"
                        )
                    }
                } label: {
                    Label("More", systemImage: "ellipsis.circle")
                }
                .help("Web Cockpit & Actions")
            }
        }
    }
}

// MARK: - Approvals View (Aligned with iOS ApprovalsInboxView)

struct MacApprovalsView: View {
    @ObservedObject var store: MacCompanionStore
    @State private var filter: InboxFilter = .pending
    @State private var selectedHistoryItem: MacApprovalItem?

    @State private var selectedPendingDetail: MacApprovalItem?
    @State private var selectedMemorySuggestion: MacMemorySuggestionItem?

    enum InboxFilter: String, CaseIterable, Identifiable {
        case pending = "Waiting"
        case history = "History"

        var id: String { rawValue }
    }

    private var filteredPending: [MacApprovalItem] {
        store.pendingApprovals
    }

    private var filteredMemorySuggestions: [MacMemorySuggestionItem] {
        store.pendingMemorySuggestions
    }

    private var bulkConfirmableMemoryWorkspaceID: String? {
        let items = filteredMemorySuggestions
        guard items.count > 1, !items.contains(where: \.contains_secret_warning) else { return nil }
        let wsIDs = Set(items.compactMap { $0.workspace_id ?? (store.activeWorkspaceID.isEmpty ? nil : store.activeWorkspaceID) })
        guard wsIDs.count == 1, let onlyWS = wsIDs.first else { return nil }
        if let ws = store.workspaces.first(where: { $0.id == onlyWS }), !ws.isOwner {
            return nil
        }
        return onlyWS
    }

    private var filteredHistory: [MacApprovalItem] {
        store.approvals.filter { $0.status != "pending" }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("View", selection: $filter) {
                    Text(store.totalPendingInboxCount > 0 ? "Waiting (\(store.totalPendingInboxCount))" : "Waiting")
                        .tag(InboxFilter.pending)
                    Text("History").tag(InboxFilter.history)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 210)

                Spacer()

                MacStatusTag(
                    text: store.isPaused ? "Paused" : (store.sseConnected ? "Live" : "Standby"),
                    color: store.isPaused ? .red : (store.sseConnected ? .green : .secondary),
                    systemImage: store.isPaused ? "pause.circle.fill" : (store.sseConnected ? "dot.radiowaves.left.and.right" : "circle.dotted")
                )
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if filter == .pending {
                if filteredPending.isEmpty && filteredMemorySuggestions.isEmpty {
                    ScrollView {
                        VStack(spacing: 20) {
                            VStack(spacing: 10) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.system(size: 38))
                                    .foregroundStyle(.green)

                                Text("All Clear")
                                    .font(.title3.weight(.semibold))

                                Text("When an AI asks to act or suggests a memory note, it appears here.")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .frame(maxWidth: 340)
                            }
                            .padding(.top, 36)

                            HStack(spacing: 14) {
                                MacShortcutHint(keys: "⌘R", label: "Refresh")
                                MacShortcutHint(keys: "⌘2", label: "Activity")
                                MacShortcutHint(keys: "⌘⇧P", label: store.isPaused ? "Resume" : "Pause")
                            }

                            if !filteredHistory.isEmpty {
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("Recent")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 4)

                                    VStack(spacing: 0) {
                                        ForEach(Array(filteredHistory.prefix(3).enumerated()), id: \.element.id) { idx, item in
                                            if idx > 0 { Divider() }
                                            MacApprovalHistoryRow(
                                                item: item,
                                                store: store,
                                                onInspect: { selectedHistoryItem = item }
                                            )
                                            .padding(.horizontal, 12)
                                            .padding(.vertical, 6)
                                        }
                                    }
                                    .macContentCard(cornerRadius: 12)
                                }
                                .frame(maxWidth: 480)
                                .padding(.top, 8)
                            }
                        }
                        .padding(24)
                        .frame(maxWidth: .infinity)
                    }
                } else {
                    ScrollView {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            LazyVStack(spacing: 12) {
                                ForEach(Array(filteredPending.enumerated()), id: \.element.id) { index, item in
                                    MacApprovalCard(
                                        item: item,
                                        store: store,
                                        isPrimaryCard: index == 0,
                                        now: context.date,
                                        onInspect: { selectedPendingDetail = item }
                                    )
                                }

                                if !filteredMemorySuggestions.isEmpty {
                                    VStack(alignment: .leading, spacing: 10) {
                                        HStack {
                                            Label(
                                                "Memory Suggestions (\(filteredMemorySuggestions.count))",
                                                systemImage: "brain.head.profile"
                                            )
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                            Spacer()
                                            if let wsID = bulkConfirmableMemoryWorkspaceID {
                                                Button("Save All") {
                                                    Task { await store.confirmAllMemorySuggestions(workspaceID: wsID, decision: "confirmed") }
                                                }
                                                .buttonStyle(.link)
                                                .font(.caption.weight(.semibold))
                                            }
                                        }
                                        .padding(.horizontal, 4)
                                        .padding(.top, filteredPending.isEmpty ? 0 : 6)

                                        ForEach(filteredMemorySuggestions) { suggestion in
                                            MacMemorySuggestionCard(
                                                item: suggestion,
                                                store: store,
                                                onInspect: { selectedMemorySuggestion = suggestion }
                                            )
                                        }
                                    }
                                }
                            }
                            .padding(14)
                        }
                    }
                }
            } else {
                if filteredHistory.isEmpty {
                    ContentUnavailableView {
                        Label("No History Yet", systemImage: "clock.arrow.circlepath")
                    } description: {
                        Text("Past approvals and declined requests appear here.")
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(filteredHistory) { item in
                        MacApprovalHistoryRow(
                            item: item,
                            store: store,
                            onInspect: { selectedHistoryItem = item }
                        )
                    }
                    .listStyle(.inset)
                    .scrollContentBackground(.hidden)
                }
            }
        }
        .sheet(item: $selectedHistoryItem) { item in
            MacApprovalDetailSheet(item: item, store: store)
        }
        .sheet(item: $selectedPendingDetail) { item in
            MacApprovalDetailSheet(item: item, store: store)
        }
        .sheet(item: $selectedMemorySuggestion) { suggestion in
            MacMemorySuggestionDetailSheet(item: suggestion, store: store)
        }
    }
}

private struct MacMemorySuggestionCard: View {
    let item: MacMemorySuggestionItem
    @ObservedObject var store: MacCompanionStore
    let onInspect: () -> Void

    private var isSpaceOwner: Bool {
        let wsId = item.workspace_id ?? store.activeWorkspaceID
        guard let ws = store.workspaces.first(where: { $0.id == wsId }) else {
            return true
        }
        return ws.isOwner
    }

    private var isBusy: Bool {
        store.busyMemoryIDs.contains(item.id)
    }

    private var contextLine: String {
        var parts = [item.sourceAgentName, item.displayVaultName]
        if store.workspaces.count > 1, let ws = item.workspace_name, !ws.isEmpty {
            parts.append(ws)
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button(action: onInspect) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(Color.glassgateAccent.opacity(0.12))
                            Image(systemName: item.isMemoryBankDoc ? "doc.text.fill" : "brain.head.profile")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Color.glassgateAccent)
                        }
                        .frame(width: 28, height: 28)

                        Spacer()

                        if item.contains_secret_warning {
                            MacStatusTag(text: "Secret Warning", color: .orange, systemImage: "exclamationmark.triangle.fill")
                        } else {
                            MacStatusTag(text: item.isMemoryBankDoc ? "Project Doc" : "Memory", color: .glassgateAccent)
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(item.title)
                            .font(.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(2)

                        Text(item.content)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)

                        HStack(spacing: 4) {
                            Text(contextLine)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            Image(systemName: "chevron.right")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.top, 2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if item.contains_secret_warning {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Looks like a password, API key, or private key. Decline instead of storing secrets in Memory.")
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if isSpaceOwner {
                HStack(spacing: 10) {
                    Button("Decline", role: .destructive) {
                        Task { await store.confirmMemorySuggestion(item, decision: "rejected") }
                    }
                    .macSecondaryButtonStyle()
                    .disabled(isBusy)

                    Spacer()

                    Button {
                        Task { await store.confirmMemorySuggestion(item, decision: "confirmed") }
                    } label: {
                        HStack(spacing: 6) {
                            if isBusy {
                                ProgressView().controlSize(.small)
                                Text("Saving…")
                            } else {
                                Image(systemName: "checkmark")
                                Text("Save to Memory")
                            }
                        }
                    }
                    .macPrimaryButtonStyle()
                    .disabled(isBusy)
                }
            } else {
                Text("Only a Space owner can approve or decline memory suggestions.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .macContentCard(cornerRadius: 12)
    }
}

private struct MacMemorySuggestionDetailSheet: View {
    let item: MacMemorySuggestionItem
    @ObservedObject var store: MacCompanionStore
    @Environment(\.dismiss) private var dismiss

    private var isSpaceOwner: Bool {
        let wsId = item.workspace_id ?? store.activeWorkspaceID
        guard let ws = store.workspaces.first(where: { $0.id == wsId }) else {
            return true
        }
        return ws.isOwner
    }

    private var isBusy: Bool {
        store.busyMemoryIDs.contains(item.id)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Memory Suggestion")
                    .font(.headline)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
            Divider()
            Form {
                if item.contains_secret_warning {
                    Section {
                        Label(
                            "This suggestion may contain a secret or private key. Decline it instead of storing credentials in Memory.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .foregroundStyle(.orange)
                    }
                }
                Section("Suggested Content") {
                    LabeledContent("Title", value: item.title)
                    Text(item.content)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Section("Details") {
                    LabeledContent("Suggested by", value: item.sourceAgentName)
                    LabeledContent("Memory Vault", value: item.displayVaultName)
                    if let wsName = item.workspace_name, !wsName.isEmpty {
                        LabeledContent("Space", value: wsName)
                    }
                    LabeledContent("Scope", value: item.scope)
                    LabeledContent("Category", value: item.category)
                    if !item.created_at.isEmpty {
                        LabeledContent("Suggested", value: MacDateFormatter.relative(item.created_at))
                    }
                }
            }
            .formStyle(.grouped)

            if isSpaceOwner {
                Divider()
                HStack(spacing: 10) {
                    Button("Decline", role: .destructive) {
                        Task {
                            await store.confirmMemorySuggestion(item, decision: "rejected")
                            dismiss()
                        }
                    }
                    .macSecondaryButtonStyle()
                    .disabled(isBusy)

                    Spacer()

                    Button {
                        Task {
                            await store.confirmMemorySuggestion(item, decision: "confirmed")
                            dismiss()
                        }
                    } label: {
                        Label("Save to Memory", systemImage: "checkmark")
                    }
                    .macPrimaryButtonStyle()
                    .disabled(isBusy)
                }
                .padding(14)
            }
        }
        .frame(width: 400, height: 440)
    }
}

struct MacApprovalCard: View {
    let item: MacApprovalItem
    @ObservedObject var store: MacCompanionStore
    let isPrimaryCard: Bool
    let now: Date
    var compactPopup: Bool = false
    var onInspect: (() -> Void)? = nil

    @State private var selectedGrantMode: MacGrantMode?
    @State private var confirmProfileUpdate = false

    private var isSpaceOwner: Bool {
        let wsId = item.workspace_id ?? store.activeWorkspaceID
        guard let ws = store.workspaces.first(where: { $0.id == wsId }) else {
            return true
        }
        return ws.isOwner
    }

    private var permittedModes: [MacGrantMode] {
        let raw = item.grant_policy?.permittedGrantModes ?? ["once"]
        let mapped = raw.compactMap { MacGrantMode(rawValue: $0) }.filter { mode in
            if mode == .profileAlways || mode == .trustConnection {
                return isSpaceOwner
            }
            return true
        }
        return mapped.isEmpty ? [.once] : mapped
    }

    private var defaultMode: MacGrantMode {
        if let raw = item.grant_policy?.defaultGrantMode, let m = MacGrantMode(rawValue: raw) {
            return m
        }
        return .once
    }

    private var effectiveMode: MacGrantMode {
        let chosen = selectedGrantMode ?? defaultMode
        return permittedModes.contains(chosen) ? chosen : defaultMode
    }

    private var canRecoverExpired: Bool {
        expiry.isExpired && (item.grant_policy?.recoverableWhenExpired ?? false)
    }

    private var isBusy: Bool {
        store.busyApprovalIDs.contains(item.id)
    }

    private var expiry: (text: String, isExpired: Bool, isUrgent: Bool) {
        MacDateFormatter.countdown(until: item.expires_at, now: now)
    }

    private var agentBrand: MacResolvedBrand {
        MacBrandCatalog.agent(
            clientType: item.agent_client_type,
            name: item.agent_name,
            isTest: item.action == "glassgate.test.approval"
        )
    }

    private var appBrand: MacResolvedBrand {
        MacBrandCatalog.app(
            provider: item.trusted_facts?.provider,
            service: item.trusted_facts?.service,
            action: item.action,
            destination: item.destination
        )
    }

    private var summary: MacPlainApprovalSummary {
        MacPlainLanguageExplainer.approvalSummary(
            for: item,
            appName: appBrand.name,
            agentName: agentBrand.name,
            useTouchID: store.requireTouchID
        )
    }

    private var contextLine: String {
        var parts: [String] = [agentBrand.name]
        if let repo = item.trusted_facts?.repo ?? item.trusted_facts?.repoSlug, !repo.isEmpty {
            if let branch = item.trusted_facts?.branch, !branch.isEmpty {
                parts.append("\(repo) (\(branch))")
            } else {
                parts.append(repo)
            }
        } else if !item.destination.isEmpty, item.destination != summary.conciseDescription, item.destination != "glassgate.local" {
            parts.append(item.destination)
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Button {
                onInspect?()
            } label: {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        MacAgentToAppBadge(agent: agentBrand, app: appBrand, size: compactPopup ? 28 : 32)
                        Spacer()
                        MacStatusTag(text: summary.scopeHint, color: .secondary)
                        if !expiry.text.isEmpty {
                            MacStatusTag(
                                text: expiry.text.replacingOccurrences(of: " left", with: ""),
                                color: expiry.isExpired ? .red : (expiry.isUrgent ? .orange : .secondary),
                                systemImage: expiry.isExpired ? "clock.badge.xmark" : "clock"
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(summary.title)
                            .font(.headline)
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)

                        Text(summary.conciseDescription)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)

                        HStack(spacing: 4) {
                            Text(contextLine)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            if onInspect != nil && !compactPopup {
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.top, 2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if let alert = item.trusted_facts?.firewallAlert {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "shield.lefthalf.filled.trianglebadge.exclamationmark")
                        .foregroundStyle(.orange)
                    Text(alert.message ?? "Safety Shield flagged this request for one-time review.")
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if let reason = item.agent_reported_reason, !reason.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.07), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if permittedModes.count > 1 && !expiry.isExpired {
                Picker("Duration", selection: Binding(
                    get: { effectiveMode },
                    set: { next in
                        selectedGrantMode = next
                        if next == .profileAlways && (item.profile_agents_count ?? 0) > 1 {
                            confirmProfileUpdate = true
                        }
                    }
                )) {
                    ForEach(permittedModes, id: \.rawValue) { mode in
                        Text(mode.label(for: item.grant_policy?.accessMode, appName: appBrand.name)).tag(mode)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack(spacing: 10) {
                Button("Decline", role: .destructive) {
                    Task { await store.declineApproval(item) }
                }
                .macSecondaryButtonStyle()
                .disabled(isBusy)

                Spacer()

                if canRecoverExpired {
                    Button {
                        Task { await store.recoverExpiredReadLease(item, grantMode: .lease15m) }
                    } label: {
                        Label("Allow Reads (15m)", systemImage: store.requireTouchID ? "touchid" : "checkmark")
                    }
                    .macPrimaryButtonStyle()
                    .disabled(isBusy)
                } else if isPrimaryCard && !expiry.isExpired {
                    Button {
                        if effectiveMode == .profileAlways && (item.profile_agents_count ?? 0) > 1 {
                            confirmProfileUpdate = true
                        } else {
                            Task { await store.approveWithTouchID(item, grantMode: effectiveMode) }
                        }
                    } label: {
                        approveButtonLabel
                    }
                    .macPrimaryButtonStyle()
                    .disabled(isBusy || expiry.isExpired)
                } else {
                    Button {
                        if effectiveMode == .profileAlways && (item.profile_agents_count ?? 0) > 1 {
                            confirmProfileUpdate = true
                        } else {
                            Task { await store.approveWithTouchID(item, grantMode: effectiveMode) }
                        }
                    } label: {
                        approveButtonLabel
                    }
                    .macSecondaryButtonStyle()
                    .disabled(isBusy || expiry.isExpired)
                }
            }
        }
        .padding(compactPopup ? 12 : 14)
        .macContentCard(cornerRadius: 12)
        .alert("Update shared Security Profile?", isPresented: $confirmProfileUpdate) {
            Button("Allow for \(item.profile_name ?? "Profile") (\(item.profile_agents_count ?? 1) agents)") {
                Task { await store.approveWithTouchID(item, grantMode: .profileAlways) }
            }
            Button("Keep for this agent only") {
                selectedGrantMode = .agentAlways
            }
            Button("Cancel", role: .cancel) {
                selectedGrantMode = defaultMode
            }
        } message: {
            Text("Affects \(item.profile_agents_count ?? 1) agents on \(item.profile_name ?? "this Security Profile").")
        }
    }

    private var approveButtonLabel: some View {
        HStack(spacing: 6) {
            if isBusy {
                ProgressView()
                    .controlSize(.small)
                Text("Approving…")
            } else if expiry.isExpired {
                Image(systemName: "clock.badge.xmark")
                Text("Expired")
            } else {
                Image(systemName: store.requireTouchID ? "touchid" : "checkmark.circle.fill")
                Text(
                    effectiveMode == .leaseCalls5
                        ? "Allow 5 calls"
                        : effectiveMode == .lease15m
                            ? (item.grant_policy?.accessMode == "read" ? "Allow Reads (15m)" : "Allow (15m)")
                            : effectiveMode == .lease1h
                                ? (item.grant_policy?.accessMode == "read" ? "Allow Reads (1h)" : "Allow (1h)")
                                : effectiveMode == .trustConnection
                                    ? "Trust App"
                                    : effectiveMode == .agentAlways || effectiveMode == .profileAlways || effectiveMode == .toolAlways
                                        ? "Always Allow"
                                        : "Approve"
                )
            }
        }
    }
}

private struct MacApprovalHistoryRow: View {
    let item: MacApprovalItem
    @ObservedObject var store: MacCompanionStore
    let onInspect: () -> Void

    private var appBrand: MacResolvedBrand {
        MacBrandCatalog.app(
            provider: item.trusted_facts?.provider,
            service: item.trusted_facts?.service,
            action: item.action,
            destination: item.destination
        )
    }

    private var statusColor: Color {
        switch item.status {
        case "approved": return .green
        case "denied": return .red
        default: return .secondary
        }
    }

    private var statusSymbol: String {
        switch item.status {
        case "approved": return "checkmark.circle.fill"
        case "denied": return "xmark.circle.fill"
        case "expired": return "clock.badge.exclamationmark"
        default: return "minus.circle"
        }
    }

    private var statusLabel: String {
        switch item.status {
        case "approved": return "Approved"
        case "denied": return "Declined"
        case "expired": return "Expired"
        case "cancelled": return "Cancelled"
        default: return item.status.capitalized
        }
    }

    private var grantTag: String? {
        guard item.status == "approved" else { return nil }
        switch item.grant_mode {
        case "lease_calls_5": return "5 calls"
        case "lease_15m": return "15 min"
        case "lease_1h": return "1 hour"
        case "agent_always": return "Agent rule"
        case "profile_always": return "Profile rule"
        case "tool_always": return "Tool rule"
        case "trust_connection": return "Marked Private"
        default: return nil
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            Button(action: onInspect) {
                HStack(spacing: 10) {
                    MacBrandLogoBadge(brand: appBrand, size: 28)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(item.friendlyTitle)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                            if let grantTag {
                                MacStatusTag(text: grantTag, color: .glassgateAccent)
                            }
                        }

                        HStack(spacing: 5) {
                            Label(statusLabel, systemImage: statusSymbol)
                                .foregroundStyle(statusColor)
                            if let agent = item.agent_name, !agent.isEmpty {
                                Text("·")
                                Text(agent)
                            }
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if item.status == "expired", item.grant_policy?.recoverableWhenExpired == true {
                Button {
                    Task { await store.recoverExpiredReadLease(item, grantMode: .lease15m) }
                } label: {
                    Label("Allow Reads (15m)", systemImage: "touchid")
                }
                .controlSize(.small)
                .macSecondaryButtonStyle()
            } else {
                Text(MacDateFormatter.relative(item.decided_at ?? item.created_at ?? item.expires_at))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 4)
    }
}

private struct MacApprovalDetailSheet: View {
    let item: MacApprovalItem
    @ObservedObject var store: MacCompanionStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Approval Detail")
                    .font(.headline)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
            Divider()
            Form {
                Section("Verified Summary") {
                    LabeledContent("Summary", value: item.resource_summary)
                    LabeledContent("Status", value: item.status == "denied" ? "Declined" : item.status.capitalized)
                    if let gm = item.grant_mode, gm != "once" {
                        LabeledContent("Grant Mode", value: gm)
                    }
                    LabeledContent("Action", value: item.action)
                    LabeledContent("Target", value: item.destination)
                }
                Section("Security Proof") {
                    LabeledContent("Policy Revision", value: "v\(item.policy_revision)")
                    LabeledContent("Security Epoch", value: "\(item.security_epoch)")
                    if !item.operation_digest.isEmpty {
                        LabeledContent("Digest", value: String(item.operation_digest.prefix(18)) + "…")
                    }
                    if let decided = item.decided_at {
                        LabeledContent("Decided", value: MacDateFormatter.relative(decided))
                    } else if let created = item.created_at {
                        LabeledContent("Requested", value: MacDateFormatter.relative(created))
                    }
                }
                if let reason = item.agent_reported_reason, !reason.isEmpty {
                    Section("AI Note (Unverified)") {
                        Text(reason)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)

            if item.status == "expired", item.grant_policy?.recoverableWhenExpired == true {
                Divider()
                HStack {
                    Spacer()
                    Button {
                        Task {
                            await store.recoverExpiredReadLease(item, grantMode: .lease15m)
                            dismiss()
                        }
                    } label: {
                        Label("Allow Reads for 15 min", systemImage: "touchid")
                    }
                    .macPrimaryButtonStyle()
                }
                .padding(14)
            }
        }
        .frame(width: 380, height: 420)
    }
}

// MARK: - Activity View (Aligned with iOS LogsView)

struct MacActivityView: View {
    @ObservedObject var store: MacCompanionStore
    @State private var searchQuery = ""
    @State private var outcomeFilter: OutcomeFilter = .all
    @State private var selectedReceipt: MacReceiptItem?

    enum OutcomeFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case allowed = "Allowed"
        case blocked = "Stopped"

        var id: String { rawValue }
    }

    private var visibleReceipts: [MacReceiptItem] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.receipts.filter { r in
            if outcomeFilter == .blocked && r.stage != "blocked" { return false }
            if outcomeFilter == .allowed && r.stage == "blocked" { return false }
            if !q.isEmpty {
                let hay = [r.plain_summary, r.agent_name, r.adapter, r.action, r.destination]
                    .compactMap { $0?.lowercased() }
                    .joined(separator: " ")
                if !hay.contains(q) { return false }
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("Search activity", text: $searchQuery)
                        .textFieldStyle(.plain)
                    if !searchQuery.isEmpty {
                        Button {
                            searchQuery = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(Color(nsColor: .separatorColor).opacity(0.65), lineWidth: 0.75)
                )

                Picker("Outcome", selection: $outcomeFilter) {
                    ForEach(OutcomeFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 165)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if visibleReceipts.isEmpty {
                Group {
                    if !searchQuery.isEmpty {
                        ContentUnavailableView.search(text: searchQuery)
                    } else {
                        ContentUnavailableView {
                            Label(
                                outcomeFilter == .blocked ? "Nothing Stopped" : "No Activity Yet",
                                systemImage: outcomeFilter == .blocked ? "shield.checkered" : "clock.arrow.circlepath"
                            )
                        } description: {
                            Text(
                                outcomeFilter == .blocked
                                    ? "Stopped AI actions appear here."
                                    : "Everything your AI apps read or change appears here."
                            )
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(visibleReceipts) { r in
                    Button {
                        selectedReceipt = r
                    } label: {
                        MacLogRow(receipt: r)
                    }
                    .buttonStyle(.plain)
                }
                .listStyle(.inset)
                .scrollContentBackground(.hidden)
            }
        }
        .sheet(item: $selectedReceipt) { receipt in
            MacLogDetailSheet(receipt: receipt)
        }
    }
}

private struct MacLogRow: View {
    let receipt: MacReceiptItem

    private var isBlocked: Bool {
        receipt.stage == "blocked"
    }

    private var agentBrand: MacResolvedBrand {
        MacBrandCatalog.agent(clientType: receipt.agent_client_type, name: receipt.agent_name)
    }

    private var appBrand: MacResolvedBrand {
        MacBrandCatalog.app(provider: receipt.adapter, action: receipt.action, destination: receipt.destination)
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            MacAgentToAppBadge(agent: agentBrand, app: appBrand, size: 26)

            VStack(alignment: .leading, spacing: 3) {
                Text(receipt.plain_summary)
                    .font(.subheadline)
                    .foregroundStyle(.primary)
                    .lineLimit(2)

                HStack(spacing: 6) {
                    Label(isBlocked ? "Stopped" : "Allowed", systemImage: isBlocked ? "xmark.octagon.fill" : "checkmark.circle.fill")
                        .foregroundStyle(isBlocked ? .red : .green)
                    Text("·")
                    Text(receipt.action)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }

            Spacer()

            Text(MacDateFormatter.relative(receipt.created_at))
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
        .padding(.vertical, 4)
    }
}

private struct MacLogDetailSheet: View {
    let receipt: MacReceiptItem
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Activity Detail")
                    .font(.headline)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
            Divider()
            Form {
                Section("Summary") {
                    Text(receipt.plain_summary)
                        .textSelection(.enabled)
                    if let agent = receipt.agent_name {
                        LabeledContent("AI App", value: agent)
                    }
                    LabeledContent("Adapter", value: receipt.adapter)
                    LabeledContent("Action", value: receipt.action)
                    LabeledContent("Outcome", value: receipt.stage == "blocked" ? "Stopped" : "Completed")
                }

                Section("Details") {
                    if let dest = receipt.destination {
                        LabeledContent("Target", value: dest)
                    }
                    if let trace = receipt.trace_id {
                        LabeledContent("Reference", value: trace)
                            .textSelection(.enabled)
                    }
                    LabeledContent("Time", value: MacDateFormatter.relative(receipt.created_at))
                }

                if let resources = receipt.resources, !resources.isEmpty {
                    Section("Items") {
                        ForEach(resources, id: \.resourceId) { res in
                            LabeledContent(res.accessKind, value: res.displayLabel)
                        }
                    }
                }

                if let reason = receipt.agent_reported_reason, !reason.isEmpty {
                    Section("AI App Note") {
                        Text(reason)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 380, height: 420)
    }
}

// MARK: - This Mac View (Aligned with iOS DeviceView)

struct MacDeviceView: View {
    @ObservedObject var store: MacCompanionStore
    @ObservedObject private var updater: MacAppUpdater
    @State private var confirmPause = false
    @State private var confirmDisconnect = false
    @State private var showDiagnosticsSheet = false

    init(store: MacCompanionStore) {
        self.store = store
        self.updater = store.updater
    }

    private var statusColor: Color {
        if store.isPaused { return .red }
        if store.sseConnected { return .green }
        return .secondary
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color.glassgateAccent.opacity(0.12))
                        Image(systemName: "laptopcomputer")
                            .font(.title2.weight(.medium))
                            .foregroundStyle(Color.glassgateAccent)
                    }
                    .frame(width: 44, height: 44)
                    .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(Host.current().localizedName ?? "This Mac")
                            .font(.headline)
                        Text(store.friendlyServerHost)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }

                    Spacer()

                    MacStatusTag(
                        text: store.overallStatusLabel,
                        color: statusColor,
                        systemImage: store.overallStatusSymbol
                    )
                }
                .padding(.vertical, 4)
            }

            Section {
                HStack {
                    Label("Notifications", systemImage: "bell.badge.fill")
                    Spacer()
                    Text(store.notificationsAuthorized ? "On" : (store.sseConnected ? "Live" : "Standby"))
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(store.notificationsAuthorized || store.sseConnected ? .green : .secondary)
                }

                Toggle(
                    isOn: Binding(
                        get: { store.requireTouchID },
                        set: { store.setRequireTouchID($0) }
                    )
                ) {
                    Label("Require Touch ID", systemImage: "touchid")
                }
            } header: {
                Text("This Mac")
            }

            Section {
                if store.isInstanceLockedDown && !store.canRestoreInstance {
                    Label("Paused by your administrator", systemImage: "pause.circle.fill")
                        .foregroundStyle(.red)
                } else if store.isPaused {
                    Button {
                        Task { await store.triggerRestore() }
                    } label: {
                        Label("Resume AI with Touch ID", systemImage: "touchid")
                    }
                    .macPrimaryButtonStyle()
                } else if store.canPauseInstance || !store.activeOwnedSpaces.isEmpty {
                    Button(role: .destructive) {
                        confirmPause = true
                    } label: {
                        Label("Pause All AI Access", systemImage: "hand.raised.fill")
                    }
                } else {
                    Text("Only owners can pause AI access.")
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Emergency")
            } footer: {
                if !store.isPaused && !store.canPauseInstance && !store.activeOwnedSpaces.isEmpty {
                    Text("Immediately blocks all connected AI apps.")
                }
            }

            Section {
                Button {
                    showDiagnosticsSheet = true
                } label: {
                    HStack {
                        Label("Diagnostics & Server", systemImage: "wrench.and.screwdriver")
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    store.showRelinkSheet = true
                } label: {
                    Label("Switch Server…", systemImage: "link")
                }

                Button("Disconnect This Mac", role: .destructive) {
                    confirmDisconnect = true
                }
            }

            Section {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("glassgate v\(updater.currentVersionString)")
                            .font(.subheadline.weight(.medium))
                        Text(updateStatusSubtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let release = updater.availableRelease {
                        Button("Update to v\(release.version.displayString)…") {
                            updater.showUpdateSheet = true
                        }
                        .macPrimaryButtonStyle()
                        .controlSize(.small)
                    } else if case .checking = updater.state {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Button("Check Now") {
                            Task { await updater.checkForUpdates(userInitiated: true) }
                        }
                        .macSecondaryButtonStyle()
                        .controlSize(.small)
                    }
                }

                Toggle("Check for updates automatically", isOn: $updater.automaticChecksEnabled)
                Toggle("Include alpha & beta releases", isOn: $updater.includePrereleases)
            } header: {
                Text("Updates")
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
        .sheet(isPresented: $showDiagnosticsSheet) {
            MacDiagnosticsSheet(store: store)
        }
        .alert("Pause all AI access?", isPresented: $confirmPause) {
            Button("Pause All AI", role: .destructive) {
                Task { await store.triggerLockdown() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(
                store.canPauseInstance
                    ? "Every AI app on this server will be blocked until you resume with Touch ID or Face ID."
                    : "Every connected AI app will be blocked until you resume with Touch ID or Face ID."
            )
        }
        .alert("Disconnect this Mac?", isPresented: $confirmDisconnect) {
            Button("Disconnect Mac", role: .destructive) {
                Task { await store.disconnectMac() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes this Mac's pairing. You can connect again anytime.")
        }
    }
    private var updateStatusSubtitle: String {
        switch updater.state {
        case .checking:
            return "Checking GitHub Releases…"
        case .available(let release):
            return "Version \(release.version.displayString) is ready to install"
        case .downloading(_, let progress):
            return "Downloading (\(Int((progress * 100).rounded()))%)…"
        case .verifying:
            return "Verifying SHA-256 & code signature…"
        case .installing:
            return "Installing update…"
        case .upToDate(let date):
            let rel = RelativeDateTimeFormatter()
            rel.unitsStyle = .abbreviated
            return "Up to date · checked \(rel.localizedString(for: date, relativeTo: Date()))"
        case .readyForManualInstall(let release, _, _):
            return "Version \(release.version.displayString) available for download"
        case .error(let msg):
            return msg
        case .idle:
            if let last = updater.lastCheckedAt {
                let rel = RelativeDateTimeFormatter()
                rel.unitsStyle = .abbreviated
                return "Last checked \(rel.localizedString(for: last, relativeTo: Date()))"
            }
            return "Verified updates from GitHub Releases"
        }
    }
}

// MARK: - Software Update Sheet

struct MacUpdateSheet: View {
    @ObservedObject var updater: MacAppUpdater
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                BrandMarkView(size: 32)
                    .padding(8)
                    .background(
                        Color.glassgateAccent.opacity(0.11),
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                    )

                VStack(alignment: .leading, spacing: 3) {
                    Text(headerTitle)
                        .font(.headline)
                    Text(headerSubtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if let rel = activeRelease, rel.isPrerelease {
                    MacStatusTag(text: "Pre-release", color: .glassgateAccent)
                }
            }

            Divider()

            switch updater.state {
            case .checking:
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Checking GitHub Releases for updates…")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 20)

            case .upToDate:
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.title2)
                        .foregroundStyle(.green)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("You're on the latest version")
                            .font(.subheadline.weight(.semibold))
                        Text("glassgate v\(updater.currentVersionString) is up to date.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 12)

            case .available(let release):
                releaseNotesBlock(for: release)
                verificationBanner

            case .downloading(let release, let progress):
                releaseNotesBlock(for: release)
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView(value: progress)
                    Text("Downloading \(release.zipAssetName)… \(Int((progress * 100).rounded()))%")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

            case .verifying(let release):
                releaseNotesBlock(for: release)
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Verifying SHA-256 digest and code signature…")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

            case .installing:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Replacing Glassgate.app and relaunching…")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 16)

            case .readyForManualInstall(let release, _, let reason):
                releaseNotesBlock(for: release)
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(Color.glassgateAccent)
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .macContentCard(cornerRadius: 10)

            case .error(let message):
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))

            case .idle:
                Text("Check GitHub Releases for the latest signed Glassgate macOS build.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Divider()

            HStack(spacing: 10) {
                if let rel = activeRelease, let dmgURL = rel.dmgAssetURL {
                    Button("Download DMG") {
                        updater.openReleaseOrDownload(dmgURL)
                    }
                    .macSecondaryButtonStyle()
                    .disabled(updater.isBusy)
                }

                Spacer()

                Button(updater.isBusy ? "Working…" : "Close") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(updater.isBusy)

                switch updater.state {
                case .available(let release):
                    Button {
                        Task { await updater.installUpdate(release) }
                    } label: {
                        Label("Install & Relaunch", systemImage: "arrow.down.circle.fill")
                    }
                    .macPrimaryButtonStyle()

                case .readyForManualInstall(let release, let url, _):
                    Button {
                        updater.openReleaseOrDownload(url)
                        dismiss()
                    } label: {
                        Label(release.dmgAssetURL != nil ? "Download Installer" : "Open Release", systemImage: "arrow.up.forward.square")
                    }
                    .macPrimaryButtonStyle()

                case .upToDate, .idle, .error:
                    Button("Check Again") {
                        Task { await updater.checkForUpdates(userInitiated: true) }
                    }
                    .macPrimaryButtonStyle()

                default:
                    EmptyView()
                }
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private var activeRelease: MacReleaseInfo? {
        switch updater.state {
        case .available(let r),
             .downloading(let r, _),
             .verifying(let r),
             .installing(let r),
             .readyForManualInstall(let r, _, _):
            return r
        default:
            return updater.availableRelease
        }
    }

    private var headerTitle: String {
        switch updater.state {
        case .available, .downloading, .verifying, .installing, .readyForManualInstall:
            return "Update Available"
        case .checking:
            return "Checking for Updates"
        case .upToDate:
            return "glassgate is Up to Date"
        case .error:
            return "Update Failed"
        case .idle:
            return "Software Update"
        }
    }

    private var headerSubtitle: String {
        if let rel = activeRelease {
            return "v\(updater.currentVersionString) → v\(rel.version.displayString)"
        }
        return "Current version v\(updater.currentVersionString)"
    }

    @ViewBuilder
    private func releaseNotesBlock(for release: MacReleaseInfo) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(release.title)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if release.zipAssetSize > 0 {
                    Text(ByteCountFormatter.string(fromByteCount: release.zipAssetSize, countStyle: .file))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
            }

            ScrollView {
                Text(release.releaseNotes.isEmpty ? "See GitHub release for full notes." : release.releaseNotes)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(maxHeight: 150)
            .padding(10)
            .macContentCard(cornerRadius: 10)
        }
    }

    private var verificationBanner: some View {
        HStack(spacing: 6) {
            Image(systemName: "checkmark.shield.fill")
                .font(.caption)
                .foregroundStyle(.green)
            Text("SHA-256 checksum & code signature verified before install")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

private struct MacDiagnosticsSheet: View {
    @ObservedObject var store: MacCompanionStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Diagnostics & Server")
                    .font(.headline)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
            Divider()

            Form {
                Section("Connection") {
                    HStack {
                        Label("Live Stream (SSE)", systemImage: "bolt.horizontal.circle.fill")
                            .foregroundStyle(.primary, store.sseConnected ? .green : .secondary)
                        Spacer()
                        if store.sseConnected {
                            Text("Connected")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.green)
                        } else {
                            Button("Reconnect") {
                                store.reconnectLiveStream()
                            }
                        }
                    }

                    LabeledContent("Server", value: store.friendlyServerHost)
                    if let cockpitHost = store.friendlyWebCockpitHost {
                        LabeledContent("Web Cockpit", value: cockpitHost)
                    }
                    LabeledContent("Security Epoch", value: "\(store.securityEpoch)")

                    if store.isLoopbackServer {
                        LabeledContent("Transport", value: "Local Dev (Unencrypted)")
                    } else if let tls = store.currentPinnedTLS {
                        LabeledContent("TLS Leaf Pin") {
                            Text(String(tls.leafPin.prefix(24)) + "…")
                                .font(.caption.monospaced())
                                .foregroundStyle(.green)
                        }
                        if let inter = tls.intermediatePin {
                            LabeledContent("Intermediate Pin") {
                                Text(String(inter.prefix(24)) + "…")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Toggle(
                            "Strict Leaf Pinning",
                            isOn: Binding(
                                get: { tls.strictLeafMode },
                                set: { next in
                                    Task {
                                        if await store.authenticateForSensitiveAction(reason: "Update TLS pinning mode") {
                                            store.setStrictLeafPin(next)
                                        }
                                    }
                                }
                            )
                        )
                    }
                }

                Section("Tests & Pairing") {
                    Button {
                        Task {
                            await store.sendTestApproval()
                            dismiss()
                        }
                    } label: {
                        HStack {
                            Label("Send Test Approval", systemImage: "checkmark.shield.fill")
                            Spacer()
                            if store.isSendingTestApproval {
                                ProgressView().controlSize(.small)
                            }
                        }
                    }
                    .disabled(store.isSendingTestApproval)

                    Button {
                        dismiss()
                        store.showRelinkSheet = true
                    } label: {
                        Label("Switch Server…", systemImage: "link")
                    }
                }

                Section("Hardware Key") {
                    LabeledContent(
                        "Key Storage",
                        value: store.cryptoStore.usesSecureEnclave ? "Secure Enclave (P-256)" : "Keychain P-256"
                    )
                    if let fp = store.storedConfig?.fingerprint, !fp.isEmpty {
                        LabeledContent("Device Fingerprint") {
                            HStack(spacing: 8) {
                                Text(String(fp.prefix(22)) + "…")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Button {
                                    store.copyFingerprintToPasteboard()
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 390, height: 460)
    }
}

// MARK: - Re-link / Connect Self-Hosted Server Sheet

private struct MacRelinkSheet: View {
    @ObservedObject var store: MacCompanionStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                BrandMarkView(size: 24)
                Text("Connect Server")
                    .font(.headline)
                Spacer()
            }

            MacPairingFormCard(
                store: store,
                actionButtonTitle: "Connect Mac",
                onCancel: { dismiss() }
            )
        }
        .padding(20)
        .frame(width: 380)
    }
}
