import SwiftUI

struct ApprovalsInboxView: View {
    @ObservedObject var client: GlassgateClient
    var onRequestRepair: () -> Void = {}
    @State private var boxFilter: InboxFilter = .pending
    @State private var selectedDetailItem: ApprovalItem?
    @State private var selectedFlaggedTool: FirewallFlaggedTool?

    enum InboxFilter: String, CaseIterable, Identifiable {
        case pending = "Waiting"
        case history = "History"

        var id: String { rawValue }
    }

    private var filteredPending: [ApprovalItem] {
        client.pendingApprovals
    }

    private var filteredFlaggedTools: [FirewallFlaggedTool] {
        client.unlinkedFlaggedToolsForReview
    }

    private var filteredHistory: [ApprovalItem] {
        client.approvals.filter { $0.status != "pending" }
    }

    var body: some View {
        NavigationStack {
            List {
                if client.security.lockedDown {
                    Section {
                        VStack(alignment: .leading, spacing: 12) {
                            Label("All AI Access Paused", systemImage: "pause.circle.fill")
                                .font(.headline)
                                .foregroundStyle(.red)
                            Text(
                                client.canRestoreInstance
                                    ? "Your AI apps are paused until you resume with Face ID."
                                    : "Your administrator paused all AI access on this server."
                            )
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            if client.canRestoreInstance {
                                Button {
                                    Task { await client.triggerRestore() }
                                } label: {
                                    Label("Resume AI with Face ID", systemImage: "faceid")
                                        .font(.body.weight(.semibold))
                                        .frame(maxWidth: .infinity)
                                }
                                .primaryActionButtonStyle()
                            }
                        }
                        .padding(.vertical, 6)
                    }
                }

                if let err = client.lastError {
                    Section {
                        VStack(alignment: .leading, spacing: 12) {
                            Label {
                                Text(err)
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                                    .lineLimit(3)
                            } icon: {
                                Image(systemName: "wifi.exclamationmark")
                                    .foregroundStyle(.orange)
                            }

                            if client.isSessionExpired {
                                Button {
                                    onRequestRepair()
                                } label: {
                                    Label("Re-pair iPhone", systemImage: "qrcode.viewfinder")
                                        .font(.body.weight(.semibold))
                                        .frame(maxWidth: .infinity)
                                }
                                .primaryActionButtonStyle()
                            } else {
                                Button {
                                    Task { await client.refreshAll() }
                                } label: {
                                    Label("Try Again", systemImage: "arrow.clockwise")
                                        .font(.body.weight(.medium))
                                        .frame(maxWidth: .infinity)
                                }
                                .secondaryActionButtonStyle()
                            }
                        }
                        .padding(.vertical, 4)
                    }
                } else if let notice = client.statusNotice {
                    Section {
                        HStack(spacing: 10) {
                            Label(notice, systemImage: "checkmark.circle.fill")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.primary, .green)
                            Spacer()
                            Button {
                                client.statusNotice = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.footnote.weight(.semibold))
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

                Section {
                    Picker("Inbox View", selection: $boxFilter) {
                        Text(client.pendingApprovalsCount > 0 ? "Waiting (\(client.pendingApprovalsCount))" : "Waiting")
                            .tag(InboxFilter.pending)
                        Text("History").tag(InboxFilter.history)
                    }
                    .pickerStyle(.segmented)
                    .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                    .listRowBackground(Color.clear)
                }

                if boxFilter == .pending {
                    if !filteredFlaggedTools.isEmpty {
                        Section {
                            ForEach(filteredFlaggedTools) { tool in
                                Button {
                                    selectedFlaggedTool = tool
                                } label: {
                                    HStack(spacing: 12) {
                                        BrandLogoBadge(
                                            brand: BrandCatalog.app(provider: tool.provider, service: tool.connection_name),
                                            size: 36
                                        )
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text("Review Tool · \(tool.displayName)")
                                                .font(.body.weight(.semibold))
                                                .foregroundStyle(.primary)
                                                .lineLimit(1)
                                            Text(tool.connection_name ?? tool.provider.capitalized)
                                                .font(.footnote)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                            if let first = tool.firewall_findings?.first?.detail, !first.isEmpty {
                                                Text(first)
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(2)
                                            }
                                        }
                                        Spacer()
                                        StatusTag(text: "Review", color: .orange, systemImage: "exclamationmark.triangle.fill")
                                        Image(systemName: "chevron.right")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.tertiary)
                                    }
                                    .padding(.vertical, 4)
                                }
                                .buttonStyle(.plain)
                            }
                        } header: {
                            Text("Tool Safety Reviews")
                        } footer: {
                            Text("Safety Shield held these tools. Tap to inspect and allow or keep blocked.")
                        }
                    }

                    if filteredPending.isEmpty && filteredFlaggedTools.isEmpty {
                        Section {
                            ContentUnavailableView {
                                Label("All Clear", systemImage: "checkmark.shield.fill")
                                    .foregroundStyle(.green)
                            } description: {
                                Text("When an AI asks to make a change, it appears here.")
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 20)
                        }

                        if !filteredHistory.isEmpty {
                            Section("Recent") {
                                ForEach(filteredHistory.prefix(3)) { item in
                                    Button {
                                        selectedDetailItem = item
                                    } label: {
                                        ApprovalHistoryRow(item: item)
                                    }
                                    .buttonStyle(.plain)
                                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                        Button(role: .destructive) {
                                            Task { await client.deleteApproval(item) }
                                        } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                    }
                                }
                            }
                        }
                    } else if !filteredPending.isEmpty {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            ForEach(Array(filteredPending.enumerated()), id: \.element.id) { index, item in
                                ApprovalCardSection(
                                    item: item,
                                    client: client,
                                    isPrimaryCard: index == 0,
                                    now: context.date,
                                    onInspect: { selectedDetailItem = item }
                                )
                            }
                        }
                    }
                } else {
                    if filteredHistory.isEmpty {
                        Section {
                            ContentUnavailableView {
                                Label("No History Yet", systemImage: "clock.arrow.circlepath")
                            } description: {
                                Text("Past approvals and declined requests appear here.")
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                        }
                    } else {
                        Section("Past Requests") {
                            ForEach(filteredHistory) { item in
                                Button {
                                    selectedDetailItem = item
                                } label: {
                                    ApprovalHistoryRow(item: item)
                                }
                                .buttonStyle(.plain)
                                .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                    Button(role: .destructive) {
                                        Task { await client.deleteApproval(item) }
                                    } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Approvals")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    LiveStatusIndicator(
                        isLockedDown: client.security.lockedDown,
                        isConnected: client.sseConnected,
                        isConnecting: client.sseConnecting
                    )
                }
            }
            .refreshable {
                await client.refreshAll()
            }
            .sheet(item: $selectedDetailItem) { item in
                ApprovalDetailSheet(client: client, item: item)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $selectedFlaggedTool) { tool in
                FlaggedToolReviewSheet(client: client, tool: tool)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
        }
    }
}

private struct ApprovalCardSection: View {
    let item: ApprovalItem
    @ObservedObject var client: GlassgateClient
    let isPrimaryCard: Bool
    let now: Date
    let onInspect: () -> Void

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var selectedGrantMode: GrantMode?
    @State private var confirmProfileUpdate = false

    private var isSpaceOwner: Bool {
        guard let wsId = item.workspace_id,
              let ws = client.workspaces.first(where: { $0.id == wsId }) else {
            return true
        }
        return ws.isOwner
    }

    private var permittedModes: [GrantMode] {
        let raw = item.grant_policy?.permittedGrantModes ?? ["once"]
        let mapped = raw.compactMap { GrantMode(rawValue: $0) }.filter { mode in
            if mode == .profileAlways || mode == .trustConnection {
                return isSpaceOwner
            }
            return true
        }
        return mapped.isEmpty ? [.once] : mapped
    }

    private var defaultMode: GrantMode {
        if let raw = item.grant_policy?.defaultGrantMode, let m = GrantMode(rawValue: raw) {
            return m
        }
        return .once
    }

    private var effectiveMode: GrantMode {
        let chosen = selectedGrantMode ?? defaultMode
        return permittedModes.contains(chosen) ? chosen : defaultMode
    }

    private var canRecoverExpired: Bool {
        expiry.isExpired && (item.grant_policy?.recoverableWhenExpired ?? false)
    }

    private var isBusy: Bool {
        client.busyApprovalIDs.contains(item.id)
    }

    private var expiry: (text: String, isExpired: Bool, isUrgent: Bool) {
        GlassDateFormatter.countdown(until: item.expires_at, now: now)
    }

    private var agentBrand: ResolvedBrand {
        BrandCatalog.agent(
            clientType: item.agent_client_type,
            name: item.agent_name,
            isTest: item.action == "glassgate.test.approval"
        )
    }

    private var appBrand: ResolvedBrand {
        BrandCatalog.app(
            provider: item.trusted_facts?.provider,
            service: item.trusted_facts?.service,
            action: item.action,
            destination: item.destination
        )
    }

    private var summary: PlainApprovalSummary {
        PlainLanguageExplainer.approvalSummary(
            for: item,
            appName: appBrand.name,
            agentName: agentBrand.name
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
        Section {
            VStack(alignment: .leading, spacing: 14) {
                Button(action: onInspect) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 8) {
                            AgentToAppBadge(agent: agentBrand, app: appBrand, size: 36)
                            Spacer()
                            StatusTag(text: summary.scopeHint, color: .secondary)
                            if !expiry.text.isEmpty {
                                StatusTag(
                                    text: expiry.text.replacingOccurrences(of: " left", with: ""),
                                    color: expiry.isExpired ? .red : (expiry.isUrgent ? .orange : .secondary),
                                    systemImage: expiry.isExpired ? "clock.badge.xmark" : "clock"
                                )
                            }
                        }

                        VStack(alignment: .leading, spacing: 5) {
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
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.top, 2)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHint("Shows full details")

                if permittedModes.count > 1 && !expiry.isExpired {
                    Picker("Allow Duration", selection: Binding(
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
                    .pickerStyle(.menu)
                    .font(.subheadline.weight(.medium))
                    .tint(.accentColor)
                }

                if dynamicTypeSize.isAccessibilitySize {
                    VStack(spacing: 10) {
                        approveButton
                        declineButton
                    }
                } else {
                    HStack(spacing: 12) {
                        declineButton
                        approveButton
                    }
                }
            }
            .padding(.vertical, 6)
            .confirmationDialog(
                "Update shared Security Profile?",
                isPresented: $confirmProfileUpdate,
                titleVisibility: .visible
            ) {
                Button("Allow for \(item.profile_name ?? "Profile") (\(item.profile_agents_count ?? 1) agents)") {
                    Task { await client.approve(item: item, grantMode: .profileAlways) }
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
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button(role: .destructive) {
                    Task { await client.deny(item: item) }
                } label: {
                    Label("Decline", systemImage: "xmark")
                }
                .disabled(isBusy)
            }
        }
    }

    private var declineButton: some View {
        Button(role: .destructive) {
            Task { await client.deny(item: item) }
        } label: {
            Text("Decline")
                .font(.body.weight(.medium))
                .frame(maxWidth: .infinity)
        }
        .secondaryActionButtonStyle()
        .disabled(isBusy)
    }

    @ViewBuilder
    private var approveButton: some View {
        if canRecoverExpired {
            Button {
                Task { await client.recoverExpiredReadLease(item: item, grantMode: .lease15m) }
            } label: {
                HStack(spacing: 6) {
                    if isBusy {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    } else {
                        Image(systemName: "faceid")
                        Text("Allow Reads (15m)")
                    }
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .primaryActionButtonStyle()
            .disabled(isBusy)
        } else if isPrimaryCard && !expiry.isExpired {
            Button {
                if effectiveMode == .profileAlways && (item.profile_agents_count ?? 0) > 1 {
                    confirmProfileUpdate = true
                } else {
                    Task { await client.approve(item: item, grantMode: effectiveMode) }
                }
            } label: {
                approveLabel
            }
            .primaryActionButtonStyle()
            .disabled(isBusy || expiry.isExpired)
        } else {
            Button {
                if effectiveMode == .profileAlways && (item.profile_agents_count ?? 0) > 1 {
                    confirmProfileUpdate = true
                } else {
                    Task { await client.approve(item: item, grantMode: effectiveMode) }
                }
            } label: {
                approveLabel
            }
            .secondaryActionButtonStyle()
            .tint(expiry.isExpired ? .secondary : .accentColor)
            .disabled(isBusy || expiry.isExpired)
        }
    }

    private var approveLabel: some View {
        HStack(spacing: 6) {
            if isBusy {
                ProgressView()
                    .controlSize(.small)
                Text("Approving…")
            } else if expiry.isExpired {
                Image(systemName: "clock.badge.xmark")
                Text("Expired")
            } else {
                Image(systemName: "faceid")
                Text(
                    effectiveMode == .leaseCalls5
                        ? "Allow 5 calls"
                        : effectiveMode == .lease15m
                            ? "Allow 15m"
                            : effectiveMode == .lease1h
                                ? "Allow 1h"
                                : effectiveMode == .trustConnection
                                    ? "Trust App"
                                    : effectiveMode == .agentAlways || effectiveMode == .profileAlways || effectiveMode == .toolAlways
                                        ? "Always"
                                        : "Approve"
                )
            }
        }
        .font(.body.weight(.semibold))
        .frame(maxWidth: .infinity)
    }
}

private struct ApprovalHistoryRow: View {
    let item: ApprovalItem

    private var appBrand: ResolvedBrand {
        BrandCatalog.app(
            provider: item.trusted_facts?.provider,
            service: item.trusted_facts?.service,
            action: item.action,
            destination: item.destination
        )
    }

    private var statusMeta: (label: String, color: Color, symbol: String) {
        switch item.status {
        case "approved": return ("Approved", .green, "checkmark.circle.fill")
        case "denied": return ("Declined", .red, "xmark.circle.fill")
        case "expired": return ("Expired", .secondary, "clock")
        case "cancelled": return ("Cancelled", .secondary, "minus.circle")
        default: return (item.status.capitalized, .secondary, "circle")
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            BrandLogoBadge(brand: appBrand, size: 36)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.resource_summary)
                        .font(.body.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer()
                    Label(statusMeta.label, systemImage: statusMeta.symbol)
                        .labelStyle(.titleAndIcon)
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(statusMeta.color)
                        .lineLimit(1)
                }

                HStack(spacing: 5) {
                    if let agent = item.agent_name, !agent.isEmpty {
                        Text(agent)
                        Text("·")
                    }
                    Text(GlassDateFormatter.relative(item.decided_at ?? item.created_at ?? item.expires_at))
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

private struct ApprovalDetailSheet: View {
    @ObservedObject var client: GlassgateClient
    let item: ApprovalItem
    @Environment(\.dismiss) private var dismiss
    @State private var confirmDelete = false
    @State private var isDeleting = false
    @State private var showTechnicalDetails = false
    @State private var selectedGrantMode: GrantMode?

    private var isSpaceOwner: Bool {
        guard let wsId = item.workspace_id,
              let ws = client.workspaces.first(where: { $0.id == wsId }) else {
            return true
        }
        return ws.isOwner
    }

    private var permittedModes: [GrantMode] {
        let raw = item.grant_policy?.permittedGrantModes ?? ["once"]
        let mapped = raw.compactMap { GrantMode(rawValue: $0) }.filter { mode in
            if mode == .profileAlways || mode == .trustConnection {
                return isSpaceOwner
            }
            return true
        }
        return mapped.isEmpty ? [.once] : mapped
    }

    private var defaultMode: GrantMode {
        if let raw = item.grant_policy?.defaultGrantMode, let m = GrantMode(rawValue: raw) {
            return m
        }
        return .once
    }

    private var effectiveMode: GrantMode {
        let chosen = selectedGrantMode ?? defaultMode
        return permittedModes.contains(chosen) ? chosen : defaultMode
    }

    private var isBusy: Bool {
        client.busyApprovalIDs.contains(item.id)
    }

    private var isExpired: Bool {
        GlassDateFormatter.countdown(until: item.expires_at).isExpired
    }

    private var agentBrand: ResolvedBrand {
        BrandCatalog.agent(
            clientType: item.agent_client_type,
            name: item.agent_name,
            isTest: item.action == "glassgate.test.approval"
        )
    }

    private var appBrand: ResolvedBrand {
        BrandCatalog.app(
            provider: item.trusted_facts?.provider,
            service: item.trusted_facts?.service,
            action: item.action,
            destination: item.destination
        )
    }

    private var summary: PlainApprovalSummary {
        PlainLanguageExplainer.approvalSummary(
            for: item,
            appName: appBrand.name,
            agentName: agentBrand.name
        )
    }

    private var statusText: String {
        switch item.status {
        case "pending": return "Waiting for your decision"
        case "approved": return "Approved"
        case "denied": return "Declined"
        case "expired": return "Expired"
        case "cancelled": return "Cancelled"
        default: return item.status.capitalized
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        AgentToAppBadge(agent: agentBrand, app: appBrand, size: 38)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(summary.title)
                                .font(.headline)
                            Text("\(agentBrand.name) → \(appBrand.name)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        StatusTag(text: summary.scopeHint, color: .secondary)
                    }
                    .padding(.vertical, 4)

                    Text(summary.plainExplanation)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } header: {
                    Text("What This Means")
                }

                if item.status == "pending" && !isExpired {
                    Section {
                        if permittedModes.count > 1 {
                            Picker("Allow Duration", selection: Binding(
                                get: { effectiveMode },
                                set: { selectedGrantMode = $0 }
                            )) {
                                ForEach(permittedModes, id: \.rawValue) { mode in
                                    Text(mode.label(for: item.grant_policy?.accessMode, appName: appBrand.name)).tag(mode)
                                }
                            }
                            .pickerStyle(.menu)
                            .font(.subheadline.weight(.medium))
                            .tint(.accentColor)
                        }
                        HStack(spacing: 12) {
                            Button(role: .destructive) {
                                Task {
                                    await client.deny(item: item)
                                    dismiss()
                                }
                            } label: {
                                Text("Decline")
                                    .font(.body.weight(.medium))
                                    .frame(maxWidth: .infinity)
                            }
                            .secondaryActionButtonStyle()
                            .disabled(isBusy)

                            Button {
                                Task {
                                    await client.approve(item: item, grantMode: effectiveMode)
                                    dismiss()
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    if isBusy {
                                        ProgressView().controlSize(.small)
                                        Text("Approving…")
                                    } else {
                                        Image(systemName: "faceid")
                                        Text(
                                            effectiveMode == .leaseCalls5
                                                ? "Allow 5 calls"
                                                : effectiveMode == .lease15m
                                                    ? "Allow 15m"
                                                    : effectiveMode == .lease1h
                                                        ? "Allow 1h"
                                                        : effectiveMode == .trustConnection
                                                            ? "Trust App"
                                                            : effectiveMode == .agentAlways || effectiveMode == .profileAlways || effectiveMode == .toolAlways
                                                                ? "Always"
                                                                : "Approve"
                                        )
                                    }
                                }
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                            }
                            .primaryActionButtonStyle()
                            .disabled(isBusy)
                        }
                        .padding(.vertical, 4)
                    }
                } else if (item.status == "expired" || isExpired), item.grant_policy?.recoverableWhenExpired == true {
                    Section {
                        Button {
                            Task {
                                await client.recoverExpiredReadLease(item: item, grantMode: .lease15m)
                                dismiss()
                            }
                        } label: {
                            Label("Allow Reads for 15 min", systemImage: "faceid")
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .primaryActionButtonStyle()
                        .disabled(isBusy)
                    }
                }

                Section {
                    AdaptiveFactRow(label: "AI App", value: agentBrand.name)
                    AdaptiveFactRow(label: "Service", value: appBrand.name)
                    AdaptiveFactRow(label: "Status", value: statusText)
                    if !item.destination.isEmpty && item.destination != "glassgate.local" {
                        AdaptiveFactRow(label: "Target", value: item.destination)
                    }
                    if let repo = item.trusted_facts?.repo ?? item.trusted_facts?.repoSlug, !repo.isEmpty {
                        AdaptiveFactRow(label: "Repository", value: repo)
                    }
                    if let branch = item.trusted_facts?.branch, !branch.isEmpty {
                        AdaptiveFactRow(label: "Branch", value: branch, isMonospaced: true)
                    }
                    if let preview = item.trusted_facts?.messagePreview ?? item.trusted_facts?.title, !preview.isEmpty {
                        AdaptiveFactRow(label: "Preview", value: preview)
                    }
                    if let impacts = item.trusted_facts?.plainImpacts, !impacts.isEmpty {
                        AdaptiveFactRow(label: "Impact", value: impacts.joined(separator: " · "))
                    }
                } header: {
                    Text("Verified Facts")
                } footer: {
                    Text("Verified directly by glassgate from the request.")
                }

                if let reason = item.agent_reported_reason, !reason.isEmpty {
                    Section {
                        Text(reason)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    } header: {
                        Text("AI Note (Unverified)")
                    } footer: {
                        Text("Written by \(agentBrand.name). Do not rely on this alone to approve.")
                    }
                }

                Section {
                    DisclosureGroup("Technical Details", isExpanded: $showTechnicalDetails) {
                        CopyableFactRow(label: "Action", value: item.action)
                        AdaptiveFactRow(label: "Policy Revision", value: "v\(item.policy_revision)")
                        AdaptiveFactRow(label: "Security Epoch", value: "\(item.security_epoch)")
                        CopyableFactRow(
                            label: "Digest",
                            value: item.operation_digest,
                            displayValue: String(item.operation_digest.prefix(16)) + "…"
                        )
                        if let fp = item.key_fingerprint, !fp.isEmpty {
                            CopyableFactRow(
                                label: "Signing Key",
                                value: fp,
                                displayValue: String(fp.prefix(18)) + "…"
                            )
                        }
                        if let decided = item.decided_at {
                            AdaptiveFactRow(label: "Decided", value: GlassDateFormatter.relative(decided))
                        } else if let created = item.created_at {
                            AdaptiveFactRow(label: "Requested", value: GlassDateFormatter.relative(created))
                        }
                    }
                } footer: {
                    if showTechnicalDetails {
                        Text("Tap Action, Digest, or Signing Key to copy the full value.")
                    }
                }

                Section {
                    Button(role: .destructive) {
                        if item.status == "pending" {
                            confirmDelete = true
                        } else {
                            isDeleting = true
                            Task {
                                await client.deleteApproval(item)
                                isDeleting = false
                                dismiss()
                            }
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if isDeleting {
                                ProgressView()
                            } else {
                                Label(
                                    item.status == "pending" ? "Cancel & Delete Request" : "Delete Request",
                                    systemImage: "trash"
                                )
                                .font(.body.weight(.medium))
                            }
                            Spacer()
                        }
                    }
                    .disabled(isDeleting)
                    .confirmationDialog(
                        "Delete this pending request?",
                        isPresented: $confirmDelete,
                        titleVisibility: .visible
                    ) {
                        Button("Cancel & Delete", role: .destructive) {
                            isDeleting = true
                            Task {
                                await client.deleteApproval(item)
                                isDeleting = false
                                dismiss()
                            }
                        }
                        Button("Keep", role: .cancel) {}
                    } message: {
                        Text("This declines the pending action and removes it from your inbox.")
                    }
                }
            }
            .navigationTitle("Request Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
