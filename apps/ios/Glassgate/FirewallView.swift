import SwiftUI

struct FirewallView: View {
    @ObservedObject var client: GlassgateClient
    @State private var selectedEvent: FirewallEventItem?
    @State private var selectedHarness: HarnessSummary?
    @State private var selectedSpace: WorkspaceSummary?
    @State private var selectedFlaggedTool: FirewallFlaggedTool?

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var overview: FirewallOverview? {
        client.firewallOverview
    }

    private var activeHarnesses: [HarnessSummary] {
        client.harnesses.filter { $0.status == "active" }
    }

    private var primaryWorkspace: WorkspaceSummary? {
        client.workspaces.first
    }

    private var filteredFlaggedTools: [FirewallFlaggedTool] {
        overview?.flaggedTools ?? []
    }

    private var filteredEvents: [FirewallEventItem] {
        overview?.recentEvents ?? []
    }

    private var statusInfo: (title: String, color: Color, symbol: String, subtitle: String) {
        if client.security.lockedDown {
            return ("Paused", .red, "pause.circle.fill", "All AI access is paused")
        }
        guard let ov = overview else {
            return ("Checking", .secondary, "shield", "Loading protection status…")
        }
        let appCount = ov.coverage.activeConnectionsCount
        let watching = appCount > 0
            ? "Watching \(appCount) connected app\(appCount == 1 ? "" : "s")"
            : "Ready when you connect apps"
        if ov.enabledSpacesCount == 0 {
            return ("Off", .secondary, "shield.slash", "Turn on protection in glassgate Web")
        }
        switch ov.activeMode {
        case "audit_only":
            return ("Monitoring", .orange, "eye.circle.fill", watching)
        default:
            return ("Protected", .green, "checkmark.shield.fill", watching)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                // Minimal, Plain-Language Protection Card
                Section {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(spacing: 12) {
                            Image(systemName: statusInfo.symbol)
                                .font(.title2)
                                .foregroundStyle(statusInfo.color)
                                .frame(width: 42, height: 42)
                                .background(statusInfo.color.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: 3) {
                                Text("Safety Shield")
                                    .font(.headline)
                                Text(statusInfo.subtitle)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            }

                            Spacer(minLength: 8)

                            StatusTag(text: statusInfo.title, color: statusInfo.color)
                        }

                        if let ov = overview {
                            Divider()

                            if dynamicTypeSize.isAccessibilitySize {
                                VStack(spacing: 10) {
                                    AdaptiveFactRow(label: "Checked", value: "\(ov.summary.totalCalls)")
                                    AdaptiveFactRow(
                                        label: "Stopped",
                                        value: "\(ov.summary.blockedCount)",
                                        valueColor: ov.summary.blockedCount > 0 ? .red : .secondary
                                    )
                                    AdaptiveFactRow(
                                        label: "Hidden",
                                        value: "\(ov.summary.redactedCount)",
                                        valueColor: ov.summary.redactedCount > 0 ? .orange : .secondary
                                    )
                                }
                            } else {
                                HStack(spacing: 0) {
                                    FirewallMetricCell(
                                        value: "\(ov.summary.totalCalls)",
                                        label: "Checked",
                                        tint: .primary
                                    )
                                    Divider().frame(height: 30)
                                    FirewallMetricCell(
                                        value: "\(ov.summary.blockedCount)",
                                        label: "Stopped",
                                        tint: ov.summary.blockedCount > 0 ? .red : .secondary
                                    )
                                    Divider().frame(height: 30)
                                    FirewallMetricCell(
                                        value: "\(ov.summary.redactedCount)",
                                        label: "Hidden",
                                        tint: ov.summary.redactedCount > 0 ? .orange : .secondary
                                    )
                                }
                            }
                        }
                    }
                    .padding(.vertical, 6)
                } footer: {
                    Text("Screens AI requests for hidden attacks and hides private keys or passwords. Activity over the last 30 days.")
                }

                // Connected AI Apps & Quick Profile Switching
                if !activeHarnesses.isEmpty {
                    Section {
                        ForEach(activeHarnesses) { harness in
                            Button {
                                selectedHarness = harness
                            } label: {
                                HarnessControlRow(harness: harness)
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        Text("AI Apps")
                    } footer: {
                        Text("Tap any AI app to change its access level or pause it.")
                    }
                }

                // Safety Limits
                if let ws = primaryWorkspace {
                    Section {
                        Button {
                            selectedSpace = ws
                        } label: {
                            SpaceSafetyRow(workspace: ws)
                        }
                        .buttonStyle(.plain)
                    } header: {
                        Text("Safety Limits")
                    } footer: {
                        Text("Set a safety ceiling to restrict writes across all connected AI apps.")
                    }
                }

                // Flagged Tools (only shown when attention is needed)
                if !filteredFlaggedTools.isEmpty {
                    Section {
                        ForEach(filteredFlaggedTools) { tool in
                            Button {
                                selectedFlaggedTool = tool
                            } label: {
                                HStack(spacing: 12) {
                                    BrandLogoBadge(
                                        brand: BrandCatalog.app(provider: tool.provider, service: tool.connection_name),
                                        size: 32
                                    )
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(tool.displayName)
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(tool.connection_name ?? tool.provider.capitalized)
                                            .font(.footnote)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    StatusTag(
                                        text: tool.firewall_status == "blocked" ? "Blocked" : "Review",
                                        color: tool.firewall_status == "blocked" ? .red : .orange,
                                        systemImage: tool.firewall_status == "blocked" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill"
                                    )
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                        .accessibilityHidden(true)
                                }
                                .padding(.vertical, 2)
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        Text("Needs Attention")
                    } footer: {
                        Text("Tap a flagged tool to see why Safety Shield held it and allow or keep it blocked.")
                    }
                }

                // Recent Checks (plain language on main page; technical info inside detail sheet)
                Section("Recent Checks") {
                    if filteredEvents.isEmpty {
                        ContentUnavailableView {
                            Label("All Quiet", systemImage: "checkmark.shield")
                                .foregroundStyle(.green)
                        } description: {
                            Text("Stopped threats and hidden secrets appear here.")
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 16)
                    } else {
                        ForEach(filteredEvents) { ev in
                            Button {
                                selectedEvent = ev
                            } label: {
                                FirewallEventRow(event: ev)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Safety")
            .refreshable {
                await client.refreshAll()
            }
            .sheet(item: $selectedHarness) { harness in
                HarnessControlSheet(client: client, harness: harness)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $selectedSpace) { space in
                SpaceSafetySheet(client: client, workspace: space)
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $selectedFlaggedTool) { tool in
                FlaggedToolReviewSheet(client: client, tool: tool)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $selectedEvent) { ev in
                FirewallEventDetailSheet(event: ev)
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
            }
        }
    }
}

struct FlaggedToolReviewSheet: View {
    @ObservedObject var client: GlassgateClient
    let tool: FirewallFlaggedTool
    @Environment(\.dismiss) private var dismiss
    @State private var busyDecision: String?
    @State private var showTechnicalDetails = false

    private var isBlocked: Bool {
        tool.firewall_status == "blocked"
    }

    private var reasonHeadline: String {
        switch tool.firewall_status {
        case "schema_mutated":
            return "This tool's definition changed after you connected it."
        case "blocked":
            return "You chose to keep this tool blocked. AI apps cannot call it."
        default:
            return "Safety Shield spotted suspicious instructions in this tool's definition and disabled it."
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        BrandLogoBadge(
                            brand: BrandCatalog.app(provider: tool.provider, service: tool.connection_name),
                            size: 42
                        )
                        VStack(alignment: .leading, spacing: 3) {
                            Text(tool.displayName)
                                .font(.headline)
                            Text(tool.connection_name ?? tool.provider.capitalized)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        StatusTag(
                            text: isBlocked ? "Blocked" : "Review",
                            color: isBlocked ? .red : .orange
                        )
                    }
                    .padding(.vertical, 4)

                    Text(reasonHeadline)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                if let findings = tool.firewall_findings, !findings.isEmpty {
                    Section("Why It Was Flagged") {
                        ForEach(Array(findings.enumerated()), id: \.offset) { _, f in
                            VStack(alignment: .leading, spacing: 4) {
                                if let code = f.code, !code.isEmpty {
                                    Text(code.replacingOccurrences(of: "_", with: " ").capitalized)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.orange)
                                }
                                Text(f.detail ?? "Suspicious metadata detected.")
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section {
                    DisclosureGroup("Technical Details", isExpanded: $showTechnicalDetails) {
                        CopyableFactRow(label: "Tool Name", value: tool.rawToolName)
                        AdaptiveFactRow(label: "Provider", value: tool.provider)
                        AdaptiveFactRow(label: "Status", value: tool.firewall_status, isMonospaced: true)
                        if let desc = tool.description, !desc.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Tool Description")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                Text(desc)
                                    .font(.footnote)
                                    .foregroundStyle(.primary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section {
                    Button {
                        busyDecision = "approve"
                        Task {
                            await client.reviewFlaggedTool(tool: tool, decision: "approve")
                            busyDecision = nil
                            dismiss()
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if busyDecision == "approve" {
                                ProgressView()
                            } else {
                                Label("Allow Tool with Face ID", systemImage: "faceid")
                                    .font(.body.weight(.semibold))
                            }
                            Spacer()
                        }
                    }
                    .disabled(busyDecision != nil)
                    .primaryActionButtonStyle()

                    if !isBlocked {
                        Button(role: .destructive) {
                            busyDecision = "block"
                            Task {
                                await client.reviewFlaggedTool(tool: tool, decision: "block")
                                busyDecision = nil
                                dismiss()
                            }
                        } label: {
                            HStack {
                                Spacer()
                                if busyDecision == "block" {
                                    ProgressView()
                                } else {
                                    Text("Keep Blocked")
                                        .font(.body.weight(.medium))
                                }
                                Spacer()
                            }
                        }
                        .disabled(busyDecision != nil)
                    }
                } footer: {
                    Text("Allowing this tool makes \"\(tool.rawToolName)\" available to your connected AI apps.")
                }
            }
            .navigationTitle("Review Tool")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

private struct HarnessControlRow: View {
    let harness: HarnessSummary

    private var brand: ResolvedBrand {
        BrandCatalog.agent(clientType: harness.client_type, name: harness.name)
    }

    private var profileLabel: String {
        if let binding = harness.effective_binding {
            if !binding.enabled { return "No Access" }
            if let pname = binding.profile_name, !pname.isEmpty { return pname }
            switch binding.preset {
            case "read-only": return "View Only"
            case "balanced": return "Ask First"
            default: return "Custom"
            }
        }
        return "No Access"
    }

    var body: some View {
        HStack(spacing: 12) {
            BrandLogoBadge(brand: brand, size: 36)

            VStack(alignment: .leading, spacing: 3) {
                Text(harness.name)
                    .font(.body.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(profileLabel)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
        }
        .padding(.vertical, 2)
    }
}

private struct HarnessControlSheet: View {
    @ObservedObject var client: GlassgateClient
    let harness: HarnessSummary
    @Environment(\.dismiss) private var dismiss
    @State private var confirmRevoke = false
    @State private var showTechnicalDetails = false

    private var liveHarness: HarnessSummary {
        client.harnesses.first(where: { $0.id == harness.id }) ?? harness
    }

    private var brand: ResolvedBrand {
        BrandCatalog.agent(clientType: liveHarness.client_type, name: liveHarness.name)
    }

    /// The single Space this AI app is assigned to (Step 1).
    private var selectedWorkspace: WorkspaceSummary? {
        if let activeID = liveHarness.active_workspace_id,
           let ws = client.workspaces.first(where: { $0.id == activeID }) {
            return ws
        }
        if let effID = liveHarness.effective_workspace_id,
           let ws = client.workspaces.first(where: { $0.id == effID }) {
            return ws
        }
        return client.workspaces.first
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        BrandLogoBadge(brand: brand, size: 42)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(liveHarness.name)
                                .font(.headline)
                            Text(liveHarness.last_seen_at.map { "Last active \(GlassDateFormatter.relative($0))" } ?? "Connected")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                // Pick the Security Profile
                if let ws = selectedWorkspace {
                    let binding = liveHarness.bindings.first(where: { $0.workspace_id == ws.id && $0.enabled })

                    Section {
                        if !ws.profiles.isEmpty {
                            Picker("Profile", selection: Binding(
                                get: { binding?.profile_id ?? ws.profiles.first?.id ?? "" },
                                set: { nextProfileID in
                                    Task {
                                        await client.updateHarnessProfile(
                                            harnessID: liveHarness.id,
                                            workspaceID: ws.id,
                                            profileID: nextProfileID,
                                            enabled: true
                                        )
                                    }
                                }
                            )) {
                                ForEach(ws.profiles) { prof in
                                    Text(prof.name).tag(prof.id)
                                }
                            }
                            .pickerStyle(.inline)
                            .labelsHidden()
                        } else {
                            Picker("Profile", selection: Binding(
                                get: { binding?.preset ?? "balanced" },
                                set: { nextPreset in
                                    Task {
                                        await client.updateHarnessProfile(
                                            harnessID: liveHarness.id,
                                            workspaceID: ws.id,
                                            preset: nextPreset,
                                            enabled: true
                                        )
                                    }
                                }
                            )) {
                                Text("View Only").tag("read-only")
                                Text("Ask First").tag("balanced")
                            }
                            .pickerStyle(.inline)
                            .labelsHidden()
                        }
                    } header: {
                        Text("Security Profile")
                    } footer: {
                        let desc = PlainLanguageExplainer.profileDescription(
                            preset: binding?.preset ?? ws.profiles.first(where: { $0.id == binding?.profile_id })?.base_preset,
                            name: binding?.profile_name ?? ws.name
                        )
                        Text(desc)
                    }
                }

                Section {
                    DisclosureGroup("Technical Details", isExpanded: $showTechnicalDetails) {
                        AdaptiveFactRow(label: "Client Type", value: liveHarness.client_type, isMonospaced: true)
                        AdaptiveFactRow(label: "Routing Mode", value: liveHarness.routing_mode, isMonospaced: true)
                        CopyableFactRow(label: "App ID", value: liveHarness.id)
                    }
                }

                Section {
                    Button("Disconnect \(liveHarness.name)", role: .destructive) {
                        confirmRevoke = true
                    }
                    .confirmationDialog(
                        "Disconnect \(liveHarness.name)?",
                        isPresented: $confirmRevoke,
                        titleVisibility: .visible
                    ) {
                        Button("Disconnect", role: .destructive) {
                            Task {
                                await client.revokeHarness(harnessID: liveHarness.id)
                                dismiss()
                            }
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("\(liveHarness.name) will immediately lose access.")
                    }
                }
            }
            .navigationTitle("AI App Access")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

private struct SpaceSafetyRow: View {
    let workspace: WorkspaceSummary

    private var meta: (label: String, color: Color) {
        if workspace.suspended {
            return ("Paused", .red)
        }
        switch workspace.safety_ceiling {
        case "read_only": return ("View Only", .orange)
        case "ask_writes": return ("Ask on Changes", .accentColor)
        default: return ("Normal", .secondary)
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            Text("Safety Ceiling")
                .font(.body.weight(.medium))
                .foregroundStyle(.primary)

            Spacer()

            Text(meta.label)
                .font(.subheadline.weight(meta.color == .secondary ? .regular : .medium))
                .foregroundStyle(meta.color)

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
        }
        .padding(.vertical, 2)
    }
}

private struct SpaceSafetySheet: View {
    @ObservedObject var client: GlassgateClient
    let workspace: WorkspaceSummary
    @Environment(\.dismiss) private var dismiss

    private var liveSpace: WorkspaceSummary {
        client.workspaces.first(where: { $0.id == workspace.id }) ?? workspace
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("Safety Limit", selection: Binding(
                        get: { liveSpace.safety_ceiling },
                        set: { next in
                            Task {
                                await client.updateWorkspaceSafety(
                                    workspaceID: liveSpace.id,
                                    safetyCeiling: next
                                )
                            }
                        }
                    )) {
                        Text("Normal").tag("none")
                        Text("Always Ask Before Changes").tag("ask_writes")
                        Text("View Only").tag("read_only")
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                    .disabled(!liveSpace.isOwner)
                } header: {
                    Text("Safety Limit")
                } footer: {
                    Text(PlainLanguageExplainer.safetyCeilingDescription(liveSpace.safety_ceiling))
                }

                Section {
                    Toggle("Pause All AI Access", isOn: Binding(
                        get: { liveSpace.suspended },
                        set: { paused in
                            Task {
                                await client.updateWorkspaceSafety(
                                    workspaceID: liveSpace.id,
                                    suspended: paused
                                )
                            }
                        }
                    ))
                    .tint(.red)
                    .disabled(!liveSpace.isOwner)
                } footer: {
                    Text(
                        liveSpace.isOwner
                            ? "Temporarily blocks all AI requests. Resuming needs Face ID."
                            : "Only owners can change safety limits or pause AI access."
                    )
                }
            }
            .navigationTitle("Safety Limit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

private struct FirewallMetricCell: View {
    let value: String
    let label: String
    let tint: Color

    var body: some View {
        VStack(spacing: 3) {
            Text(value)
                .font(.title3.monospacedDigit().bold())
                .foregroundStyle(tint)
            Text(label)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}

private struct FirewallEventRow: View {
    let event: FirewallEventItem

    private var outcomeMeta: (label: String, color: Color, symbol: String) {
        switch event.outcome {
        case "block": return ("Stopped", .red, "xmark.octagon.fill")
        case "require_approval": return ("Asked", .orange, "hand.raised.fill")
        case "allow_redacted": return ("Hidden", .orange, "eye.slash.fill")
        default: return ("Safe", .green, "checkmark.circle.fill")
        }
    }

    private var plainTitle: String {
        switch event.outcome {
        case "block": return "Stopped suspicious request"
        case "allow_redacted": return "Hid sensitive info"
        case "require_approval": return "Held for approval"
        default: return "Checked action"
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            BrandLogoBadge(
                brand: BrandCatalog.app(provider: event.provider),
                size: 36
            )

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(plainTitle)
                        .font(.body.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer()
                    StatusTag(text: outcomeMeta.label, color: outcomeMeta.color, systemImage: outcomeMeta.symbol)
                }

                Text(GlassDateFormatter.relative(event.created_at))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

private struct FirewallEventDetailSheet: View {
    let event: FirewallEventItem
    @Environment(\.dismiss) private var dismiss
    @State private var showTechnicalDetails = false

    private var summary: (title: String, plainExplanation: String) {
        PlainLanguageExplainer.firewallEventSummary(for: event)
    }

    private var outcomeLabel: String {
        switch event.outcome {
        case "block": return "Stopped"
        case "require_approval": return "Asked for Approval"
        case "allow_redacted": return "Hid Sensitive Info"
        default: return "Safe"
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section("What Happened") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(summary.title)
                            .font(.headline)
                        Text(summary.plainExplanation)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, 2)
                }

                Section("Summary") {
                    AdaptiveFactRow(label: "Result", value: outcomeLabel)
                    AdaptiveFactRow(label: "Time", value: GlassDateFormatter.relative(event.created_at))
                }

                Section {
                    DisclosureGroup("Technical Details", isExpanded: $showTechnicalDetails) {
                        AdaptiveFactRow(label: "Stage", value: event.stage == "after_execute" ? "After Execution" : "Before Execution")
                        if let hook = event.hook_id, !hook.isEmpty {
                            CopyableFactRow(label: "Rule", value: hook)
                        }
                        if let score = event.score {
                            AdaptiveFactRow(label: "Risk Score", value: String(format: "%.0f%%", score * 100))
                        }
                        AdaptiveFactRow(label: "Latency", value: "\(event.latency_ms) ms")
                        AdaptiveFactRow(label: "Engine", value: event.provider, isMonospaced: true)
                        if let model = event.model, !model.isEmpty {
                            CopyableFactRow(label: "Model", value: model)
                        }
                        if let trace = event.trace_id, !trace.isEmpty {
                            CopyableFactRow(label: "Trace ID", value: trace)
                        }
                    }
                }
            }
            .navigationTitle("Check Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
