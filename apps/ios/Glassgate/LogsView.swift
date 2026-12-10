import SwiftUI

struct LogsView: View {
    @ObservedObject var client: GlassgateClient
    @State private var selectedReceipt: ReceiptItem?
    @State private var filterBlockedOnly = false
    @State private var searchQuery = ""

    private var visibleReceipts: [ReceiptItem] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return client.receipts.filter { r in
            if filterBlockedOnly && r.stage != "blocked" {
                return false
            }
            if !q.isEmpty {
                let haystack = [
                    r.plain_summary,
                    r.agent_name,
                    r.adapter,
                    r.action,
                    r.destination
                ]
                .compactMap { $0?.lowercased() }
                .joined(separator: " ")
                if !haystack.contains(q) {
                    return false
                }
            }
            return true
        }
    }

    private var hasActiveFilter: Bool {
        filterBlockedOnly
    }

    var body: some View {
        NavigationStack {
            List {
                if visibleReceipts.isEmpty {
                    Section {
                        if !searchQuery.isEmpty {
                            ContentUnavailableView.search(text: searchQuery)
                                .padding(.vertical, 16)
                        } else {
                            ContentUnavailableView {
                                Label(
                                    filterBlockedOnly ? "Nothing Stopped" : "No Activity Yet",
                                    systemImage: filterBlockedOnly ? "shield.checkered" : "clock.arrow.circlepath"
                                )
                            } description: {
                                Text(
                                    filterBlockedOnly
                                        ? "Stopped AI actions appear here."
                                        : "Everything your AI apps read or change appears here."
                                )
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                        }
                    }
                } else {
                    Section {
                        ForEach(visibleReceipts) { r in
                            Button {
                                selectedReceipt = r
                            } label: {
                                LogRow(receipt: r)
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        if hasActiveFilter {
                            Text("Stopped")
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Activity")
            .searchable(text: $searchQuery, prompt: "Search activity")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Picker("Show", selection: $filterBlockedOnly) {
                            Text("All Activity").tag(false)
                            Text("Stopped Only").tag(true)
                        }
                    } label: {
                        Label(
                            "Filter",
                            systemImage: hasActiveFilter
                                ? "line.3.horizontal.decrease.circle.fill"
                                : "line.3.horizontal.decrease.circle"
                        )
                    }
                }
            }
            .refreshable {
                await client.refreshAll()
            }
            .sheet(item: $selectedReceipt) { r in
                LogDetailSheet(receipt: r)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
        }
    }
}

private struct LogRow: View {
    let receipt: ReceiptItem

    private var isBlocked: Bool {
        receipt.stage == "blocked"
    }

    private var appBrand: ResolvedBrand {
        BrandCatalog.app(
            provider: receipt.adapter,
            action: receipt.action,
            destination: receipt.destination
        )
    }

    private var agentBrand: ResolvedBrand? {
        guard receipt.agent_name != nil || receipt.agent_client_type != nil else { return nil }
        return BrandCatalog.agent(
            clientType: receipt.agent_client_type,
            name: receipt.agent_name
        )
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            BrandLogoBadge(brand: appBrand, size: 36)

            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(receipt.plain_summary)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }

                HStack(spacing: 6) {
                    if let agentBrand {
                        InlineBrandLabel(brand: agentBrand, iconSize: 14)
                    } else {
                        Text(appBrand.name)
                            .lineLimit(1)
                    }

                    Text("·")

                    if isBlocked {
                        Label("Stopped", systemImage: "xmark.octagon.fill")
                            .labelStyle(.titleAndIcon)
                            .foregroundStyle(.red)
                    } else {
                        Text(GlassDateFormatter.relative(receipt.created_at))
                    }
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

private struct LogDetailSheet: View {
    let receipt: ReceiptItem
    @Environment(\.dismiss) private var dismiss
    @State private var showTechnicalDetails = false

    private var appBrand: ResolvedBrand {
        BrandCatalog.app(
            provider: receipt.adapter,
            action: receipt.action,
            destination: receipt.destination
        )
    }

    private var agentBrand: ResolvedBrand {
        BrandCatalog.agent(
            clientType: receipt.agent_client_type,
            name: receipt.agent_name
        )
    }

    var body: some View {
        NavigationStack {
            List {
                Section("What Happened") {
                    HStack(spacing: 12) {
                        AgentToAppBadge(agent: agentBrand, app: appBrand, size: 38)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(receipt.plain_summary)
                                .font(.headline)
                            Text("\(agentBrand.name) → \(appBrand.name)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)

                    Text(PlainLanguageExplainer.receiptExplanation(for: receipt))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Section("Summary") {
                    if let agent = receipt.agent_name {
                        AdaptiveFactRow(label: "AI App", value: agent)
                    }
                    AdaptiveFactRow(label: "App", value: appBrand.name)
                    AdaptiveFactRow(
                        label: "Result",
                        value: receipt.stage == "blocked" ? "Stopped" : "Allowed",
                        valueColor: receipt.stage == "blocked" ? .red : .green
                    )
                    AdaptiveFactRow(label: "Time", value: GlassDateFormatter.relative(receipt.created_at))
                }

                if let resources = receipt.resources, !resources.isEmpty {
                    Section("Items") {
                        ForEach(resources, id: \.resourceId) { res in
                            AdaptiveFactRow(label: res.accessKind, value: res.displayLabel)
                        }
                    }
                }

                if let reason = receipt.agent_reported_reason, !reason.isEmpty {
                    Section {
                        Text(reason)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    } header: {
                        Text("AI App Note (Unverified)")
                    } footer: {
                        Text("Reported by the AI app at the time of the request.")
                    }
                }

                Section {
                    DisclosureGroup("Technical Details", isExpanded: $showTechnicalDetails) {
                        CopyableFactRow(label: "Action", value: receipt.action)
                        AdaptiveFactRow(label: "Adapter", value: receipt.adapter, isMonospaced: true)
                        if let rev = receipt.policy_revision {
                            AdaptiveFactRow(label: "Policy Revision", value: "v\(rev)")
                        }
                        if let dest = receipt.destination {
                            CopyableFactRow(label: "Target", value: dest, isMonospaced: false)
                        }
                        if let trace = receipt.trace_id {
                            CopyableFactRow(label: "Reference", value: trace)
                        }
                    }
                }
            }
            .navigationTitle("Activity Detail")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
