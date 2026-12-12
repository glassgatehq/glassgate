import SwiftUI

extension Color {
    static let brandAccent = Color("BrandAccent")
}

/// Isometric glass cube with pixel agent silhouette inside (matches glassgate Web Cockpit BrandMark).
struct BrandMarkView: View {
    var size: CGFloat = 28

    var body: some View {
        Canvas { ctx, canvasSize in
            let sx = canvasSize.width / 24.0
            let sy = canvasSize.height / 24.0
            func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: x * sx, y: y * sy)
            }

            var seams = Path()
            seams.move(to: pt(3.8, 7.25))
            seams.addLine(to: pt(12, 12))
            seams.addLine(to: pt(20.2, 7.25))
            seams.move(to: pt(12, 12))
            seams.addLine(to: pt(12, 21.5))
            ctx.stroke(
                seams,
                with: .color(.accentColor.opacity(0.42)),
                style: StrokeStyle(lineWidth: 1.3 * min(sx, sy), lineCap: .round, lineJoin: .round)
            )

            var silhouette = Path()
            silhouette.addRect(CGRect(x: 8.5 * sx, y: 9.0 * sy, width: 7.0 * sx, height: 6.0 * sy))
            silhouette.addRect(CGRect(x: 10.1 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
            silhouette.addRect(CGRect(x: 12.7 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
            ctx.fill(silhouette, with: .color(.accentColor), style: FillStyle(eoFill: true))

            var hex = Path()
            hex.move(to: pt(12, 2.5))
            hex.addLine(to: pt(20.2, 7.25))
            hex.addLine(to: pt(20.2, 16.75))
            hex.addLine(to: pt(12, 21.5))
            hex.addLine(to: pt(3.8, 16.75))
            hex.addLine(to: pt(3.8, 7.25))
            hex.closeSubpath()
            ctx.stroke(
                hex,
                with: .color(.accentColor),
                style: StrokeStyle(lineWidth: 1.8 * min(sx, sy), lineJoin: .round)
            )
        }
        .frame(width: size, height: size)
        .accessibilityLabel("glassgate")
    }
}

/// Two-tone monospaced wordmark matching glassgate Web Cockpit (`glass` + `gate`).
struct BrandWordmarkView: View {
    var font: Font = .title2.monospaced().bold()

    var body: some View {
        (Text("glass").foregroundStyle(.primary) + Text("gate").foregroundStyle(.tint))
            .font(font)
            .tracking(-0.6)
            .accessibilityLabel("glassgate")
    }
}

extension View {
    /// Content-layer primary button: solid accent prominence with 44 pt+ hit target.
    /// Liquid Glass is reserved for system floating navigation/toolbars per Apple HIG.
    func primaryActionButtonStyle() -> some View {
        self
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.roundedRectangle(radius: 12))
            .controlSize(.large)
            .tint(.accentColor)
    }

    /// Content-layer secondary button: matched size and border shape, lower visual weight.
    func secondaryActionButtonStyle() -> some View {
        self
            .buttonStyle(.bordered)
            .buttonBorderShape(.roundedRectangle(radius: 12))
            .controlSize(.large)
    }
}

enum GlassDateFormatter {
    static func parseISO(_ iso: String?) -> Date? {
        guard let iso, !iso.isEmpty else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
    }

    static func relative(_ iso: String?) -> String {
        guard let iso, !iso.isEmpty else { return "Never" }
        guard let date = parseISO(iso) else { return iso }
        let diff = Date().timeIntervalSince(date)
        if diff < 60 && diff >= -5 { return "Just now" }
        let rel = RelativeDateTimeFormatter()
        rel.unitsStyle = .abbreviated
        return rel.localizedString(for: date, relativeTo: Date())
    }

    static func countdown(until iso: String?, now: Date = Date()) -> (text: String, isExpired: Bool, isUrgent: Bool) {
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

/// Semantic status capsule that pairs an SF Symbol with legible text (never color alone).
struct StatusTag: View {
    let text: String
    var color: Color = .secondary
    var systemImage: String? = nil

    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .imageScale(.small)
                    .accessibilityHidden(true)
            }
            Text(text)
                .lineLimit(1)
        }
        .font(.footnote.weight(.medium))
        .foregroundStyle(color)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(backgroundFill, in: Capsule())
        .overlay {
            if contrast == .increased {
                Capsule()
                    .strokeBorder(color.opacity(0.45), lineWidth: 1)
            }
        }
    }

    private var backgroundFill: Color {
        if color == .secondary {
            return Color(uiColor: .tertiarySystemFill)
        }
        return color.opacity(contrast == .increased ? 0.22 : 0.14)
    }
}

/// Subtle live-connection pill for navigation bars and headers.
struct LiveStatusIndicator: View {
    let isLockedDown: Bool
    let isConnected: Bool
    let isConnecting: Bool
    var isDemoMode: Bool = false

    private var label: String {
        if isLockedDown { return "Paused" }
        if isDemoMode { return "Demo" }
        if isConnected { return "Live" }
        if isConnecting { return "Connecting" }
        return "Standby"
    }

    private var color: Color {
        if isLockedDown { return .red }
        if isDemoMode { return .accentColor }
        if isConnected { return .green }
        if isConnecting { return .orange }
        return .secondary
    }

    private var symbol: String {
        if isLockedDown { return "pause.circle.fill" }
        if isDemoMode { return "play.circle.fill" }
        if isConnected { return "dot.radiowaves.left.and.right" }
        if isConnecting { return "antenna.radiowaves.left.and.right" }
        return "circle.dotted"
    }

    var body: some View {
        StatusTag(text: label, color: color, systemImage: symbol)
            .accessibilityLabel("Connection status: \(label)")
    }
}

/// Key-value row that stacks vertically at accessibility Dynamic Type sizes to avoid truncation.
struct AdaptiveFactRow: View {
    let label: String
    let value: String
    var valueColor: Color = .primary
    var isMonospaced: Bool = false

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 4) {
                    Text(label)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text(value)
                        .font(isMonospaced ? .callout.monospaced() : .callout.weight(.medium))
                        .foregroundStyle(valueColor)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(label)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    Text(value)
                        .font(isMonospaced ? .subheadline.monospaced() : .subheadline.weight(.medium))
                        .foregroundStyle(valueColor)
                        .multilineTextAlignment(.trailing)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// Key-value row that lets technical users copy values (like digests, trace IDs, or action names) with one tap.
struct CopyableFactRow: View {
    let label: String
    let value: String
    var displayValue: String? = nil
    var isMonospaced: Bool = true
    @State private var copied = false

    var body: some View {
        Button {
            UIPasteboard.general.string = value
            copied = true
            Task {
                try? await Task.sleep(nanoseconds: 1_800_000_000)
                copied = false
            }
        } label: {
            AdaptiveFactRow(
                label: label,
                value: copied ? "Copied" : (displayValue ?? value),
                valueColor: copied ? .accentColor : .primary,
                isMonospaced: copied ? false : isMonospaced
            )
        }
        .buttonStyle(.plain)
        .accessibilityHint("Double tap to copy \(label)")
    }
}

public struct PlainApprovalSummary: Equatable, Sendable {
    public let title: String
    public let conciseDescription: String
    public let plainExplanation: String
    public let scopeHint: String
}

public enum PlainLanguageExplainer {
    public static func approvalSummary(for item: ApprovalItem, appName: String, agentName: String) -> PlainApprovalSummary {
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
        case "github.issue.create":
            title = "Create GitHub Issue"
            plainExplanation = "\(agentName) wants to open a new issue on GitHub. Approving allows only this single issue to be created."
            scopeHint = "One-Time"
        case "github.pr.merge":
            title = "Merge Pull Request"
            plainExplanation = "\(agentName) wants to merge a pull request on GitHub. This updates the target branch."
            scopeHint = "Modifies Code"
        case "glassgate.test.approval":
            title = "Test Request"
            plainExplanation = "A harmless test request to confirm Face ID approvals and notifications are working on this iPhone."
            scopeHint = "Test"
        case "profile.access.request":
            let svc = item.trusted_facts?.service ?? appName
            let isRead = item.trusted_facts?.accessLevel == "read"
            let lvl = isRead ? "View Only" : "Ask First"
            title = "Allow \(svc) (\(lvl))"
            if isRead {
                plainExplanation = "Lets \(agentName) view information in \(svc) without making any changes."
            } else {
                plainExplanation = "Lets \(agentName) connect to \(svc). It can view information and will ask your Face ID before making changes."
            }
            scopeHint = isRead ? "View Only" : "Access"
        case "memory.propose", "memory.extract":
            title = "Save to Memory"
            plainExplanation = "\(agentName) wants to save a note to your scoped memory so future sessions can remember it."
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
                    plainExplanation = "\(agentName) is asking to run \"\(op)\" in \(appName). Approving allows this single action."
                    scopeHint = "One-Time"
                } else {
                    title = item.resource_summary
                    plainExplanation = "\(agentName) is asking for your permission to run this action in \(appName)."
                    scopeHint = "One-Time"
                }
            } else {
                title = item.resource_summary
                plainExplanation = "\(agentName) is asking for your Face ID confirmation before continuing with \(appName)."
                scopeHint = "One-Time"
            }
        }

        let conciseDescription: String
        if let preview = item.trusted_facts?.messagePreview ?? item.trusted_facts?.title, !preview.isEmpty {
            conciseDescription = preview
        } else if let impacts = item.trusted_facts?.plainImpacts, let first = impacts.first, !first.isEmpty {
            conciseDescription = first
        } else if item.action == "glassgate.test.approval" {
            conciseDescription = "Approve with Face ID to confirm everything is working."
        } else if item.resource_summary != title, !item.resource_summary.isEmpty {
            conciseDescription = item.resource_summary
        } else {
            conciseDescription = plainExplanation
        }

        return PlainApprovalSummary(
            title: title,
            conciseDescription: conciseDescription,
            plainExplanation: plainExplanation,
            scopeHint: scopeHint
        )
    }

    public static func firewallEventSummary(for event: FirewallEventItem) -> (title: String, plainExplanation: String) {
        switch event.outcome {
        case "block":
            return (
                "Stopped suspicious request",
                "Safety Shield detected a hidden instruction or unsafe pattern and blocked this request before it could run."
            )
        case "allow_redacted":
            return (
                "Hid sensitive info",
                "Sensitive details (such as a password, token, or private key) were automatically hidden before reaching the AI."
            )
        case "require_approval":
            return (
                "Held for approval",
                "Safety Shield paused this request so you could review and confirm it with Face ID."
            )
        default:
            return (
                "Checked action",
                "Safety Shield screened this request and confirmed it looked safe."
            )
        }
    }

    public static func receiptExplanation(for receipt: ReceiptItem) -> String {
        if receipt.stage == "blocked" {
            return "This request was stopped by your safety rules or Safety Shield before it could run."
        }
        return "This action was allowed under your active safety rules."
    }

    public static func profileDescription(preset: String?, name: String) -> String {
        switch preset {
        case "read-only":
            return "Can read info, never makes changes."
        case "balanced":
            return "Can read freely; asks your Face ID before changing anything."
        default:
            return "Follows your \(name) rules."
        }
    }

    public static func safetyCeilingDescription(_ ceiling: String) -> String {
        switch ceiling {
        case "read_only":
            return "All AI apps can only view information and cannot make changes."
        case "ask_writes":
            return "Every AI app must ask your Face ID before making changes."
        default:
            return "AI apps follow their own assigned security profile."
        }
    }
}
