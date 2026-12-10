import SwiftUI
import AppKit

enum MacBrandBadgeKind: Equatable, Sendable {
    case remote(name: String, domain: String?, iconURL: String?, fallbackSymbol: String)
    case glassgate
    case memory
    case skills
    case firewall
    case humanTest
}

struct MacResolvedBrand: Equatable, Sendable {
    let name: String
    let kind: MacBrandBadgeKind

    var imageURLs: [URL] {
        guard case let .remote(_, domain, iconURL, _) = kind else { return [] }
        var urls: [URL] = []
        if let iconURL, let url = URL(string: iconURL) {
            urls.append(url)
        }
        if let domain, !domain.isEmpty,
           let encoded = domain.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) {
            if let google = URL(string: "https://www.google.com/s2/favicons?domain=\(encoded)&sz=128") {
                urls.append(google)
            }
            if let ddg = URL(string: "https://icons.duckduckgo.com/ip3/\(encoded).ico") {
                urls.append(ddg)
            }
        }
        return urls
    }

    var fallbackSymbol: String {
        switch kind {
        case .remote(_, _, _, let symbol): return symbol
        case .glassgate: return "cube.transparent"
        case .memory: return "cylinder.split.1x2.fill"
        case .skills: return "doc.badge.gearshape"
        case .firewall: return "shield.lefthalf.filled"
        case .humanTest: return "person.crop.circle.badge.checkmark"
        }
    }
}

enum MacBrandCatalog {
    private struct Entry {
        let name: String
        let domain: String?
        let iconURL: String?
    }

    private static let connectors: [String: Entry] = [
        "brandcaptain": Entry(name: "BrandCaptain", domain: "brandcaptain.ai", iconURL: "https://brandcaptain.ai/icon.png"),
        "github": Entry(name: "GitHub", domain: "github.com", iconURL: nil),
        "linear": Entry(name: "Linear", domain: "linear.app", iconURL: nil),
        "notion": Entry(name: "Notion", domain: "notion.so", iconURL: nil),
        "slack": Entry(name: "Slack", domain: "slack.com", iconURL: nil),
        "gmail": Entry(name: "Gmail", domain: "mail.google.com", iconURL: nil),
        "google_calendar": Entry(name: "Google Calendar", domain: "calendar.google.com", iconURL: nil),
        "google_drive": Entry(name: "Google Drive", domain: "drive.google.com", iconURL: nil),
        "google_docs": Entry(name: "Google Docs", domain: "docs.google.com", iconURL: nil),
        "outlook": Entry(name: "Outlook", domain: "outlook.live.com", iconURL: nil),
        "outlook_calendar": Entry(name: "Outlook Calendar", domain: "outlook.office.com", iconURL: nil),
        "onedrive": Entry(name: "OneDrive", domain: "onedrive.live.com", iconURL: nil),
        "figma": Entry(name: "Figma", domain: "figma.com", iconURL: nil),
        "todoist": Entry(name: "Todoist", domain: "todoist.com", iconURL: nil),
        "gitlab": Entry(name: "GitLab", domain: "gitlab.com", iconURL: nil),
        "jira": Entry(name: "Jira", domain: "atlassian.com", iconURL: nil),
        "confluence": Entry(name: "Confluence", domain: "atlassian.com", iconURL: nil),
        "sentry": Entry(name: "Sentry", domain: "sentry.io", iconURL: nil),
        "vercel": Entry(name: "Vercel", domain: "vercel.com", iconURL: nil),
        "supabase": Entry(name: "Supabase", domain: "supabase.com", iconURL: nil),
        "cloudflare": Entry(name: "Cloudflare", domain: "cloudflare.com", iconURL: nil),
        "stripe": Entry(name: "Stripe", domain: "stripe.com", iconURL: nil),
        "postgres": Entry(name: "PostgreSQL", domain: "postgresql.org", iconURL: nil),
        "posthog": Entry(name: "PostHog", domain: "posthog.com", iconURL: nil),
        "remote_mcp": Entry(name: "Custom App", domain: "modelcontextprotocol.io", iconURL: nil),
    ]

    private static let agents: [String: Entry] = [
        "claude": Entry(name: "Claude", domain: "claude.ai", iconURL: nil),
        "anthropic": Entry(name: "Claude", domain: "claude.ai", iconURL: nil),
        "gemini": Entry(name: "Gemini", domain: "gemini.google.com", iconURL: nil),
        "grok": Entry(name: "Grok", domain: "grok.com", iconURL: nil),
        "openclaw": Entry(name: "OpenClaw", domain: "openclaw.ai", iconURL: nil),
        "cursor": Entry(name: "Cursor", domain: "cursor.com", iconURL: nil),
        "jetbrains": Entry(name: "JetBrains", domain: "jetbrains.com", iconURL: nil),
        "opencode": Entry(name: "OpenCode", domain: "opencode.ai", iconURL: nil),
        "chatgpt": Entry(name: "ChatGPT", domain: "chatgpt.com", iconURL: nil),
        "codex": Entry(name: "Codex", domain: "openai.com", iconURL: nil),
        "openai": Entry(name: "OpenAI", domain: "openai.com", iconURL: nil),
        "vscode": Entry(name: "VS Code", domain: "code.visualstudio.com", iconURL: nil),
        "cli": Entry(name: "Custom / CLI", domain: "modelcontextprotocol.io", iconURL: nil),
    ]

    static func agent(clientType: String?, name: String?, isTest: Bool = false) -> MacResolvedBrand {
        if isTest {
            return MacResolvedBrand(name: "You", kind: .humanTest)
        }
        let typeKey = normalize(clientType)
        let nameKey = normalize(name)

        if let entry = agents[typeKey] {
            return MacResolvedBrand(
                name: (name?.isEmpty == false ? name! : entry.name),
                kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "sparkles")
            )
        }
        for (key, entry) in agents where key.count >= 3 {
            if nameKey.contains(key) || typeKey.contains(key) {
                return MacResolvedBrand(
                    name: (name?.isEmpty == false ? name! : entry.name),
                    kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "sparkles")
                )
            }
        }
        let display = (name?.isEmpty == false ? name! : (clientType?.isEmpty == false ? clientType! : "AI Agent"))
        return MacResolvedBrand(
            name: display,
            kind: .remote(name: display, domain: nil, iconURL: nil, fallbackSymbol: "cpu")
        )
    }

    static func app(provider: String?, service: String? = nil, action: String? = nil, destination: String? = nil) -> MacResolvedBrand {
        let act = (action ?? "").lowercased()
        if act == "glassgate.test.approval" {
            return MacResolvedBrand(name: "glassgate", kind: .glassgate)
        }
        if act.hasPrefix("memory.") || normalize(provider) == "memory" {
            return MacResolvedBrand(name: "Memory", kind: .memory)
        }
        if act.hasPrefix("skills.") || normalize(provider) == "skills" {
            return MacResolvedBrand(name: "Skills", kind: .skills)
        }
        if act.hasPrefix("firewall.") || normalize(provider) == "heuristic" {
            return MacResolvedBrand(name: "Firewall", kind: .firewall)
        }
        if act.hasPrefix("git.") {
            let entry = connectors["git"]!
            return MacResolvedBrand(
                name: "Git",
                kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "arrow.triangle.branch")
            )
        }

        var candidates: [String] = []
        if let provider, !provider.isEmpty { candidates.append(provider) }
        if let service, !service.isEmpty { candidates.append(service) }
        if act.hasPrefix("mcp.") {
            let parts = act.split(separator: ".")
            if parts.count >= 2 { candidates.append(String(parts[1])) }
        } else if let firstSeg = act.split(separator: ".").first, !firstSeg.isEmpty {
            candidates.append(String(firstSeg))
        }
        if let destination, !destination.isEmpty { candidates.append(destination) }

        for raw in candidates {
            let norm = normalize(raw)
            if let entry = connectors[norm] {
                return MacResolvedBrand(
                    name: (service?.isEmpty == false ? service! : entry.name),
                    kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "app.connected.to.app.below.fill")
                )
            }
            for (key, entry) in connectors where key.count >= 3 {
                if norm.contains(key) {
                    return MacResolvedBrand(
                        name: (service?.isEmpty == false ? service! : entry.name),
                        kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "app.connected.to.app.below.fill")
                    )
                }
            }
            if let domain = extractDomain(from: raw) {
                let label = (service?.isEmpty == false ? service! : (provider?.isEmpty == false ? provider!.capitalized : domain))
                return MacResolvedBrand(
                    name: label,
                    kind: .remote(name: label, domain: domain, iconURL: nil, fallbackSymbol: "globe")
                )
            }
        }

        let fallback = service ?? provider?.capitalized ?? destination ?? "App"
        return MacResolvedBrand(
            name: fallback,
            kind: .remote(name: fallback, domain: nil, iconURL: nil, fallbackSymbol: "square.grid.2x2")
        )
    }

    private static func normalize(_ value: String?) -> String {
        guard let value else { return "" }
        return value
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "-", with: "_")
            .replacingOccurrences(of: " ", with: "_")
    }

    private static func extractDomain(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("://"), let host = URL(string: trimmed)?.host, host.contains(".") {
            return host.lowercased()
        }
        if let firstPart = trimmed.split(separator: "/").first {
            let host = String(firstPart).lowercased()
            if host.contains("."), !host.contains(" "), !host.hasSuffix(".local") {
                return host
            }
        }
        return nil
    }
}

@MainActor
final class MacBrandLogoLoader: ObservableObject {
    private static let cache: NSCache<NSString, NSImage> = {
        let c = NSCache<NSString, NSImage>()
        c.countLimit = 128
        return c
    }()

    @Published var image: NSImage?
    private var currentKey: String?

    func load(urls: [URL]) {
        guard !urls.isEmpty else {
            image = nil
            return
        }
        let key = urls.map(\.absoluteString).joined(separator: "|")
        if currentKey == key, image != nil { return }
        currentKey = key

        if let cached = Self.cache.object(forKey: key as NSString) {
            self.image = cached
            return
        }

        Task { [weak self] in
            for url in urls {
                var req = URLRequest(url: url, cachePolicy: .returnCacheDataElseLoad, timeoutInterval: 8)
                req.setValue("image/png,image/*;q=0.8", forHTTPHeaderField: "Accept")
                if let (data, resp) = try? await URLSession.shared.data(for: req),
                   let http = resp as? HTTPURLResponse,
                   (200..<300).contains(http.statusCode),
                   let nsImage = NSImage(data: data),
                   nsImage.size.width >= 12 {
                    Self.cache.setObject(nsImage, forKey: key as NSString)
                    await MainActor.run {
                        if self?.currentKey == key {
                            self?.image = nsImage
                        }
                    }
                    return
                }
            }
        }
    }
}

struct MacBrandLogoBadge: View {
    let brand: MacResolvedBrand
    var size: CGFloat = 30
    var cornerRadius: CGFloat? = nil

    @StateObject private var loader = MacBrandLogoLoader()

    private var resolvedRadius: CGFloat {
        cornerRadius ?? max(7, size * 0.28)
    }

    private var iconDimension: CGFloat {
        size * 0.58
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: resolvedRadius, style: .continuous)
                .fill(tileBackground)
                .overlay(
                    RoundedRectangle(cornerRadius: resolvedRadius, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.75)
                )

            switch brand.kind {
            case .glassgate:
                BrandMarkView(size: iconDimension)
            case .memory:
                Image(systemName: "cylinder.split.1x2.fill")
                    .font(.system(size: iconDimension * 0.84, weight: .semibold))
                    .foregroundStyle(Color.glassgateAccent)
            case .skills:
                Image(systemName: "doc.badge.gearshape.fill")
                    .font(.system(size: iconDimension * 0.84, weight: .semibold))
                    .foregroundStyle(Color.glassgateAccent)
            case .firewall:
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: iconDimension * 0.84, weight: .semibold))
                    .foregroundStyle(Color.glassgateAccent)
            case .humanTest:
                Image(systemName: "person.crop.circle.badge.checkmark")
                    .font(.system(size: iconDimension * 0.88, weight: .semibold))
                    .foregroundStyle(Color.glassgateAccent)
            case .remote:
                if let nsImage = loader.image {
                    Image(nsImage: nsImage)
                        .resizable()
                        .interpolation(.high)
                        .scaledToFit()
                        .frame(width: iconDimension, height: iconDimension)
                        .clipShape(RoundedRectangle(cornerRadius: max(3, resolvedRadius * 0.35), style: .continuous))
                } else {
                    Image(systemName: brand.fallbackSymbol)
                        .font(.system(size: iconDimension * 0.82, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(width: size, height: size)
        .onAppear { loader.load(urls: brand.imageURLs) }
        .onChange(of: brand) { _, next in loader.load(urls: next.imageURLs) }
        .accessibilityLabel(brand.name)
    }

    private var tileBackground: Color {
        switch brand.kind {
        case .remote:
            return loader.image != nil ? Color.white : Color(nsColor: .controlBackgroundColor)
        case .glassgate, .memory, .skills, .firewall, .humanTest:
            return Color.glassgateAccent.opacity(0.12)
        }
    }
}

struct MacAgentToAppBadge: View {
    let agent: MacResolvedBrand
    let app: MacResolvedBrand
    var size: CGFloat = 30

    var body: some View {
        HStack(spacing: 5) {
            MacBrandLogoBadge(brand: agent, size: size)
            Image(systemName: "arrow.right")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
            MacBrandLogoBadge(brand: app, size: size)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(agent.name) to \(app.name)")
    }
}
