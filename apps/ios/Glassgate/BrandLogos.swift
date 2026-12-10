import SwiftUI
import UIKit

public enum BrandBadgeKind: Equatable, Sendable {
    case remote(name: String, domain: String?, iconURL: String?, fallbackSymbol: String)
    case glassgate
    case memory
    case skills
    case firewall
    case humanTest
}

public struct ResolvedBrand: Equatable, Sendable {
    public let name: String
    public let kind: BrandBadgeKind

    public var imageURLs: [URL] {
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

    public var fallbackSymbol: String {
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

public enum BrandCatalog {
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
        "sap": Entry(name: "SAP", domain: "sap.com", iconURL: nil),
        "figma": Entry(name: "Figma", domain: "figma.com", iconURL: nil),
        "canva": Entry(name: "Canva", domain: "canva.com", iconURL: nil),
        "dropbox": Entry(name: "Dropbox", domain: "dropbox.com", iconURL: nil),
        "spotify": Entry(name: "Spotify", domain: "spotify.com", iconURL: nil),
        "higgsfield": Entry(name: "Higgsfield", domain: "higgsfield.ai", iconURL: nil),
        "miro": Entry(name: "Miro", domain: "miro.com", iconURL: nil),
        "todoist": Entry(name: "Todoist", domain: "todoist.com", iconURL: nil),
        "n8n": Entry(name: "n8n", domain: "n8n.io", iconURL: nil),
        "wordpress": Entry(name: "WordPress", domain: "wordpress.com", iconURL: nil),
        "gitlab": Entry(name: "GitLab", domain: "gitlab.com", iconURL: nil),
        "neon": Entry(name: "Neon", domain: "neon.tech", iconURL: nil),
        "railway": Entry(name: "Railway", domain: "railway.app", iconURL: nil),
        "netlify": Entry(name: "Netlify", domain: "netlify.com", iconURL: nil),
        "grafana": Entry(name: "Grafana", domain: "grafana.com", iconURL: nil),
        "postman": Entry(name: "Postman", domain: "postman.com", iconURL: nil),
        "resend": Entry(name: "Resend", domain: "resend.com", iconURL: nil),
        "expo": Entry(name: "Expo", domain: "expo.dev", iconURL: nil),
        "deepwiki": Entry(name: "DeepWiki", domain: "deepwiki.com", iconURL: nil),
        "asana": Entry(name: "Asana", domain: "asana.com", iconURL: nil),
        "monday": Entry(name: "monday.com", domain: "monday.com", iconURL: nil),
        "clickup": Entry(name: "ClickUp", domain: "clickup.com", iconURL: nil),
        "airtable": Entry(name: "Airtable", domain: "airtable.com", iconURL: nil),
        "intercom": Entry(name: "Intercom", domain: "intercom.com", iconURL: nil),
        "calendly": Entry(name: "Calendly", domain: "calendly.com", iconURL: nil),
        "gamma": Entry(name: "Gamma", domain: "gamma.app", iconURL: nil),
        "fireflies": Entry(name: "Fireflies.ai", domain: "fireflies.ai", iconURL: nil),
        "zapier": Entry(name: "Zapier", domain: "zapier.com", iconURL: nil),
        "paypal": Entry(name: "PayPal", domain: "paypal.com", iconURL: nil),
        "square": Entry(name: "Square", domain: "squareup.com", iconURL: nil),
        "mixpanel": Entry(name: "Mixpanel", domain: "mixpanel.com", iconURL: nil),
        "amplitude": Entry(name: "Amplitude", domain: "amplitude.com", iconURL: nil),
        "webflow": Entry(name: "Webflow", domain: "webflow.com", iconURL: nil),
        "sanity": Entry(name: "Sanity", domain: "sanity.io", iconURL: nil),
        "contentful": Entry(name: "Contentful", domain: "contentful.com", iconURL: nil),
        "attio": Entry(name: "Attio", domain: "attio.com", iconURL: nil),
        "klaviyo": Entry(name: "Klaviyo", domain: "klaviyo.com", iconURL: nil),
        "revenuecat": Entry(name: "RevenueCat", domain: "revenuecat.com", iconURL: nil),
        "render": Entry(name: "Render", domain: "render.com", iconURL: nil),
        "digitalocean": Entry(name: "DigitalOcean", domain: "digitalocean.com", iconURL: nil),
        "upstash": Entry(name: "Upstash", domain: "upstash.com", iconURL: nil),
        "planetscale": Entry(name: "PlanetScale", domain: "planetscale.com", iconURL: nil),
        "prisma": Entry(name: "Prisma", domain: "prisma.io", iconURL: nil),
        "polar": Entry(name: "Polar", domain: "polar.sh", iconURL: nil),
        "pagerduty": Entry(name: "PagerDuty", domain: "pagerduty.com", iconURL: nil),
        "clickhouse": Entry(name: "ClickHouse", domain: "clickhouse.com", iconURL: nil),
        "hubspot": Entry(name: "HubSpot", domain: "hubspot.com", iconURL: nil),
        "exa": Entry(name: "Exa", domain: "exa.ai", iconURL: nil),
        "tavily": Entry(name: "Tavily", domain: "tavily.com", iconURL: nil),
        "perplexity": Entry(name: "Perplexity", domain: "perplexity.ai", iconURL: nil),
        "excalidraw": Entry(name: "Excalidraw", domain: "excalidraw.com", iconURL: nil),
        "buffer": Entry(name: "Buffer", domain: "buffer.com", iconURL: nil),
        "ahrefs": Entry(name: "Ahrefs", domain: "ahrefs.com", iconURL: nil),
        "sentry": Entry(name: "Sentry", domain: "sentry.io", iconURL: nil),
        "posthog": Entry(name: "PostHog", domain: "posthog.com", iconURL: nil),
        "cloudflare": Entry(name: "Cloudflare", domain: "cloudflare.com", iconURL: nil),
        "cloudflare_clef": Entry(name: "Cloudflare Clef", domain: "cloudflare.com", iconURL: nil),
        "vercel": Entry(name: "Vercel", domain: "vercel.com", iconURL: nil),
        "supabase": Entry(name: "Supabase", domain: "supabase.com", iconURL: nil),
        "postgres": Entry(name: "PostgreSQL", domain: "postgresql.org", iconURL: nil),
        "stripe": Entry(name: "Stripe", domain: "stripe.com", iconURL: nil),
        "datadog": Entry(name: "Datadog", domain: "datadoghq.com", iconURL: nil),
        "dbt": Entry(name: "dbt", domain: "getdbt.com", iconURL: nil),
        "snowflake": Entry(name: "Snowflake", domain: "snowflake.com", iconURL: nil),
        "bigquery": Entry(name: "BigQuery", domain: "cloud.google.com", iconURL: nil),
        "jira": Entry(name: "Jira", domain: "atlassian.com", iconURL: nil),
        "confluence": Entry(name: "Confluence", domain: "atlassian.com", iconURL: nil),
        "huggingface": Entry(name: "Hugging Face", domain: "huggingface.co", iconURL: nil),
        "brave_search": Entry(name: "Brave Search", domain: "search.brave.com", iconURL: nil),
        "firecrawl": Entry(name: "Firecrawl", domain: "firecrawl.dev", iconURL: nil),
        "playwright": Entry(name: "Playwright", domain: "playwright.dev", iconURL: nil),
        "context7": Entry(name: "Context7", domain: "context7.com", iconURL: nil),
        "filesystem": Entry(name: "Files", domain: "apple.com", iconURL: nil),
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
        "windsurf": Entry(name: "Windsurf", domain: "codeium.com", iconURL: nil),
        "cli": Entry(name: "Custom / CLI", domain: "modelcontextprotocol.io", iconURL: nil),
    ]

    public static func agent(clientType: String?, name: String?, isTest: Bool = false) -> ResolvedBrand {
        if isTest {
            return ResolvedBrand(name: "You", kind: .humanTest)
        }
        let typeKey = normalize(clientType)
        let nameKey = normalize(name)

        if let entry = agents[typeKey] {
            return ResolvedBrand(
                name: name?.isEmpty == false ? name! : entry.name,
                kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "sparkles")
            )
        }
        // Fuzzy match by agent name (e.g. "Claude Desktop", "Cursor Agent", "OpenAI Codex")
        for (key, entry) in agents where key.count >= 3 {
            if nameKey.contains(key) || typeKey.contains(key) {
                return ResolvedBrand(
                    name: name?.isEmpty == false ? name! : entry.name,
                    kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "sparkles")
                )
            }
        }
        let displayName = (name?.isEmpty == false ? name! : (clientType?.isEmpty == false ? clientType! : "AI Agent"))
        return ResolvedBrand(
            name: displayName,
            kind: .remote(name: displayName, domain: nil, iconURL: nil, fallbackSymbol: "cpu")
        )
    }

    public static func app(provider: String?, service: String? = nil, action: String? = nil, destination: String? = nil) -> ResolvedBrand {
        let act = (action ?? "").lowercased()
        if act == "glassgate.test.approval" {
            return ResolvedBrand(name: "glassgate", kind: .glassgate)
        }
        if act.hasPrefix("memory.") || normalize(provider) == "memory" {
            return ResolvedBrand(name: "Memory", kind: .memory)
        }
        if act.hasPrefix("skills.") || normalize(provider) == "skills" {
            return ResolvedBrand(name: "Skills", kind: .skills)
        }
        if act.hasPrefix("firewall.") || normalize(provider) == "heuristic" || normalize(provider) == "local_onnx" {
            return ResolvedBrand(name: "Firewall", kind: .firewall)
        }

        // Gather candidate keys in priority order
        var candidates: [String] = []
        if let provider, !provider.isEmpty { candidates.append(provider) }
        if let service, !service.isEmpty { candidates.append(service) }
        if act.hasPrefix("mcp.") {
            let parts = act.split(separator: ".")
            if parts.count >= 2 { candidates.append(String(parts[1])) }
        } else if let firstSeg = act.split(separator: ".").first, !firstSeg.isEmpty {
            candidates.append(String(firstSeg))
        }
        if let destination, !destination.isEmpty {
            candidates.append(destination)
        }

        for raw in candidates {
            let norm = normalize(raw)
            if let entry = connectors[norm] {
                return ResolvedBrand(
                    name: service?.isEmpty == false ? service! : entry.name,
                    kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "app.connected.to.app.below.fill")
                )
            }
            // Match known connector key contained inside destination/service (e.g. "github.com/org/repo")
            for (key, entry) in connectors where key.count >= 3 {
                if norm.contains(key) {
                    return ResolvedBrand(
                        name: service?.isEmpty == false ? service! : entry.name,
                        kind: .remote(name: entry.name, domain: entry.domain, iconURL: entry.iconURL, fallbackSymbol: "app.connected.to.app.below.fill")
                    )
                }
            }
            // Direct domain in destination (e.g. "api.acme.com" or "https://linear.app/...")
            if let domain = extractDomain(from: raw) {
                let label = service?.isEmpty == false ? service! : (provider?.isEmpty == false ? provider!.capitalized : domain)
                return ResolvedBrand(
                    name: label,
                    kind: .remote(name: label, domain: domain, iconURL: nil, fallbackSymbol: "globe")
                )
            }
        }

        let fallbackName = service ?? provider?.capitalized ?? destination ?? "App"
        return ResolvedBrand(
            name: fallbackName,
            kind: .remote(name: fallbackName, domain: nil, iconURL: nil, fallbackSymbol: "square.grid.2x2")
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
final class BrandLogoLoader: ObservableObject {
    private static let cache: NSCache<NSString, UIImage> = {
        let c = NSCache<NSString, UIImage>()
        c.countLimit = 128
        return c
    }()

    @Published var image: UIImage?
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
                   let uiImage = UIImage(data: data),
                   uiImage.size.width >= 12 {
                    Self.cache.setObject(uiImage, forKey: key as NSString)
                    await MainActor.run {
                        if self?.currentKey == key {
                            self?.image = uiImage
                        }
                    }
                    return
                }
            }
        }
    }
}

/// Crisp brand logo tile matching glassgate Web Cockpit iconography.
struct BrandLogoBadge: View {
    let brand: ResolvedBrand
    var size: CGFloat = 34
    var cornerRadius: CGFloat? = nil

    @StateObject private var loader = BrandLogoLoader()

    private var resolvedRadius: CGFloat {
        cornerRadius ?? max(8, size * 0.28)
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
                    .font(.system(size: iconDimension * 0.85, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            case .skills:
                Image(systemName: "doc.badge.gearshape.fill")
                    .font(.system(size: iconDimension * 0.85, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            case .firewall:
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: iconDimension * 0.85, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            case .humanTest:
                Image(systemName: "person.crop.circle.badge.checkmark")
                    .font(.system(size: iconDimension * 0.9, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            case .remote:
                if let uiImage = loader.image {
                    Image(uiImage: uiImage)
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
        .onAppear {
            loader.load(urls: brand.imageURLs)
        }
        .onChange(of: brand) { _, next in
            loader.load(urls: next.imageURLs)
        }
        .accessibilityLabel(brand.name)
    }

    private var tileBackground: Color {
        switch brand.kind {
        case .remote:
            return loader.image != nil ? Color.white : Color(uiColor: .secondarySystemGroupedBackground)
        case .glassgate, .memory, .skills, .firewall, .humanTest:
            return Color.accentColor.opacity(0.12)
        }
    }
}

/// Compact inline brand icon + name for metadata lines (avoids cramped corner overlays).
struct InlineBrandLabel: View {
    let brand: ResolvedBrand
    var iconSize: CGFloat = 15

    @StateObject private var loader = BrandLogoLoader()

    var body: some View {
        HStack(spacing: 4) {
            Group {
                switch brand.kind {
                case .glassgate:
                    BrandMarkView(size: iconSize)
                case .remote:
                    if let uiImage = loader.image {
                        Image(uiImage: uiImage)
                            .resizable()
                            .interpolation(.high)
                            .scaledToFit()
                            .frame(width: iconSize, height: iconSize)
                            .padding(1.5)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                    } else {
                        Image(systemName: brand.fallbackSymbol)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                default:
                    Image(systemName: brand.fallbackSymbol)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.tint)
                }
            }
            .accessibilityHidden(true)

            Text(brand.name)
                .lineLimit(1)
        }
        .onAppear { loader.load(urls: brand.imageURLs) }
        .onChange(of: brand) { _, next in loader.load(urls: next.imageURLs) }
    }
}

/// Compact Agent → App brand lockup for approval cards and detail headers.
struct AgentToAppBadge: View {
    let agent: ResolvedBrand
    let app: ResolvedBrand
    var size: CGFloat = 34

    var body: some View {
        HStack(spacing: 6) {
            BrandLogoBadge(brand: agent, size: size)
            Image(systemName: "arrow.right")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            BrandLogoBadge(brand: app, size: size)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(agent.name) to \(app.name)")
    }
}
