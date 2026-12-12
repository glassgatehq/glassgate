import Foundation
import AppKit
import CryptoKit
import Darwin

// MARK: - SemVer 2.0.0 Parser & Comparator

public struct GlassgateSemVer: Comparable, Equatable, Hashable, Sendable {
    public enum PrereleaseIdentifier: Equatable, Hashable, Sendable {
        case numeric(Int)
        case lexical(String)
    }

    public let major: Int
    public let minor: Int
    public let patch: Int
    public let prerelease: [PrereleaseIdentifier]
    public let raw: String

    public var isPrerelease: Bool { !prerelease.isEmpty }

    public var displayString: String {
        let base = "\(major).\(minor).\(patch)"
        if prerelease.isEmpty { return base }
        let pre = prerelease.map {
            switch $0 {
            case .numeric(let n): return "\(n)"
            case .lexical(let s): return s
            }
        }.joined(separator: ".")
        return "\(base)-\(pre)"
    }

    public init?(_ string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let withoutV = (trimmed.hasPrefix("v") || trimmed.hasPrefix("V"))
            ? String(trimmed.dropFirst())
            : trimmed
        guard !withoutV.isEmpty else { return nil }

        // Strip build metadata (+...) per SemVer 2.0.0 precedence rules
        let withoutBuild = withoutV.split(separator: "+", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? withoutV
        let dashParts = withoutBuild.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        let coreParts = dashParts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard coreParts.count == 3,
              let maj = Int(coreParts[0]), maj >= 0,
              let min = Int(coreParts[1]), min >= 0,
              let pat = Int(coreParts[2]), pat >= 0 else {
            return nil
        }

        var pre: [PrereleaseIdentifier] = []
        if dashParts.count == 2 {
            let preStr = String(dashParts[1])
            guard !preStr.isEmpty else { return nil }
            let tokens = preStr.split(separator: ".", omittingEmptySubsequences: false)
            for tok in tokens {
                let s = String(tok)
                guard !s.isEmpty else { return nil }
                if s.allSatisfy(\.isNumber), let num = Int(s) {
                    pre.append(.numeric(num))
                } else {
                    pre.append(.lexical(s))
                }
            }
        }

        self.major = maj
        self.minor = min
        self.patch = pat
        self.prerelease = pre
        self.raw = withoutV
    }

    public static func < (lhs: GlassgateSemVer, rhs: GlassgateSemVer) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }

        // Normal version has higher precedence than any pre-release version
        if lhs.prerelease.isEmpty && rhs.prerelease.isEmpty { return false }
        if lhs.prerelease.isEmpty { return false }
        if rhs.prerelease.isEmpty { return true }

        let count = min(lhs.prerelease.count, rhs.prerelease.count)
        for i in 0..<count {
            switch (lhs.prerelease[i], rhs.prerelease[i]) {
            case (.numeric(let a), .numeric(let b)):
                if a != b { return a < b }
            case (.numeric, .lexical):
                return true // Numeric identifiers always have lower precedence than non-numeric
            case (.lexical, .numeric):
                return false
            case (.lexical(let a), .lexical(let b)):
                if a != b { return a < b }
            }
        }
        return lhs.prerelease.count < rhs.prerelease.count
    }

    public static func == (lhs: GlassgateSemVer, rhs: GlassgateSemVer) -> Bool {
        lhs.major == rhs.major
            && lhs.minor == rhs.minor
            && lhs.patch == rhs.patch
            && lhs.prerelease == rhs.prerelease
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(major)
        hasher.combine(minor)
        hasher.combine(patch)
        hasher.combine(prerelease)
    }
}

// MARK: - GitHub Releases DTOs & Selection

public struct GitHubReleaseAssetDTO: Decodable, Sendable, Equatable {
    public let name: String
    public let browser_download_url: String
    public let size: Int64?
    public let digest: String?

    public init(name: String, browser_download_url: String, size: Int64? = nil, digest: String? = nil) {
        self.name = name
        self.browser_download_url = browser_download_url
        self.size = size
        self.digest = digest
    }
}

public struct GitHubReleaseDTO: Decodable, Sendable, Equatable {
    public let tag_name: String
    public let name: String?
    public let body: String?
    public let draft: Bool
    public let prerelease: Bool
    public let published_at: String?
    public let html_url: String
    public let assets: [GitHubReleaseAssetDTO]

    public init(
        tag_name: String,
        name: String? = nil,
        body: String? = nil,
        draft: Bool = false,
        prerelease: Bool = false,
        published_at: String? = nil,
        html_url: String,
        assets: [GitHubReleaseAssetDTO]
    ) {
        self.tag_name = tag_name
        self.name = name
        self.body = body
        self.draft = draft
        self.prerelease = prerelease
        self.published_at = published_at
        self.html_url = html_url
        self.assets = assets
    }
}

public struct MacReleaseInfo: Equatable, Sendable {
    public let tagName: String
    public let version: GlassgateSemVer
    public let title: String
    public let releaseNotes: String
    public let publishedAt: String?
    public let isPrerelease: Bool
    public let htmlURL: URL
    public let zipAssetURL: URL
    public let zipAssetName: String
    public let zipAssetSize: Int64
    public let dmgAssetURL: URL?
    public let sha256SumsURL: URL?
    public let apiZipDigest: String?
}

public enum MacUpdateError: LocalizedError, Sendable {
    case invalidFeedURL
    case untrustedDownloadHost(String)
    case missingVerificationDigest
    case checksumMismatch(expected: String, actual: String)
    case extractionFailed(String)
    case appBundleNotFound
    case signatureInvalid(String)
    case teamIdentifierMismatch(expected: String, actual: String?)
    case bundleIdentifierMismatch(String)
    case downloadFailed(String)
    case installFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidFeedURL:
            return "Invalid update feed URL."
        case .untrustedDownloadHost(let host):
            return "Blocked update download from untrusted host (\(host))."
        case .missingVerificationDigest:
            return "Update package lacks a SHA-256 verification digest."
        case .checksumMismatch:
            return "Downloaded update failed SHA-256 checksum verification."
        case .extractionFailed(let detail):
            return "Could not unpack update archive: \(detail)"
        case .appBundleNotFound:
            return "Update archive did not contain Glassgate.app."
        case .signatureInvalid(let detail):
            return "Update code signature verification failed: \(detail)"
        case .teamIdentifierMismatch:
            return "Update signing team does not match the installed Glassgate app."
        case .bundleIdentifierMismatch(let found):
            return "Update bundle identifier (\(found)) does not match Glassgate."
        case .downloadFailed(let detail):
            return "Download failed: \(detail)"
        case .installFailed(let detail):
            return "Could not install update: \(detail)"
        }
    }
}

public enum MacUpdateState: Equatable, Sendable {
    case idle
    case checking
    case upToDate(checkedAt: Date)
    case available(MacReleaseInfo)
    case downloading(MacReleaseInfo, progress: Double)
    case verifying(MacReleaseInfo)
    case installing(MacReleaseInfo)
    case readyForManualInstall(MacReleaseInfo, url: URL, reason: String)
    case error(String)
}

public enum GitHubReleaseSelector {
    public static let defaultAllowedHosts: Set<String> = [
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    ]

    public static func isAllowedHTTPSURL(_ url: URL, extraAllowedHosts: Set<String> = []) -> Bool {
        guard url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(),
              !host.isEmpty else {
            return false
        }
        if defaultAllowedHosts.contains(host) || extraAllowedHosts.contains(host) {
            return true
        }
        return host.hasSuffix(".githubusercontent.com") || host.hasSuffix(".github.com")
    }

    /// Parses both independent macOS release tags (`macos-vX.Y.Z`) and legacy
    /// monorepo release tags (`vX.Y.Z`), while ignoring non-macOS tags (`ios-v*`, `nightly`, etc.).
    public static func parseMacReleaseVersion(tagName: String) -> GlassgateSemVer? {
        let trimmed = tagName.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("macos-v") {
            let suffix = String(trimmed.dropFirst("macos-v".count))
            return GlassgateSemVer(suffix)
        }
        if lower.hasPrefix("v") || trimmed.first?.isNumber == true {
            return GlassgateSemVer(trimmed)
        }
        return nil
    }

    public static func selectLatestUpdate(
        from releases: [GitHubReleaseDTO],
        currentVersion: GlassgateSemVer,
        includePrereleases: Bool,
        extraAllowedHosts: Set<String> = []
    ) -> MacReleaseInfo? {
        var best: MacReleaseInfo?

        for rel in releases {
            guard !rel.draft else { continue }
            guard let ver = parseMacReleaseVersion(tagName: rel.tag_name) else { continue }
            let isPre = rel.prerelease || ver.isPrerelease
            if isPre && !includePrereleases { continue }
            guard ver > currentVersion else { continue }

            guard let htmlURL = URL(string: rel.html_url),
                  isAllowedHTTPSURL(htmlURL, extraAllowedHosts: extraAllowedHosts) else {
                continue
            }

            // Prefer universal macOS .zip asset, fall back to any Glassgate-*.zip
            let zipAsset = rel.assets.first(where: {
                $0.name.hasSuffix("-macos-universal.zip")
            }) ?? rel.assets.first(where: {
                $0.name.hasPrefix("Glassgate-") && $0.name.hasSuffix(".zip")
            })

            guard let zipAsset,
                  let zipURL = URL(string: zipAsset.browser_download_url),
                  isAllowedHTTPSURL(zipURL, extraAllowedHosts: extraAllowedHosts) else {
                continue
            }

            let dmgAsset = rel.assets.first(where: {
                $0.name.hasSuffix("-macos-universal.dmg")
            }) ?? rel.assets.first(where: {
                $0.name.hasPrefix("Glassgate-") && $0.name.hasSuffix(".dmg")
            })
            let dmgURL: URL? = dmgAsset.flatMap { asset in
                guard let u = URL(string: asset.browser_download_url),
                      isAllowedHTTPSURL(u, extraAllowedHosts: extraAllowedHosts) else {
                    return nil
                }
                return u
            }

            let sumsAsset = rel.assets.first(where: { $0.name == "SHA256SUMS.txt" })
            let sumsURL: URL? = sumsAsset.flatMap { asset in
                guard let u = URL(string: asset.browser_download_url),
                      isAllowedHTTPSURL(u, extraAllowedHosts: extraAllowedHosts) else {
                    return nil
                }
                return u
            }

            // Require at least one cryptographic digest source
            let apiDigest = normalizeDigest(zipAsset.digest)
            guard sumsURL != nil || apiDigest != nil else {
                continue
            }

            let candidate = MacReleaseInfo(
                tagName: rel.tag_name,
                version: ver,
                title: (rel.name?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? "Glassgate \(ver.displayString)",
                releaseNotes: (rel.body ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
                publishedAt: rel.published_at,
                isPrerelease: isPre,
                htmlURL: htmlURL,
                zipAssetURL: zipURL,
                zipAssetName: zipAsset.name,
                zipAssetSize: zipAsset.size ?? 0,
                dmgAssetURL: dmgURL,
                sha256SumsURL: sumsURL,
                apiZipDigest: apiDigest
            )

            if let existing = best {
                if candidate.version > existing.version {
                    best = candidate
                }
            } else {
                best = candidate
            }
        }

        return best
    }

    public static func normalizeDigest(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hex = trimmed.hasPrefix("sha256:") ? String(trimmed.dropFirst(7)) : trimmed
        guard hex.count == 64, hex.allSatisfy({ $0.isHexDigit }) else {
            return nil
        }
        return hex
    }
}

// MARK: - Cryptographic & Signature Verification Helpers

public enum MacUpdateVerification {
    public static func parseSha256Sums(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count == 2 else { continue }
            let hex = String(parts[0]).lowercased()
            guard hex.count == 64, hex.allSatisfy({ $0.isHexDigit }) else { continue }
            var fileName = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            if fileName.hasPrefix("*") {
                fileName = String(fileName.dropFirst())
            }
            if !fileName.isEmpty {
                result[fileName] = hex
                let baseName = URL(fileURLWithPath: fileName).lastPathComponent
                if result[baseName] == nil {
                    result[baseName] = hex
                }
            }
        }
        return result
    }

    public static func sha256Hex(ofFileAt url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 64 * 1024)
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func verifyZipChecksum(
        zipURL: URL,
        fileName: String,
        sha256SumsText: String?,
        apiDigest: String?
    ) throws -> String {
        var expectedDigests: [String] = []
        if let sha256SumsText {
            let parsed = parseSha256Sums(sha256SumsText)
            if let fromSums = parsed[fileName] {
                expectedDigests.append(fromSums)
            }
        }
        if let apiHex = GitHubReleaseSelector.normalizeDigest(apiDigest) {
            expectedDigests.append(apiHex)
        }

        guard let primaryExpected = expectedDigests.first else {
            throw MacUpdateError.missingVerificationDigest
        }
        for digest in expectedDigests where digest != primaryExpected {
            throw MacUpdateError.checksumMismatch(expected: primaryExpected, actual: digest)
        }

        let actual = try sha256Hex(ofFileAt: zipURL)
        guard actual == primaryExpected else {
            throw MacUpdateError.checksumMismatch(expected: primaryExpected, actual: actual)
        }
        return actual
    }

    public static func inspectCodeSignature(appURL: URL) -> (valid: Bool, teamIdentifier: String?, bundleIdentifier: String?, errorDetail: String?) {
        let verifyProc = Process()
        verifyProc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        verifyProc.arguments = ["--verify", "--deep", "--strict", appURL.path]
        let verifyErr = Pipe()
        verifyProc.standardError = verifyErr
        verifyProc.standardOutput = Pipe()
        do {
            try verifyProc.run()
            verifyProc.waitUntilExit()
        } catch {
            return (false, nil, nil, error.localizedDescription)
        }

        guard verifyProc.terminationStatus == 0 else {
            let msg = String(data: verifyErr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "codesign exited \(verifyProc.terminationStatus)"
            return (false, nil, nil, msg)
        }

        let infoProc = Process()
        infoProc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        infoProc.arguments = ["-dv", "--verbose=2", appURL.path]
        let infoErr = Pipe()
        infoProc.standardError = infoErr
        infoProc.standardOutput = Pipe()
        do {
            try infoProc.run()
            infoProc.waitUntilExit()
        } catch {
            return (true, nil, nil, nil)
        }

        let output = String(data: infoErr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        var teamId: String?
        var bundleId: String?
        for line in output.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("TeamIdentifier=") {
                let val = String(line.dropFirst("TeamIdentifier=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !val.isEmpty && val != "not set" {
                    teamId = val
                }
            } else if line.hasPrefix("Identifier=") {
                let val = String(line.dropFirst("Identifier=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !val.isEmpty {
                    bundleId = val
                }
            }
        }
        return (true, teamId, bundleId, nil)
    }

    public static func autoInstallEligibility(for bundleURL: URL) -> (supported: Bool, reason: String?) {
        guard bundleURL.pathExtension == "app" else {
            return (false, "Automatic replacement is available only when running the packaged Glassgate.app.")
        }
        let path = bundleURL.path
        if path.hasPrefix("/Volumes/") {
            return (false, "Move Glassgate.app into your Applications folder to enable automatic updates.")
        }
        let parent = bundleURL.deletingLastPathComponent()
        if !FileManager.default.isWritableFile(atPath: parent.path) {
            return (false, "Applications folder requires administrator permission to replace Glassgate.app.")
        }
        return (true, nil)
    }

    /// Builds `/bin/sh` arguments that wait for the old app PID to exit cleanly before launching the updated bundle.
    public static func makeRelaunchArguments(bundlePath: String, parentPID: Int32) -> [String] {
        makeRelaunchArguments(
            bundlePath: bundlePath,
            parentPID: parentPID,
            launchCommand: "/usr/bin/open -n \"$app_path\""
        )
    }

    internal static func makeRelaunchArguments(
        bundlePath: String,
        parentPID: Int32,
        launchCommand: String
    ) -> [String] {
        let script = """
        old_pid="$1"
        app_path="$2"
        i=0
        while [ "$i" -lt 100 ] && kill -0 "$old_pid" 2>/dev/null; do
          /bin/sleep 0.05
          i=$((i + 1))
        done
        \(launchCommand)
        """
        return ["-c", script, "_", "\(parentPID)", bundlePath]
    }

    /// Spawns a child process in a detached session (`POSIX_SPAWN_SETSID`) with stdio redirected to `/dev/null`,
    /// so it reliably survives the parent app's termination.
    @discardableResult
    public static func spawnDetachedProcess(
        executablePath: String,
        arguments: [String],
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> pid_t {
        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else {
            throw POSIXError(.ENOMEM)
        }
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID))

        var fileActions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&fileActions) == 0 else {
            throw POSIXError(.ENOMEM)
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }
        posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fileActions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&fileActions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)

        var cArgs: [UnsafeMutablePointer<CChar>?] = ([executablePath] + arguments).map { strdup($0) }
        cArgs.append(nil)
        defer {
            for ptr in cArgs where ptr != nil {
                free(ptr)
            }
        }

        var cEnv: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") }
        cEnv.append(nil)
        defer {
            for ptr in cEnv where ptr != nil {
                free(ptr)
            }
        }

        var childPID: pid_t = 0
        let rc = posix_spawn(&childPID, executablePath, &fileActions, &attr, &cArgs, &cEnv)
        guard rc == 0 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(rc))]
            )
        }
        return childPID
    }
}

// MARK: - Download Delegate with Progress & Redirect Allowlist

private final class MacUpdateDownloadDelegate: NSObject, URLSessionDownloadDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    private let extraAllowedHosts: Set<String>
    private let onProgress: @Sendable (Double) -> Void
    private let lock = NSLock()
    private var continuation: CheckedContinuation<URL, Error>?

    init(
        extraAllowedHosts: Set<String>,
        onProgress: @escaping @Sendable (Double) -> Void
    ) {
        self.extraAllowedHosts = extraAllowedHosts
        self.onProgress = onProgress
    }

    func start(session: URLSession, url: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            self.continuation = cont
            lock.unlock()
            let task = session.downloadTask(with: url)
            task.resume()
        }
    }

    private func finish(with result: Result<URL, Error>) {
        lock.lock()
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(with: result)
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        guard totalBytesExpectedToWrite > 0 else { return }
        let ratio = min(1.0, max(0.0, Double(totalBytesWritten) / Double(totalBytesExpectedToWrite)))
        onProgress(ratio)
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {
        if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            finish(with: .failure(MacUpdateError.downloadFailed("HTTP \(http.statusCode)")))
            return
        }
        let tmpCopy = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-update-\(UUID().uuidString).zip")
        do {
            try? FileManager.default.removeItem(at: tmpCopy)
            try FileManager.default.moveItem(at: location, to: tmpCopy)
            finish(with: .success(tmpCopy))
        } catch {
            finish(with: .failure(error))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            finish(with: .failure(error))
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let nextURL = request.url,
              GitHubReleaseSelector.isAllowedHTTPSURL(nextURL, extraAllowedHosts: extraAllowedHosts) else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

// MARK: - MacAppUpdater

@MainActor
public final class MacAppUpdater: ObservableObject {
    public static let defaultFeedURLString = "https://api.github.com/repos/glassgatehq/glassgate/releases?per_page=30"
    private static let autoCheckKey = "com.glassgate.macos.updater.autoCheck"
    private static let includePreKey = "com.glassgate.macos.updater.includePrereleases"
    private static let lastCheckKey = "com.glassgate.macos.updater.lastCheckTimestamp"
    private static let checkIntervalSeconds: TimeInterval = 12 * 60 * 60

    @Published public private(set) var state: MacUpdateState = .idle
    @Published public private(set) var availableRelease: MacReleaseInfo?
    @Published public private(set) var lastCheckedAt: Date?
    @Published public var showUpdateSheet: Bool = false

    @Published public var automaticChecksEnabled: Bool {
        didSet {
            UserDefaults.standard.set(automaticChecksEnabled, forKey: Self.autoCheckKey)
        }
    }

    @Published public var includePrereleases: Bool {
        didSet {
            UserDefaults.standard.set(includePrereleases, forKey: Self.includePreKey)
        }
    }

    public let currentVersionString: String
    public let currentVersion: GlassgateSemVer
    public var onBeforeTerminateForUpdate: (@MainActor () -> Void)?
    private let feedURL: URL
    private let extraAllowedHosts: Set<String>
    private var periodicTask: Task<Void, Never>?

    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        cfg.timeoutIntervalForRequest = 20
        cfg.timeoutIntervalForResource = 300
        return URLSession(configuration: cfg)
    }()

    public init(
        currentVersionString: String = MacAppVersion.current,
        feedURLString: String? = nil
    ) {
        self.currentVersionString = currentVersionString
        self.currentVersion = GlassgateSemVer(currentVersionString)
            ?? GlassgateSemVer(glassgateVersion)
            ?? GlassgateSemVer("0.0.0")!

        let envFeed = ProcessInfo.processInfo.environment["GLASSGATE_UPDATE_FEED_URL"]
        let resolvedFeedStr = (feedURLString ?? envFeed ?? Self.defaultFeedURLString).trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedFeed = URL(string: resolvedFeedStr) ?? URL(string: Self.defaultFeedURLString)!
        self.feedURL = parsedFeed
        if let feedHost = parsedFeed.host?.lowercased(), !GitHubReleaseSelector.defaultAllowedHosts.contains(feedHost) {
            self.extraAllowedHosts = [feedHost]
        } else {
            self.extraAllowedHosts = []
        }

        if let storedAuto = UserDefaults.standard.object(forKey: Self.autoCheckKey) as? Bool {
            self.automaticChecksEnabled = storedAuto
        } else {
            self.automaticChecksEnabled = true
        }

        if let storedPre = UserDefaults.standard.object(forKey: Self.includePreKey) as? Bool {
            self.includePrereleases = storedPre
        } else {
            self.includePrereleases = self.currentVersion.isPrerelease
        }

        let ts = UserDefaults.standard.double(forKey: Self.lastCheckKey)
        if ts > 0 {
            self.lastCheckedAt = Date(timeIntervalSince1970: ts)
        }
    }

    public var isUpdateAvailable: Bool {
        availableRelease != nil
    }

    public var isBusy: Bool {
        switch state {
        case .checking, .downloading, .verifying, .installing:
            return true
        default:
            return false
        }
    }

    public func startAutomaticSchedule() {
        periodicTask?.cancel()
        periodicTask = Task { [weak self] in
            // Wait briefly after app launch so startup remains instant
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            while !Task.isCancelled {
                guard let self else { return }
                if self.automaticChecksEnabled {
                    let due: Bool
                    if let last = self.lastCheckedAt {
                        due = Date().timeIntervalSince(last) >= Self.checkIntervalSeconds
                    } else {
                        due = true
                    }
                    if due {
                        await self.checkForUpdates(userInitiated: false)
                    }
                }
                try? await Task.sleep(nanoseconds: UInt64(Self.checkIntervalSeconds) * 1_000_000_000)
            }
        }
    }

    public func stopAutomaticSchedule() {
        periodicTask?.cancel()
        periodicTask = nil
    }

    public func checkForUpdates(userInitiated: Bool = false) async {
        guard !isBusy else { return }
        guard GitHubReleaseSelector.isAllowedHTTPSURL(feedURL, extraAllowedHosts: extraAllowedHosts) else {
            if userInitiated {
                state = .error(MacUpdateError.invalidFeedURL.localizedDescription)
            }
            return
        }

        state = .checking
        do {
            var req = URLRequest(url: feedURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
            req.httpMethod = "GET"
            req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            req.setValue("Glassgate-macOS/\(currentVersionString)", forHTTPHeaderField: "User-Agent")

            let (data, response) = try await session.data(for: req)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw MacUpdateError.downloadFailed("GitHub returned HTTP \(http.statusCode)")
            }

            let releases = try JSONDecoder().decode([GitHubReleaseDTO].self, from: data)
            let now = Date()
            lastCheckedAt = now
            UserDefaults.standard.set(now.timeIntervalSince1970, forKey: Self.lastCheckKey)

            if let release = GitHubReleaseSelector.selectLatestUpdate(
                from: releases,
                currentVersion: currentVersion,
                includePrereleases: includePrereleases,
                extraAllowedHosts: extraAllowedHosts
            ) {
                availableRelease = release
                state = .available(release)
                MacGlassgateTelemetry.shared.capture("macos_update_checked", properties: [
                    "outcome": "available"
                ])
                if userInitiated {
                    showUpdateSheet = true
                }
            } else {
                availableRelease = nil
                state = .upToDate(checkedAt: now)
                MacGlassgateTelemetry.shared.capture("macos_update_checked", properties: [
                    "outcome": "up_to_date"
                ])
                if userInitiated {
                    showUpdateSheet = true
                }
            }
        } catch {
            MacGlassgateTelemetry.shared.capture("macos_update_checked", properties: [
                "outcome": "failed"
            ])
            if userInitiated {
                state = .error(error.localizedDescription)
                showUpdateSheet = true
            } else {
                // Keep quiet on background network failures
                state = availableRelease.map { .available($0) } ?? .idle
            }
        }
    }

    private nonisolated static func makeDownloadDelegate(
        extraAllowedHosts: Set<String>,
        onProgressMain: @escaping @MainActor (Double) -> Void
    ) -> MacUpdateDownloadDelegate {
        MacUpdateDownloadDelegate(extraAllowedHosts: extraAllowedHosts) { progress in
            Task { @MainActor in
                onProgressMain(progress)
            }
        }
    }

    public func installUpdate(_ release: MacReleaseInfo) async {
        guard !isBusy else { return }

        let bundleURL = Bundle.main.bundleURL
        let eligibility = MacUpdateVerification.autoInstallEligibility(for: bundleURL)
        guard eligibility.supported else {
            let fallbackURL = release.dmgAssetURL ?? release.htmlURL
            state = .readyForManualInstall(
                release,
                url: fallbackURL,
                reason: eligibility.reason ?? "Download the DMG installer to update Glassgate."
            )
            return
        }

        guard GitHubReleaseSelector.isAllowedHTTPSURL(release.zipAssetURL, extraAllowedHosts: extraAllowedHosts) else {
            state = .error(MacUpdateError.untrustedDownloadHost(release.zipAssetURL.host ?? "unknown").localizedDescription)
            return
        }

        let tempStage = FileManager.default.temporaryDirectory
            .appendingPathComponent("glassgate-stage-\(UUID().uuidString)")
        var downloadedZipURL: URL?

        defer {
            if let downloadedZipURL {
                try? FileManager.default.removeItem(at: downloadedZipURL)
            }
            try? FileManager.default.removeItem(at: tempStage)
        }

        do {
            state = .downloading(release, progress: 0)

            var sumsText: String?
            if let sumsURL = release.sha256SumsURL {
                var sumsReq = URLRequest(url: sumsURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
                sumsReq.setValue("Glassgate-macOS/\(currentVersionString)", forHTTPHeaderField: "User-Agent")
                let (sumsData, sumsResp) = try await session.data(for: sumsReq)
                if let http = sumsResp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    sumsText = String(data: sumsData, encoding: .utf8)
                }
            }

            let delegate = Self.makeDownloadDelegate(extraAllowedHosts: extraAllowedHosts) { [weak self] progress in
                guard let self else { return }
                if case .downloading(let rel, _) = self.state {
                    self.state = .downloading(rel, progress: progress)
                }
            }
            let dlSession = URLSession(configuration: session.configuration, delegate: delegate, delegateQueue: nil)
            defer { dlSession.finishTasksAndInvalidate() }

            let zipURL = try await delegate.start(session: dlSession, url: release.zipAssetURL)
            downloadedZipURL = zipURL

            state = .verifying(release)

            let currentSig = await Task.detached(priority: .userInitiated) {
                MacUpdateVerification.inspectCodeSignature(appURL: bundleURL)
            }.value

            let stagedAppURL: URL = try await Task.detached(priority: .userInitiated) {
                _ = try MacUpdateVerification.verifyZipChecksum(
                    zipURL: zipURL,
                    fileName: release.zipAssetName,
                    sha256SumsText: sumsText,
                    apiDigest: release.apiZipDigest
                )

                try FileManager.default.createDirectory(at: tempStage, withIntermediateDirectories: true)
                let extractDir = tempStage.appendingPathComponent("extracted")
                try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: true)

                let ditto = Process()
                ditto.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
                ditto.arguments = ["-x", "-k", zipURL.path, extractDir.path]
                let dittoErr = Pipe()
                ditto.standardError = dittoErr
                ditto.standardOutput = Pipe()
                try ditto.run()
                ditto.waitUntilExit()
                guard ditto.terminationStatus == 0 else {
                    let msg = String(data: dittoErr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "ditto failed"
                    throw MacUpdateError.extractionFailed(msg)
                }

                let directCandidate = extractDir.appendingPathComponent("Glassgate.app")
                let foundApp: URL
                if FileManager.default.fileExists(atPath: directCandidate.path) {
                    foundApp = directCandidate
                } else if let nested = try FileManager.default.contentsOfDirectory(at: extractDir, includingPropertiesForKeys: nil)
                    .first(where: { $0.pathExtension == "app" }) {
                    foundApp = nested
                } else {
                    throw MacUpdateError.appBundleNotFound
                }

                let plistURL = foundApp.appendingPathComponent("Contents/Info.plist")
                if let plistData = try? Data(contentsOf: plistURL),
                   let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
                   let bid = plist["CFBundleIdentifier"] as? String {
                    guard bid == "com.glassgate.menubar" else {
                        throw MacUpdateError.bundleIdentifierMismatch(bid)
                    }
                } else {
                    throw MacUpdateError.bundleIdentifierMismatch("(missing Info.plist)")
                }

                let newSig = MacUpdateVerification.inspectCodeSignature(appURL: foundApp)
                guard newSig.valid else {
                    throw MacUpdateError.signatureInvalid(newSig.errorDetail ?? "invalid signature")
                }

                if let expectedTeam = currentSig.teamIdentifier {
                    guard newSig.teamIdentifier == expectedTeam else {
                        throw MacUpdateError.teamIdentifierMismatch(expected: expectedTeam, actual: newSig.teamIdentifier)
                    }
                }

                // Clear quarantine flag only after SHA-256 + code signature verification succeeded
                let xattrProc = Process()
                xattrProc.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
                xattrProc.arguments = ["-dr", "com.apple.quarantine", foundApp.path]
                xattrProc.standardError = Pipe()
                xattrProc.standardOutput = Pipe()
                try? xattrProc.run()
                xattrProc.waitUntilExit()

                return foundApp
            }.value

            state = .installing(release)

            let backupURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("Glassgate-backup-\(UUID().uuidString).app")
            try? FileManager.default.removeItem(at: backupURL)

            do {
                try FileManager.default.moveItem(at: bundleURL, to: backupURL)
                do {
                    try FileManager.default.moveItem(at: stagedAppURL, to: bundleURL)
                } catch {
                    // Roll back original bundle if placing the new bundle failed
                    try? FileManager.default.moveItem(at: backupURL, to: bundleURL)
                    throw MacUpdateError.installFailed(error.localizedDescription)
                }
            } catch {
                throw MacUpdateError.installFailed(error.localizedDescription)
            }

            try? FileManager.default.trashItem(at: backupURL, resultingItemURL: nil)

            // Clean temporary files explicitly before terminating (exit(0) skips Swift defer blocks).
            if let zip = downloadedZipURL {
                try? FileManager.default.removeItem(at: zip)
                downloadedZipURL = nil
            }
            try? FileManager.default.removeItem(at: tempStage)

            MacGlassgateTelemetry.shared.capture("macos_update_installed", properties: [
                "outcome": "installed"
            ])

            // Spawn a detached relaunch helper that waits for this PID to fully exit before opening the new bundle.
            _ = try MacUpdateVerification.spawnDetachedProcess(
                executablePath: "/bin/sh",
                arguments: MacUpdateVerification.makeRelaunchArguments(
                    bundlePath: bundleURL.path,
                    parentPID: ProcessInfo.processInfo.processIdentifier
                )
            )

            await terminateForRelaunch()
        } catch {
            MacGlassgateTelemetry.shared.capture("macos_update_installed", properties: [
                "outcome": "failed"
            ])
            state = .error(error.localizedDescription)
        }
    }

    /// Ends any open SwiftUI/AppKit modal sheets (which otherwise cause `NSApplication.terminate` to abort)
    /// and guarantees the old app process exits so the relaunch helper can open the newly installed version cleanly.
    public static func dismissAllSheetsAndWindows() {
        if NSApplication.shared.modalWindow != nil {
            NSApplication.shared.abortModal()
        }
        for window in NSApplication.shared.windows {
            for sheet in window.sheets {
                window.endSheet(sheet)
                sheet.orderOut(nil)
            }
            if let attached = window.attachedSheet {
                window.endSheet(attached)
                attached.orderOut(nil)
            }
        }
        for window in NSApplication.shared.windows {
            window.orderOut(nil)
        }
    }

    private func terminateForRelaunch() async {
        stopAutomaticSchedule()
        onBeforeTerminateForUpdate?()
        showUpdateSheet = false
        Self.dismissAllSheetsAndWindows()

        // Backstop scheduled before any suspension point: guarantees exit even if the task is
        // cancelled during sheet dismissal or if AppKit declines `terminate(_:)`.
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.6) {
            Darwin.exit(0)
        }

        // Allow AppKit one brief cycle to finish detaching sheets so `terminate` exits cleanly without beeping.
        try? await Task.sleep(nanoseconds: 100_000_000)
        NSApplication.shared.terminate(nil)
    }

    public func openReleaseOrDownload(_ url: URL) {
        NSWorkspace.shared.open(url)
    }
}
