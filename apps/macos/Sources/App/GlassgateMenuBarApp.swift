import SwiftUI
import AppKit
import UserNotifications
import GlassgateCore

@MainActor
final class GlassgateMacAppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    weak var store: MacCompanionStore?
    let popupController = MacApprovalPopupController()
    var onOpenApprovals: (() -> Void)?
    private var windowCloseObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        terminateDuplicateInstancesIfBundled()
        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().delegate = self
        }
        NSApplication.shared.applicationIconImage = makeAppDockIcon()
        windowCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { _ in
            Task { @MainActor in
                // After the main window closes, stay quietly in the menu bar without cluttering the Dock.
                try? await Task.sleep(nanoseconds: 100_000_000)
                let hasVisibleAppWindow = NSApplication.shared.windows.contains {
                    $0.isVisible && $0.canBecomeMain && !($0 is NSPanel)
                }
                if !hasVisibleAppWindow {
                    NSApplication.shared.setActivationPolicy(.accessory)
                }
            }
        }
    }

    /// Closes any older running Glassgate menu bar instance (including earlier versions whose updater sheet
    /// prevented `NSApplication.terminate` during Install & Relaunch).
    private func terminateDuplicateInstancesIfBundled() {
        guard let bundleID = Bundle.main.bundleIdentifier, bundleID == "com.glassgate.menubar" else {
            return
        }
        let currentApp = NSRunningApplication.current
        let currentPID = currentApp.processIdentifier
        let currentLaunch = currentApp.launchDate
        let duplicates = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).filter { other in
            guard other.processIdentifier != currentPID, !other.isTerminated else { return false }
            if let myDate = currentLaunch, let otherDate = other.launchDate {
                if otherDate > myDate { return false }
                if otherDate == myDate && other.processIdentifier > currentPID { return false }
            }
            return true
        }
        guard !duplicates.isEmpty else { return }

        for app in duplicates {
            _ = app.terminate()
        }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 400_000_000)
            for app in duplicates where !app.isTerminated {
                _ = app.forceTerminate()
            }
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        .terminateNow
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor [weak self] in
            await self?.store?.refreshAll()
        }
        completionHandler([.banner, .sound, .list])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor [weak self] in
            self?.onOpenApprovals?()
            await self?.store?.refreshAll()
        }
        completionHandler()
    }

    func applicationWillTerminate(_ notification: Notification) {
        popupController.hideImmediately()
        store?.stopLiveStream()
        store?.updater.stopAutomaticSchedule()
    }
}

@main
struct GlassgateMenuBarApp: App {
    @NSApplicationDelegateAdaptor(GlassgateMacAppDelegate.self) private var appDelegate
    @StateObject private var store = MacCompanionStore()
    @Environment(\.openWindow) private var openWindow

    private func presentMainWindow(section: MacCompanionSection? = nil) {
        if let section {
            store.selectedSection = section
        }
        NSApplication.shared.setActivationPolicy(.regular)
        openWindow(id: "main-mac")
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    private func attachPopupIfNeeded() {
        appDelegate.store = store
        appDelegate.onOpenApprovals = {
            presentMainWindow(section: .approvals)
        }
        appDelegate.popupController.attach(store: store) {
            presentMainWindow(section: .approvals)
        }
        store.updater.onBeforeTerminateForUpdate = { [weak appDelegate, weak store] in
            appDelegate?.popupController.hideImmediately()
            store?.stopLiveStream()
        }
    }

    var body: some Scene {
        Window("glassgate", id: "main-mac") {
            MacCompanionRootView(store: store)
                .onAppear {
                    attachPopupIfNeeded()
                    NSApplication.shared.setActivationPolicy(.regular)
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
                .onOpenURL { url in
                    guard url.scheme == "glassgate" else { return }
                    presentMainWindow()
                    store.applyPastedPairingInput(url.absoluteString)
                    store.pairingInput = url.absoluteString
                    Task { await store.linkWithInput(url.absoluteString) }
                }
        }
        .defaultSize(width: 400, height: 560)
        .handlesExternalEvents(matching: Set(arrayLiteral: "*"))
        .commands {
            CommandMenu("glassgate") {
                Button("Approvals") {
                    presentMainWindow(section: .approvals)
                }
                .keyboardShortcut("1", modifiers: .command)
                .disabled(!store.isLinked)

                Button("Activity") {
                    presentMainWindow(section: .activity)
                }
                .keyboardShortcut("2", modifiers: .command)
                .disabled(!store.isLinked)

                Button("This Mac") {
                    presentMainWindow(section: .device)
                }
                .keyboardShortcut("3", modifiers: .command)
                .disabled(!store.isLinked)

                Divider()

                Button("Refresh") {
                    Task { await store.refreshAll() }
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!store.isLinked)

                Button("Open Web Cockpit") {
                    store.openWebCockpit()
                }
                .keyboardShortcut("o", modifiers: .command)
                .disabled(!store.isLinked)

                Divider()

                Button(
                    store.updater.availableRelease.map { "Update Available (v\($0.version.displayString))…" }
                        ?? "Check for Updates…"
                ) {
                    presentMainWindow()
                    if store.updater.availableRelease != nil {
                        store.updater.showUpdateSheet = true
                    } else {
                        Task { await store.updater.checkForUpdates(userInitiated: true) }
                    }
                }

                Divider()

                if store.hasApiSession {
                    Button(store.isPaused ? "Resume All AI…" : "Pause All AI") {
                        Task {
                            if store.isPaused {
                                await store.triggerRestore()
                            } else {
                                await store.triggerLockdown()
                            }
                        }
                    }
                    .keyboardShortcut("p", modifiers: [.command, .shift])
                }
            }
        }

        MenuBarExtra {
            Text("glassgate · \(store.overallStatusLabel)")
            if store.isLinked {
                Text(store.friendlyServerHost)
            }

            if !store.pendingApprovals.isEmpty || !store.pendingMemorySuggestions.isEmpty {
                Divider()
                if !store.pendingApprovals.isEmpty {
                    Button("Show Approval Popup") {
                        store.showPopupForPending()
                    }
                    Button("Review \(store.pendingApprovalsCount) Pending Approval\(store.pendingApprovalsCount == 1 ? "" : "s")…") {
                        presentMainWindow(section: .approvals)
                    }
                }
                if !store.pendingMemorySuggestions.isEmpty {
                    let count = store.pendingMemorySuggestions.count
                    Button("Review \(count) Memory Suggestion\(count == 1 ? "" : "s")…") {
                        presentMainWindow(section: .approvals)
                    }
                }
            }

            Divider()

            Button("Open glassgate") {
                presentMainWindow()
            }

            if store.isLinked {
                Button("Activity") {
                    presentMainWindow(section: .activity)
                }

                Button("Open Web Cockpit") {
                    store.openWebCockpit()
                }
            }

            if store.hasApiSession {
                Divider()
                Button(store.isPaused ? "Resume All AI…" : "Pause All AI") {
                    Task {
                        if store.isPaused {
                            await store.triggerRestore()
                        } else {
                            await store.triggerLockdown()
                        }
                    }
                }
            }

            Divider()

            if let release = store.updater.availableRelease {
                Button("Update Available: v\(release.version.displayString)…") {
                    presentMainWindow()
                    store.updater.showUpdateSheet = true
                }
            } else {
                Button("Check for Updates…") {
                    presentMainWindow()
                    Task { await store.updater.checkForUpdates(userInitiated: true) }
                }
            }

            Text("Version \(MacAppVersion.current)")
            Button("Quit glassgate") {
                appDelegate.popupController.hideImmediately()
                store.stopLiveStream()
                store.updater.stopAutomaticSchedule()
                MacAppUpdater.dismissAllSheetsAndWindows()
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q", modifiers: .command)
        } label: {
            HStack(spacing: 4) {
                Image(nsImage: makeMenuBarTemplateIcon())
                if store.isPaused {
                    Text("Paused")
                        .font(.caption2.weight(.semibold))
                } else if store.totalPendingInboxCount > 0 {
                    Text("\(store.totalPendingInboxCount)")
                        .font(.caption2.weight(.bold))
                }
            }
            .onAppear {
                attachPopupIfNeeded()
            }
        }
    }
}
