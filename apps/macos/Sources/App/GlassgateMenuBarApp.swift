import SwiftUI
import AppKit
import GlassgateCore

@MainActor
final class GlassgateMacAppDelegate: NSObject, NSApplicationDelegate {
    weak var store: MacCompanionStore?
    let popupController = MacApprovalPopupController()
    private var windowCloseObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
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

    func applicationWillTerminate(_ notification: Notification) {
        popupController.hide()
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
        appDelegate.popupController.attach(store: store) {
            presentMainWindow(section: .approvals)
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

            if !store.pendingApprovals.isEmpty {
                Divider()
                Button("Show Approval Popup") {
                    store.showPopupForPending()
                }
                Button("Review \(store.pendingApprovalsCount) Pending Approval\(store.pendingApprovalsCount == 1 ? "" : "s")…") {
                    presentMainWindow(section: .approvals)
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
                store.stopLiveStream()
                store.updater.stopAutomaticSchedule()
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q", modifiers: .command)
        } label: {
            HStack(spacing: 4) {
                Image(nsImage: makeMenuBarTemplateIcon())
                if store.isPaused {
                    Text("Paused")
                        .font(.caption2.weight(.semibold))
                } else if store.pendingApprovalsCount > 0 {
                    Text("\(store.pendingApprovalsCount)")
                        .font(.caption2.weight(.bold))
                }
            }
            .onAppear {
                attachPopupIfNeeded()
            }
        }
    }
}
