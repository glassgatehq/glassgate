import SwiftUI
import AppKit
import GlassgateCore

@MainActor
final class MacApprovalPopupController {
    private var panel: NSPanel?
    private weak var store: MacCompanionStore?
    private var openMainHandler: (() -> Void)?

    func attach(store: MacCompanionStore, openMain: @escaping () -> Void) {
        self.store = store
        self.openMainHandler = openMain
        store.onPopupChange = { [weak self] item in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let item {
                    self.present(item: item)
                } else {
                    self.hide()
                }
            }
        }
        if let current = store.activePopupApproval {
            present(item: current)
        }
    }

    func present(item: MacApprovalItem) {
        guard let store else { return }
        let rootView = MacApprovalPopupView(
            store: store,
            item: item,
            onDismiss: { [weak self] in
                self?.store?.dismissPopup(for: item.id)
            },
            onOpenMain: { [weak self] in
                self?.openMainHandler?()
            }
        )

        if let existing = panel {
            if let hosting = existing.contentView as? NSHostingView<MacApprovalPopupView> {
                hosting.rootView = rootView
            } else {
                existing.contentView = NSHostingView(rootView: rootView)
            }
            resizeAndPosition(existing)
            if !existing.isVisible {
                existing.alphaValue = 0
                existing.orderFrontRegardless()
                NSAnimationContext.runAnimationGroup { ctx in
                    ctx.duration = 0.18
                    existing.animator().alphaValue = 1
                }
            }
            return
        }

        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 356, height: 260),
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered,
            defer: false
        )
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.isMovableByWindowBackground = true
        panel.hidesOnDeactivate = false

        let hosting = NSHostingView(rootView: rootView)
        panel.contentView = hosting
        resizeAndPosition(panel)
        panel.alphaValue = 0
        panel.orderFrontRegardless()
        NSAnimationContext.runAnimationGroup { ctx in
            ctx.duration = 0.18
            panel.animator().alphaValue = 1
        }
        self.panel = panel
    }

    func hide() {
        guard let panel else { return }
        NSAnimationContext.runAnimationGroup({ ctx in
            ctx.duration = 0.14
            panel.animator().alphaValue = 0
        }, completionHandler: { [weak self] in
            Task { @MainActor [weak self] in
                self?.panel?.orderOut(nil)
            }
        })
    }

    func hideImmediately() {
        panel?.orderOut(nil)
    }

    private func resizeAndPosition(_ panel: NSPanel) {
        guard let hosting = panel.contentView else { return }
        let fitting = hosting.fittingSize
        let width: CGFloat = 356
        let height = max(210, min(420, fitting.height))
        let screenFrame = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1280, height: 800)
        let origin = NSPoint(
            x: screenFrame.maxX - width - 16,
            y: screenFrame.maxY - height - 12
        )
        panel.setFrame(NSRect(origin: origin, size: NSSize(width: width, height: height)), display: true)
    }
}

struct MacApprovalPopupView: View {
    @ObservedObject var store: MacCompanionStore
    let item: MacApprovalItem
    let onDismiss: () -> Void
    let onOpenMain: () -> Void

    var body: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                BrandMarkView(size: 16)
                BrandWordmarkView(font: .caption.monospaced().bold())

                if store.pendingApprovalsCount > 1 {
                    MacStatusTag(
                        text: "\(store.pendingApprovalsCount) waiting",
                        color: .glassgateAccent
                    )
                }

                Spacer()

                Button("Open") {
                    onOpenMain()
                }
                .buttonStyle(.plain)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)

                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 22, height: 22)
                        .background(Color.primary.opacity(0.06), in: Circle())
                }
                .buttonStyle(.plain)
                .help("Dismiss popup")
            }

            TimelineView(.periodic(from: .now, by: 1)) { context in
                MacApprovalCard(
                    item: item,
                    store: store,
                    isPrimaryCard: true,
                    now: context.date,
                    compactPopup: true,
                    onInspect: { onOpenMain() }
                )
            }
        }
        .padding(12)
        .frame(width: 356)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75)
        )
    }
}
