import SwiftUI
import AppKit

extension Color {
    /// Adaptive Glassgate violet accent that maintains legible contrast in both Light and Dark macOS appearances.
    static let glassgateAccent = Color(nsColor: NSColor(name: nil) { appearance in
        if appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua {
            return NSColor(srgbRed: 0.655, green: 0.545, blue: 0.980, alpha: 1.0) // #A78BFA
        }
        return NSColor(srgbRed: 0.427, green: 0.157, blue: 0.851, alpha: 1.0) // #6D28D9
    })
}

/// Isometric glass cube with pixel agent silhouette inside (matches Web Cockpit BrandMark & iOS app).
struct BrandMarkView: View {
    var size: CGFloat = 28
    var tint: Color = .glassgateAccent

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
                with: .color(tint.opacity(0.42)),
                style: StrokeStyle(lineWidth: 1.3 * min(sx, sy), lineCap: .round, lineJoin: .round)
            )

            var silhouette = Path()
            silhouette.addRect(CGRect(x: 8.5 * sx, y: 9.0 * sy, width: 7.0 * sx, height: 6.0 * sy))
            silhouette.addRect(CGRect(x: 10.1 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
            silhouette.addRect(CGRect(x: 12.7 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
            ctx.fill(silhouette, with: .color(tint), style: FillStyle(eoFill: true))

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
                with: .color(tint),
                style: StrokeStyle(lineWidth: 1.8 * min(sx, sy), lineJoin: .round)
            )
        }
        .frame(width: size, height: size)
        .accessibilityLabel("glassgate")
    }
}

/// Two-tone monospaced wordmark matching glassgate Web Cockpit & iOS app (`glass` + `gate`).
struct BrandWordmarkView: View {
    var font: Font = .title2.monospaced().bold()

    var body: some View {
        (Text("glass").foregroundStyle(.primary) + Text("gate").foregroundStyle(Color.glassgateAccent))
            .font(font)
            .tracking(-0.6)
            .accessibilityLabel("glassgate")
    }
}

/// VS Code–inspired subtle shaded isometric Glassgate watermark centered in the background canvas.
/// Uses directional 3-facet cube shading so it has quiet sculptural depth without distracting from content.
struct GlassgateWatermarkBackground: View {
    enum Emphasis {
        case subtle      // Behind active cards / scroll content
        case prominent   // Behind empty states & welcome canvas (like VS Code empty workspace)
    }

    var emphasis: Emphasis = .subtle
    var logoSize: CGFloat = 230
    var verticalOffset: CGFloat = 0

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    private var masterOpacity: Double {
        let base: Double
        switch (emphasis, colorScheme) {
        case (.prominent, .dark): base = 0.105
        case (.prominent, _): base = 0.075
        case (.subtle, .dark): base = 0.055
        case (.subtle, _): base = 0.040
        }
        if colorSchemeContrast == .increased || reduceTransparency {
            return base * 0.55
        }
        return base
    }

    var body: some View {
        ZStack {
            // Very soft ambient violet wash behind the shaded cube
            RadialGradient(
                colors: [
                    Color.glassgateAccent.opacity(masterOpacity * 0.55),
                    Color.clear
                ],
                center: .center,
                startRadius: logoSize * 0.08,
                endRadius: logoSize * 0.92
            )
            .frame(width: logoSize * 1.9, height: logoSize * 1.9)

            Canvas { ctx, canvasSize in
                let sx = canvasSize.width / 24.0
                let sy = canvasSize.height / 24.0
                let scale = min(sx, sy)
                func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                    CGPoint(x: x * sx, y: y * sy)
                }

                // Shaded isometric cube facets (directional top-left lighting)
                var topFacet = Path()
                topFacet.move(to: pt(12, 2.5))
                topFacet.addLine(to: pt(20.2, 7.25))
                topFacet.addLine(to: pt(12, 12))
                topFacet.addLine(to: pt(3.8, 7.25))
                topFacet.closeSubpath()

                var leftFacet = Path()
                leftFacet.move(to: pt(3.8, 7.25))
                leftFacet.addLine(to: pt(12, 12))
                leftFacet.addLine(to: pt(12, 21.5))
                leftFacet.addLine(to: pt(3.8, 16.75))
                leftFacet.closeSubpath()

                var rightFacet = Path()
                rightFacet.move(to: pt(20.2, 7.25))
                rightFacet.addLine(to: pt(20.2, 16.75))
                rightFacet.addLine(to: pt(12, 21.5))
                rightFacet.addLine(to: pt(12, 12))
                rightFacet.closeSubpath()

                let facetBase = colorScheme == .dark ? Color.white : Color.black
                ctx.fill(topFacet, with: .color(Color.glassgateAccent.opacity(0.28)))
                ctx.fill(leftFacet, with: .color(facetBase.opacity(0.26)))
                ctx.fill(rightFacet, with: .color(facetBase.opacity(0.46)))

                // Crisp internal glass seams
                var seams = Path()
                seams.move(to: pt(3.8, 7.25))
                seams.addLine(to: pt(12, 12))
                seams.addLine(to: pt(20.2, 7.25))
                seams.move(to: pt(12, 12))
                seams.addLine(to: pt(12, 21.5))
                ctx.stroke(
                    seams,
                    with: .color(facetBase.opacity(0.50)),
                    style: StrokeStyle(lineWidth: 1.15 * scale, lineCap: .round, lineJoin: .round)
                )

                // Sculpted pixel-agent silhouette
                var silhouette = Path()
                silhouette.addRect(CGRect(x: 8.5 * sx, y: 9.0 * sy, width: 7.0 * sx, height: 6.0 * sy))
                silhouette.addRect(CGRect(x: 10.1 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
                silhouette.addRect(CGRect(x: 12.7 * sx, y: 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
                ctx.fill(
                    silhouette,
                    with: .color(facetBase.opacity(0.75)),
                    style: FillStyle(eoFill: true)
                )

                // Outer isometric hex edge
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
                    with: .color(facetBase.opacity(0.85)),
                    style: StrokeStyle(lineWidth: 1.75 * scale, lineJoin: .round)
                )
            }
            .frame(width: logoSize, height: logoSize)
            .opacity(masterOpacity)
        }
        .offset(y: verticalOffset)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// Crisp, larger 22×22 macOS menu bar template icon so the Glassgate cube reads clearly beside system icons.
@MainActor
func makeMenuBarTemplateIcon() -> NSImage {
    let size = NSSize(width: 22, height: 22)
    let image = NSImage(size: size, flipped: true) { rect in
        // Tight 1pt bleed so the hexagon fills the full visual height of the macOS menu bar
        let inset = rect.insetBy(dx: 0.6, dy: 0.6)
        let sx = inset.width / 24.0
        let sy = inset.height / 24.0
        func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
            NSPoint(x: inset.minX + x * sx, y: inset.minY + y * sy)
        }

        NSColor.labelColor.withAlphaComponent(0.42).setStroke()
        let seams = NSBezierPath()
        seams.lineWidth = 1.45 * sx
        seams.lineCapStyle = .round
        seams.lineJoinStyle = .round
        seams.move(to: pt(3.2, 7.0))
        seams.line(to: pt(12, 12.1))
        seams.line(to: pt(20.8, 7.0))
        seams.move(to: pt(12, 12.1))
        seams.line(to: pt(12, 22.1))
        seams.stroke()

        NSColor.labelColor.setFill()
        let silhouette = NSBezierPath()
        silhouette.windingRule = .evenOdd
        silhouette.appendRect(NSRect(x: inset.minX + 8.1 * sx, y: inset.minY + 8.7 * sy, width: 7.8 * sx, height: 6.6 * sy))
        silhouette.appendRect(NSRect(x: inset.minX + 9.8 * sx, y: inset.minY + 10.9 * sy, width: 1.4 * sx, height: 2.2 * sy))
        silhouette.appendRect(NSRect(x: inset.minX + 12.8 * sx, y: inset.minY + 10.9 * sy, width: 1.4 * sx, height: 2.2 * sy))
        silhouette.fill()

        NSColor.labelColor.setStroke()
        let hex = NSBezierPath()
        hex.lineWidth = 2.05 * sx
        hex.lineJoinStyle = .round
        hex.move(to: pt(12, 1.9))
        hex.line(to: pt(20.8, 7.0))
        hex.line(to: pt(20.8, 17.0))
        hex.line(to: pt(12, 22.1))
        hex.line(to: pt(3.2, 17.0))
        hex.line(to: pt(3.2, 7.0))
        hex.close()
        hex.stroke()
        return true
    }
    image.isTemplate = true
    return image
}

@MainActor
func makeAppDockIcon() -> NSImage {
    let size = NSSize(width: 512, height: 512)
    return NSImage(size: size, flipped: true) { rect in
        let cardRect = rect.insetBy(dx: 48, dy: 48)
        let bg = NSBezierPath(roundedRect: cardRect, xRadius: 96, yRadius: 96)

        NSGraphicsContext.saveGraphicsState()
        let shadow = NSShadow()
        shadow.shadowColor = NSColor.black.withAlphaComponent(0.22)
        shadow.shadowOffset = NSSize(width: 0, height: -8)
        shadow.shadowBlurRadius = 18
        shadow.set()
        NSColor(calibratedRed: 0.96, green: 0.95, blue: 1.0, alpha: 1).setFill()
        bg.fill()
        NSGraphicsContext.restoreGraphicsState()

        let gradient = NSGradient(
            starting: NSColor(calibratedRed: 0.996, green: 0.994, blue: 1.0, alpha: 1),
            ending: NSColor(calibratedRed: 0.929, green: 0.906, blue: 0.992, alpha: 1)
        )
        gradient?.draw(in: bg, angle: 90)

        NSColor(calibratedRed: 0.427, green: 0.157, blue: 0.851, alpha: 0.22).setStroke()
        bg.lineWidth = 5
        bg.stroke()

        let inset = cardRect.insetBy(dx: 72, dy: 72)
        let sx = inset.width / 24.0
        let sy = inset.height / 24.0
        func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
            NSPoint(x: inset.minX + x * sx, y: inset.minY + y * sy)
        }

        let violet = NSColor(calibratedRed: 0.427, green: 0.157, blue: 0.851, alpha: 1)
        violet.withAlphaComponent(0.40).setStroke()
        let seams = NSBezierPath()
        seams.lineWidth = 1.45 * sx
        seams.lineCapStyle = .round
        seams.lineJoinStyle = .round
        seams.move(to: pt(3.8, 7.25))
        seams.line(to: pt(12, 12))
        seams.line(to: pt(20.2, 7.25))
        seams.move(to: pt(12, 12))
        seams.line(to: pt(12, 21.5))
        seams.stroke()

        violet.setFill()
        let silhouette = NSBezierPath()
        silhouette.windingRule = .evenOdd
        silhouette.appendRect(NSRect(x: inset.minX + 8.5 * sx, y: inset.minY + 9.0 * sy, width: 7.0 * sx, height: 6.0 * sy))
        silhouette.appendRect(NSRect(x: inset.minX + 10.1 * sx, y: inset.minY + 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
        silhouette.appendRect(NSRect(x: inset.minX + 12.7 * sx, y: inset.minY + 11.0 * sy, width: 1.2 * sx, height: 1.9 * sy))
        silhouette.fill()

        violet.setStroke()
        let hex = NSBezierPath()
        hex.lineWidth = 1.95 * sx
        hex.lineJoinStyle = .round
        hex.move(to: pt(12, 2.5))
        hex.line(to: pt(20.2, 7.25))
        hex.line(to: pt(20.2, 16.75))
        hex.line(to: pt(12, 21.5))
        hex.line(to: pt(3.8, 16.75))
        hex.line(to: pt(3.8, 7.25))
        hex.close()
        hex.stroke()
        return true
    }
}

extension View {
    @ViewBuilder
    func macPrimaryButtonStyle() -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.buttonStyle(.glassProminent)
                .tint(.glassgateAccent)
        } else {
            self.buttonStyle(.borderedProminent)
                .tint(.glassgateAccent)
        }
        #else
        self.buttonStyle(.borderedProminent)
            .tint(.glassgateAccent)
        #endif
    }

    @ViewBuilder
    func macSecondaryButtonStyle() -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.buttonStyle(.glass)
        } else {
            self.buttonStyle(.bordered)
        }
        #else
        self.buttonStyle(.bordered)
        #endif
    }

    /// Standard native macOS content-layer card (never uses Liquid Glass on content).
    func macContentCard(cornerRadius: CGFloat = 12) -> some View {
        self
            .background(
                Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(nsColor: .separatorColor).opacity(0.65), lineWidth: 0.75)
            )
    }
}

/// Semantic status tag combining an icon and text label so meaning never relies on color alone.
struct MacStatusTag: View {
    let text: String
    var color: Color = .secondary
    var systemImage: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .imageScale(.small)
            }
            Text(text)
        }
        .font(.caption.weight(.medium))
        .foregroundStyle(color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(
            color == .secondary ? Color.primary.opacity(0.06) : color.opacity(0.14),
            in: Capsule()
        )
    }
}

/// Compact keyboard shortcut keycap row (VS Code–inspired quiet shortcut hint).
struct MacShortcutHint: View {
    let keys: String
    let label: String

    var body: some View {
        HStack(spacing: 5) {
            Text(keys)
                .font(.caption2.monospaced().weight(.medium))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(
                    Color.primary.opacity(0.06),
                    in: RoundedRectangle(cornerRadius: 4, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.10), lineWidth: 0.5)
                )
            Text(label)
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
    }
}

struct MacFactRow: View {
    let label: String
    let value: String
    var isMonospaced: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(isMonospaced ? .caption.monospaced() : .caption.weight(.medium))
                .foregroundStyle(.primary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }
}
