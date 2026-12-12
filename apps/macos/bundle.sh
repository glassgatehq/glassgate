#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
MACOS_DIR="$ROOT_DIR/apps/macos"
DIST_DIR="$MACOS_DIR/dist"
APP_BUNDLE="$DIST_DIR/Glassgate.app"

ARCH_MODE="${GLASSGATE_MACOS_ARCH:-native}"
BUILD_DMG=0
BUILD_ZIP=0
DO_NOTARIZE=0
SKIP_LSREGISTER=0
SIGN_ID="${GLASSGATE_CODESIGN_IDENTITY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --universal)
      ARCH_MODE="universal"
      shift
      ;;
    --dmg)
      BUILD_DMG=1
      shift
      ;;
    --zip)
      BUILD_ZIP=1
      shift
      ;;
    --notarize)
      DO_NOTARIZE=1
      shift
      ;;
    --skip-lsregister)
      SKIP_LSREGISTER=1
      shift
      ;;
    --sign)
      SIGN_ID="${2:-}"
      shift 2
      ;;
    -h|--help)
      cat <<'HELP'
Usage: bash apps/macos/bundle.sh [options]

Options:
  --universal         Build universal arm64 + x86_64 Swift binary
  --dmg               Package Glassgate.app into a drag-to-Applications .dmg
  --zip               Package Glassgate.app into a .zip archive (ditto)
  --notarize          Notarize and staple .app (and .dmg/.zip) via xcrun notarytool
  --sign <identity>   Override codesign identity (or "-" for ad-hoc)
  --skip-lsregister   Do not register the bundle with LaunchServices

Environment variables:
  GLASSGATE_MACOS_ARCH         "native" (default) or "universal"
  GLASSGATE_CODESIGN_IDENTITY  Codesign identity (defaults to Developer ID Application, then Apple Development, then ad-hoc "-")
  GLASSGATE_VERSION            Release version string for archive filenames (defaults to package.json version)
  GLASSGATE_BUILD_NUMBER       CFBundleVersion (defaults to 1)
  APPLE_NOTARY_KEY_PATH        Path to App Store Connect API .p8 key for notarization
  APPLE_NOTARY_KEY_ID          App Store Connect API Key ID
  APPLE_NOTARY_ISSUER_ID       App Store Connect API Issuer ID
  APPLE_NOTARY_PROFILE         Alternative: xcrun notarytool keychain profile name
HELP
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

PKG_VERSION="0.3.0"
if command -v node >/dev/null 2>&1 && [[ -f "$ROOT_DIR/package.json" ]]; then
  PKG_VERSION="$(node -e "console.log(JSON.parse(require('fs').readFileSync('$ROOT_DIR/package.json','utf8')).version)")"
fi
FULL_VERSION="${GLASSGATE_VERSION:-$PKG_VERSION}"
if [[ "${FULL_VERSION%%-*}" =~ ^[0-9]+(\.[0-9]+){1,2}$ ]]; then
  SHORT_VERSION="${FULL_VERSION%%-*}"
else
  SHORT_VERSION="${PKG_VERSION%%-*}"
fi
BUNDLE_VERSION="${GLASSGATE_BUILD_NUMBER:-1}"

if [[ "$ARCH_MODE" == "universal" ]]; then
  ARCH_TAG="universal"
else
  ARCH_TAG="$(uname -m)"
fi

mkdir -p "$DIST_DIR"
WORK_TMP="$(mktemp -d)"
trap 'rm -rf "$WORK_TMP"' EXIT

echo "Building GlassgateMenuBar (release, $ARCH_MODE)..."
if [[ "$ARCH_MODE" == "universal" ]]; then
  (cd "$MACOS_DIR" && swift build -c release --arch arm64 --arch x86_64)
  BIN_DIR="$(cd "$MACOS_DIR" && swift build -c release --arch arm64 --arch x86_64 --show-bin-path)"
else
  (cd "$MACOS_DIR" && swift build -c release)
  BIN_DIR="$(cd "$MACOS_DIR" && swift build -c release --show-bin-path)"
fi
BIN_PATH="$BIN_DIR/GlassgateMenuBar"

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/Glassgate"
chmod +x "$APP_BUNDLE/Contents/MacOS/Glassgate"

# Generate native macOS AppIcon.icns so Finder, Spotlight, and Dock show the Glassgate logo
ICON_BASE="$WORK_TMP/AppIcon1024.png"
ICONSET_DIR="$WORK_TMP/AppIcon.iconset"
mkdir -p "$ICONSET_DIR"

swift - "$ICON_BASE" <<'SWIFT'
import AppKit

let outPath = CommandLine.arguments[1]
let px = 1024
let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: px,
    pixelsHigh: px,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
)!
rep.size = NSSize(width: px, height: px)

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

let rect = NSRect(x: 0, y: 0, width: px, height: px)
NSColor.clear.setFill()
rect.fill()

// macOS Big Sur+ squircle grid: 824x824 centered in 1024x1024
let cardRect = rect.insetBy(dx: 100, dy: 100)
let bg = NSBezierPath(roundedRect: cardRect, xRadius: 185, yRadius: 185)

NSGraphicsContext.saveGraphicsState()
let shadow = NSShadow()
shadow.shadowColor = NSColor.black.withAlphaComponent(0.24)
shadow.shadowOffset = NSSize(width: 0, height: -14)
shadow.shadowBlurRadius = 28
shadow.set()
NSColor(calibratedRed: 0.96, green: 0.95, blue: 1.0, alpha: 1).setFill()
bg.fill()
NSGraphicsContext.restoreGraphicsState()

let gradient = NSGradient(
    starting: NSColor(calibratedRed: 0.996, green: 0.994, blue: 1.0, alpha: 1),
    ending: NSColor(calibratedRed: 0.929, green: 0.906, blue: 0.992, alpha: 1)
)
gradient?.draw(in: bg, angle: -90)

NSColor(calibratedRed: 0.427, green: 0.157, blue: 0.851, alpha: 0.22).setStroke()
bg.lineWidth = 8
bg.stroke()

let inset = cardRect.insetBy(dx: 136, dy: 136)
let sx = inset.width / 24.0
let sy = inset.height / 24.0
// Flip Y locally so coordinates match SVG viewBox 0..24 top-down
func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
    NSPoint(x: inset.minX + x * sx, y: inset.maxY - y * sy)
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
silhouette.appendRect(NSRect(x: inset.minX + 8.5 * sx, y: inset.maxY - 15.0 * sy, width: 7.0 * sx, height: 6.0 * sy))
silhouette.appendRect(NSRect(x: inset.minX + 10.1 * sx, y: inset.maxY - 12.9 * sy, width: 1.2 * sx, height: 1.9 * sy))
silhouette.appendRect(NSRect(x: inset.minX + 12.7 * sx, y: inset.maxY - 12.9 * sy, width: 1.2 * sx, height: 1.9 * sy))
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

NSGraphicsContext.restoreGraphicsState()

if let data = rep.representation(using: .png, properties: [:]) {
    try data.write(to: URL(fileURLWithPath: outPath))
}
SWIFT

sips -z 16 16     "$ICON_BASE" --out "$ICONSET_DIR/icon_16x16.png" >/dev/null
sips -z 32 32     "$ICON_BASE" --out "$ICONSET_DIR/icon_16x16@2x.png" >/dev/null
sips -z 32 32     "$ICON_BASE" --out "$ICONSET_DIR/icon_32x32.png" >/dev/null
sips -z 64 64     "$ICON_BASE" --out "$ICONSET_DIR/icon_32x32@2x.png" >/dev/null
sips -z 128 128   "$ICON_BASE" --out "$ICONSET_DIR/icon_128x128.png" >/dev/null
sips -z 256 256   "$ICON_BASE" --out "$ICONSET_DIR/icon_128x128@2x.png" >/dev/null
sips -z 256 256   "$ICON_BASE" --out "$ICONSET_DIR/icon_256x256.png" >/dev/null
sips -z 512 512   "$ICON_BASE" --out "$ICONSET_DIR/icon_256x256@2x.png" >/dev/null
sips -z 512 512   "$ICON_BASE" --out "$ICONSET_DIR/icon_512x512.png" >/dev/null
cp "$ICON_BASE" "$ICONSET_DIR/icon_512x512@2x.png"
iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"

cat <<PLIST > "$APP_BUNDLE/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>Glassgate</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.glassgate.menubar</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>glassgate</string>
  <key>CFBundleDisplayName</key>
  <string>glassgate</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${SHORT_VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${BUNDLE_VERSION}</string>
  <key>GlassgateVersion</key>
  <string>${FULL_VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHumanReadableCopyright</key>
  <string>Copyright © 2026 Glassgate (AGPL-3.0-only)</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>com.glassgate.pair</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>glassgate</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | grep -F 'Developer ID Application:' | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
fi
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | grep -F 'Apple Development:' | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
fi
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="-"
fi

echo "Signing Glassgate.app with identity: $SIGN_ID"
if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --sign - "$APP_BUNDLE"
else
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_BUNDLE"
fi

codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

notary_submit() {
  local target="$1"
  if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "$target" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
  elif [[ -n "${APPLE_NOTARY_KEY_PATH:-}" && -n "${APPLE_NOTARY_KEY_ID:-}" && -n "${APPLE_NOTARY_ISSUER_ID:-}" ]]; then
    xcrun notarytool submit "$target" \
      --key "$APPLE_NOTARY_KEY_PATH" \
      --key-id "$APPLE_NOTARY_KEY_ID" \
      --issuer "$APPLE_NOTARY_ISSUER_ID" \
      --wait
  else
    echo "Error: --notarize requires APPLE_NOTARY_PROFILE or APPLE_NOTARY_KEY_PATH + APPLE_NOTARY_KEY_ID + APPLE_NOTARY_ISSUER_ID" >&2
    exit 1
  fi
}

if [[ "$DO_NOTARIZE" -eq 1 ]]; then
  if [[ "$SIGN_ID" != Developer\ ID\ Application:* ]]; then
    echo "Error: notarization requires a 'Developer ID Application:' signing identity (got: $SIGN_ID)" >&2
    exit 1
  fi
  NOTARY_ZIP="$WORK_TMP/Glassgate-notarize.zip"
  ditto -c -k --keepParent "$APP_BUNDLE" "$NOTARY_ZIP"
  echo "Submitting Glassgate.app for Apple notarization..."
  notary_submit "$NOTARY_ZIP"
  xcrun stapler staple "$APP_BUNDLE"
  xcrun stapler validate "$APP_BUNDLE"
  spctl --assess -vvv --type exec "$APP_BUNDLE"
fi

ARTIFACTS=()

if [[ "$BUILD_ZIP" -eq 1 ]]; then
  ZIP_PATH="$DIST_DIR/Glassgate-${FULL_VERSION}-macos-${ARCH_TAG}.zip"
  rm -f "$ZIP_PATH"
  ditto -c -k --keepParent "$APP_BUNDLE" "$ZIP_PATH"
  ARTIFACTS+=("$ZIP_PATH")
  echo "Created ZIP: $ZIP_PATH"
fi

if [[ "$BUILD_DMG" -eq 1 ]]; then
  DMG_PATH="$DIST_DIR/Glassgate-${FULL_VERSION}-macos-${ARCH_TAG}.dmg"
  DMG_STAGE="$WORK_TMP/dmg-stage"
  rm -rf "$DMG_STAGE" "$DMG_PATH"
  mkdir -p "$DMG_STAGE"
  cp -R "$APP_BUNDLE" "$DMG_STAGE/Glassgate.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  hdiutil create -volname "Glassgate" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
  if [[ "$SIGN_ID" == Developer\ ID\ Application:* ]]; then
    codesign --force --timestamp --sign "$SIGN_ID" "$DMG_PATH"
  fi
  if [[ "$DO_NOTARIZE" -eq 1 ]]; then
    echo "Submitting DMG for Apple notarization..."
    notary_submit "$DMG_PATH"
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
  fi
  ARTIFACTS+=("$DMG_PATH")
  echo "Created DMG: $DMG_PATH"
fi

if [[ ${#ARTIFACTS[@]} -gt 0 ]]; then
  ARTIFACT_NAMES=()
  for a in "${ARTIFACTS[@]}"; do
    ARTIFACT_NAMES+=("$(basename "$a")")
  done
  (cd "$DIST_DIR" && shasum -a 256 "${ARTIFACT_NAMES[@]}" > SHA256SUMS.txt)
  echo "Checksums written: $DIST_DIR/SHA256SUMS.txt"
fi

if [[ "$SKIP_LSREGISTER" -eq 0 ]]; then
  LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
  if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -f "$APP_BUNDLE" >/dev/null 2>&1 || true
  fi
fi

echo "Bundled: $APP_BUNDLE (version=${SHORT_VERSION}, build=${BUNDLE_VERSION}, arch=${ARCH_MODE})"
