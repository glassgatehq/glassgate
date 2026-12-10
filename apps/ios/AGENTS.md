# apps/ios/AGENTS.md

Scoped instructions for the native SwiftUI iOS companion (`apps/ios/`). Follow root [`AGENTS.md`](../../AGENTS.md) for all repo-wide rules.

## Build & Project Generation

- `project.yml` is the source of truth; regenerate `Glassgate.xcodeproj` via `xcodegen` rather than hand-editing `.pbxproj`.
- Build and run unit tests on macOS with Xcode installed:
  ```bash
  cd apps/ios && xcodegen generate && xcodebuild test -scheme Glassgate -destination 'platform=iOS Simulator,name=iPhone 16'
  ```

## Subsystem Security Invariants

1. **Biometric-gated P-256 key:** Protect the device approval signing key with Secure Enclave / `LocalAuthentication` (Face ID / Touch ID). Never downgrade biometric approval checks to silent background signing or fall back to a software key on physical Secure Enclave hardware.
2. **SPKI TLS pinning & hardened sessions:** Route all non-loopback API and SSE requests through `GlassgatePinnedSession` (`.ephemeral`, TLS 1.2+ floor, SPKI SHA-256 pinning layered on `SecTrustEvaluateWithError`, no cross-host redirects or HTTPS downgrades). Keep `NSAllowsLocalNetworking: YES` instead of `NSAllowsArbitraryLoads: YES`.
3. **Opaque push payloads:** Treat APNs payloads as opaque wake-up hints (`approvalId` only); always fetch full approval details over TLS from the user's paired Glassgate instance.
4. **Verify before display:** Clearly separate verified operation facts from unverified agent-reported reasons in `ApprovalsInboxView.swift`, and mask UI contents when `scenePhase != .active`.
5. **No secrets in QR codes or logs:** Pairing flows must exchange short-lived single-use challenges and register public keys—never embed long-lived credentials in QR payloads or `print`/OSLog output.
6. **Bundle identifier:** `com.glassgate.companion` (`Glassgate` and `GlassgateTests` targets).
