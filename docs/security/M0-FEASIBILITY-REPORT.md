# M0 Feasibility Report: Git SSH Signing & Cross-Device Approval

**Date:** 2026-12-03 (Updated 2026-12-06)  
**Environment Verified:** macOS arm64, Git `2.50.0`, OpenSSH `ssh-keygen`, Xcode `27.0` (`xcodegen` available), Node `v22.23.1`, Go `1.26.4`, PostgreSQL `17.4`.

## 1. Git SSH Signing Invocation Contract (Measured)

Tested against an isolated temporary repository (`git config --local`) with synthetic throwaway Ed25519 keys:

1. **`git commit -S`** invokes `gpg.ssh.program` with:
   ```text
   -Y sign -n git -f <signingkey-path-or-temp-file> <temp-buffer-file>
   ```
   - `<temp-buffer-file>` contains the raw Git commit header + message (`tree`, optional `parent`s, `author`, `committer`, blank line, commit message).
   - Git expects the ASCII-armored `SSHSIG` signature written to `<temp-buffer-file>.sig` (`-----BEGIN SSH SIGNATURE----- ... -----END SSH SIGNATURE-----`).
   - Nonzero exit code aborts the commit cleanly with no unsigned fallback.
2. **`git verify-commit HEAD`** invokes `gpg.ssh.program` twice:
   - `-Y find-principals -f <allowed_signers> -s <sig_file> -Overify-time=<ts>`
   - `-Y verify -n git -f <allowed_signers> -I <principal> -s <sig_file> -Overify-time=<ts>` (passing raw commit bytes on `stdin`).

## 2. Signing Without Exporting Private Keys (Measured)

Tested with an isolated `ssh-agent` (`SSH_AUTH_SOCK`) where the synthetic private key was moved out of reach of `ssh-keygen` and only the `.pub` file was supplied:

- `SSH_AUTH_SOCK=<socket> ssh-keygen -Y sign -n git -f <key.pub> <payload>` succeeded and `ssh-keygen -Y verify` returned `Good "git" signature`.
- `glassgate-node` invokes `ssh-keygen -Y sign -n git` against the configured local `SSH_AUTH_SOCK` without shell interpolation and never exports private key material.

## 3. Envelope Encryption & `SecretHandle` Isolation

- Workspace credentials use AES-256-GCM envelope encryption inside `apps/executor` with AAD bound to `{ workspaceId, credentialRefId, allowedHosts }`.
- `SecretHandle` prevents accidental disclosure in `JSON.stringify`, `toString`, and `util.inspect`, and enforces HTTPS + bare destination hostname pinning via `exposeForRequest()`.

## 4. Cross-Device Approval Key & OAuth Feasibility

- **iOS Approval Key**: CryptoKit `SecureEnclave.P256.Signing.PrivateKey` (with `SecAccessControl` biometry on physical iOS devices and Keychain/Simulator P-256 fallback in iOS Simulator XCTests) produces standard ASN.1/raw ECDSA P-256 signatures verifiable in Node (`node:crypto`) and Go (`crypto/ecdsa` + `crypto/elliptic`).
- **OAuth / MCP Client Compatibility**: `@modelcontextprotocol/sdk@1.32.2` supports Streamable HTTP transport (`StreamableHTTPServerTransport`). Because client support for MCP async Tasks varies across hosts (Claude, Codex, ChatGPT), Glassgate exposes synchronous tool calls for allowed reads and portable `{ status: "approval_required", requestId, expiresIn }` + `approval_status` lookup for approval-gated operations.
