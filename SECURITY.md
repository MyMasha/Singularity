# Security Policy — Singularity Browser

## Supported Versions

Only the latest tagged release on the `main` branch receives security updates.

| Version | Supported |
| --- | --- |
| `3.0.x` (latest: `v3.0.58`) | Yes |
| `< 3.0.x` | No |

## Security Architecture Highlights

- **Local IPC isolation**: Ephemeral loopback port (`127.0.0.1:0`), one-time CSPRNG bootstrap nonce on `GET /`, constant-time 256-bit `X-Singularity-Token` verification (`subtle::ConstantTimeEq`), strict `Host` / `Origin` / `Sec-Fetch-Site` (`same-origin` / `none`) checks, and navigation blocking against Singularity's IPC port.
- **Encrypted local storage**:
  - Zero-knowledge password & 2FA vault (`Argon2id` + `XChaCha20-Poly1305` + `Zeroizing` buffers).
  - Session token store (`tokens.enc`) protected by `XChaCha20-Poly1305` AEAD with OS-backed master key storage: **Windows DPAPI** (`CryptProtectData` → `master.dpapi`), **Linux Secret Service** (`secret-tool`), or **macOS Keychain** (`security`), falling back to `0600` user-only `master.key` on headless environments without a keyring daemon.
- **Process & installer hardening**: Standard web tabs and the UI shell run in **Pure Chromium (CEF 150 / OBS 7871)** using a single shared browser process with separate multi-process GPU, Network, Storage, and renderer isolation, with the **Chromium sandbox** enabled on Windows through CEF's `bootstrap.exe` (shipped as `singularity.exe`, loading `singularity.dll`); VMP/PlayReady DRM tabs on Windows optionally run in an isolated **WebView2** child host (`src/drm_webview.rs`) with zero `window.ipc` exposure and strict navigation filtering. Additional defenses include sandboxed CSP headers on proxied favicons and extension icons, DLL search order hardening (`/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`), symlink/reparse-point refusal during extraction, and authenticated `SGX1` SFX ZIP overlay trailers (SHA-256 + Ed25519).
- **Mandatory fail-closed self-updates (SHA-256 + Ed25519)**:
  - The self-updater and `dist/` helper scripts connect directly to public GitHub Releases (`https://github.com/MyMasha/Singularity`) over allowlisted HTTPS GitHub hosts with zero hardcoded tokens, staging downloads inside private per-user directories.
  - Every binary download is checked in constant time against `SHA256SUMS.txt` from the exact same release (with signed `# Singularity-Release:` header binding and SemVer anti-downgrade protection) before replacing any executable.
  - **Mandatory Ed25519 signing in CI & production**: Release publication in `.github/workflows/release.yml` **requires** the GitHub Actions secret `SINGULARITY_RELEASE_SIGNING_KEY` (Ed25519 PKCS#8 PEM private key), derives the raw 32-byte (64-hex) public key into `SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX`, signs the Windows installer's `SGX1` SFX trailer, signs `SHA256SUMS.txt` → base64 `SHA256SUMS.txt.sig` via `openssl pkeyutl -sign -rawin`, and refuses to publish without a non-empty `.sig` file.
  - **Updater verification & explicit dev opt-outs**:
    - Built-in Rust updater (`crates/singularity-ui/src/updater.rs`): resolves `option_env!("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX")` with compiled-in fallback `RELEASE_SIGNING_PUBKEY_HEX`. In release builds (`#[cfg(not(debug_assertions))]`), unsigned updates **always fail closed** regardless of environment variables; only debug/test builds allow an explicit opt-out via `SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1`.
    - Helper scripts (`dist/Update-Singularity.ps1` and `dist/update-singularity.sh`): embed a default pinned public key (`$DefaultReleasePubKeyHex` / `DEFAULT_RELEASE_SIGNING_PUBKEY_HEX`, overridable via `-ReleasePubKeyHex` / `SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX`) and fail closed by default if the effective key is cleared. Explicit non-production bypass flags (`-AllowUnsigned` on PowerShell, `SINGULARITY_ALLOW_UNSIGNED=1` on Bash) skip signature checks **only** when the effective key is explicitly unset/empty for local testing.
- **Transparent module status**: The embedded WireGuard + DAITA crate (`singularity-net-mullvad`) currently provides local cryptographic packet framing, relay route selection, and an application-level socket/SSRF kill-switch (not an OS-level TUN VPN interface).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using **GitHub Security Advisories** (`Security` → `Advisories` → `Report a vulnerability` on this repository).

Please include:
1. Affected version (`singularity --version` or release tag) and OS.
2. Clear reproduction steps or a minimal proof of concept.
3. Expected security impact.

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan as quickly as possible.
