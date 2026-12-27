<div align="center">
  <img src="assets/logo.png" alt="Singularity Browser Logo" width="128" height="128" />
  <h1>Singularity Browser</h1>
  <p><strong>Privacy-first desktop browser written in Rust with encrypted local storage, real-time 3D WebGL2 themes, crash-proof session recovery, and native Chrome extension support.</strong></p>

  <p>
    <a href="https://github.com/MyMasha/Singularity/releases/latest"><img src="https://img.shields.io/github/v/release/MyMasha/Singularity?style=flat-square&color=f0b254" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL--2.0-blue?style=flat-square" alt="MPL-2.0 License" /></a>
    <img src="https://img.shields.io/badge/Core-Rust%202021-orange?style=flat-square" alt="Rust Core" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64%20%7C%20Linux%20x64-lightgrey?style=flat-square" alt="Platforms" />
  </p>
</div>

---

## Overview

**Singularity Browser** is a 17-crate Rust workspace combining modular browser subsystems (`singularity-app`, `singularity-core`, `singularity-vault`, `singularity-settings-registry`, `singularity-media`, `singularity-net-mullvad`, `singularity-chromium-ffi`, `singularity-sync`, `singularity-translate`, `singularity-cast`, `singularity-browser-stores`, `singularity-omnibox`, `singularity-page-tools`, `singularity-browser-extras`, `singularity-browser-data`, `singularity-ui`, `singularity-installer`) with an embedded **Pure Chromium (CEF 150 / OBS 7871 with proprietary H.264/AAC codecs)** engine for standard browsing tabs and Chrome extensions, an optional **Hybrid DRM WebView2** host (`wry 0.57` / `webview2-com 0.39` via `src/drm_webview.rs`) strictly for VMP/PlayReady streaming sites on Windows, and a pure-Rust local loopback UI shell on Linux (zero GTK/WebKitGTK build dependencies) — delivering a fast, low-RAM, frameless browsing experience with zero telemetry.

### Key Features

- **Pure Chromium (CEF 150) for Standard Tabs + Hybrid DRM WebView2 on Windows**
  - Standard web tabs and Chrome extensions run inside a **single shared Chromium browser process (multi-process Chromium)**: all open Singularity windows share 1 Browser process, 1 GPU process, 1 Network Service, and 1 Storage Service, while web tabs run in separate renderer processes with Chromium's native process-per-site-instance isolation (disabled `BackForwardCache`, `was_hidden(1)` on hidden tabs, `K32EmptyWorkingSet` RAM trimming, 1×1 WebGL2 VRAM release when hidden, `--js-flags=--max-semi-space-size=32`, 64 MiB disk/media cache caps, and real network-layer ad/tracker cancellation before RAM allocation).
  - Powered by OBS Studio's official **CEF 150 / branch 7871** Windows x64 build (`proprietary_codecs=true`, `ffmpeg_branding=Chrome`) with native H.264 (`avc1`) and AAC (`mp4a`) playback — Spotify's non-H.264 fallback CDN is explicitly blocked.
  - VMP / Hardware PlayReady streaming tabs (Netflix, Disney+, Prime Video, Canal+, Apple TV+, Max, etc.) optionally route to an isolated signed Windows **WebView2** child host (`src/drm_webview.rs`, `wry 0.57` + `webview2-com 0.39`) with zero `window.ipc` exposure and strict navigation filtering.
- **Mandatory First-Launch Personalization & Live Localization (`EN` / `FR`)**
  - Ships in **English** by default with instant live switching between **English** and **Français** (including native Win32 context menus).
  - First-launch onboarding requires choosing both your **display language** and **color theme** before continuing, followed by optional 1-click import of open tabs & bookmarks from installed browsers (Chrome, Edge, Brave, Opera, Opera GX, Firefox, Vivaldi, Arc, Zen).
- **10 Real-Time 3D WebGL2 Themes + 3 Surface Modes (Including Light Mode)**
  - Switch live across **6 cosmic themes** — **Black Hole (Gargantua)**, **Solar Corona**, **Cyan Pulsar**, **Amethyst Nebula**, **Blood Eclipse**, and **Emerald Aurora** — and **4 nature themes** — **Emerald Forest** (`foret`), **Deep Ocean** (`ocean`), **Crystal River** (`riviere`), and **Alpine Mountains** (`montagnes`) — each dynamically updating both the UI palette and the procedural 3D shader backdrop.
  - Choose between 3 chrome surface modes: **OLED Pure Black** (default), **Sun Dark** (`soleil_dark` soft slate gray), and **Sun Light** (`soleil_light` daylight light mode).
- **Frameless Unified Chrome & Tab Organization**
  - Adaptive address bar that stays centered with few tabs and smoothly glides right when 4+ tabs are open.
  - Native **Tab Groups** (color-coded, collapsible, renameable), middle-click tab close & lazy background tab opening, native right-click menus, and standard keyboard shortcuts (`Ctrl+T`, `Ctrl+W`, `Ctrl+Shift+T`, `Ctrl+Tab`, `Ctrl+L`, `Ctrl+,`, `F11` & HTML5 true fullscreen).
  - Full-page Settings experience (`singularity://settings`) with a sidebar layout and **2,580+** searchable engine settings backed by TOML persistence.
- **Crash-Proof Multi-Window Session & Video Timestamp Recovery**
  - Continuously writes atomic backups (`profile.json` + `profile.json.bak` + per-window files in `sessions/`) so multiple open windows reopen separately with their exact tabs, groups, and screen positions.
  - Restores exact **YouTube / Twitch video timestamps** (starting paused on restore so playback never advances unattended) even after an abrupt PC shutdown or power loss.
- **Smart 4-Mode RAM Tab Unloader**
  - Automatically unloads idle tabs after a configurable delay (**Low 2h**, **Medium 15 min**, **Hard 3 min**, or **Custom**) with automatic active background-tab caps while preserving URLs and media playback positions, waking instantly on click.
- **Built-In Adblock-Syntax Shield & Selective Cookie Hygiene**
  - Custom Rust network filter engine integrated directly into Chromium's network request pipeline supporting Adblock-style domain/pattern rules and URL tracking-parameter scrubbing (`utm_*`, `fbclid`, `gclid`, etc.). *(Note: this is Singularity's own built-in Rust filter engine, independent of the third-party uBlock Origin project.)*
  - Surgical cookie cleaner removes advertising, analytics/tracker, and malicious cookies while preserving legitimate sign-in sessions and functional cookies.
- **Native Chrome Extensions (Manifest V3 / CRX3)**
  - Install extensions directly from the Chrome Web Store (`.crx` download, protobuf public-key ID verification, and extraction) or local folders/archives, pin them to the toolbar, and open native extension popup & options windows.
- **Zero-Knowledge Vault & Encrypted Session Store (`.singularity`)**
  - **Password & 2FA TOTP Vault (`vault.singularity-vault`)**: Master-password encrypted with **Argon2id** + **XChaCha20-Poly1305 AEAD**, zeroized memory buffers, RFC 6238 TOTP generator, and offline password entropy/breach auditing.
  - **Encrypted Session Store (`tokens.enc`)**: Encrypts captured authentication tokens at rest with `XChaCha20-Poly1305`, wrapping the 256-bit master key via **Windows DPAPI** (`CryptProtectData`), **Linux Secret Service** (`secret-tool`), or **macOS Keychain**.
- **Mandatory Verified Self-Updates (Fail-Closed SHA-256 + Ed25519)**
  - Connects directly to public GitHub Releases (`https://github.com/MyMasha/Singularity`) with zero embedded credentials, verifying constant-time **SHA-256** checksums (`SHA256SUMS.txt`), SemVer anti-downgrade bounds, and **mandatory Ed25519 signatures** (`SHA256SUMS.txt.sig`) before updating `singularity.exe` and the bundled Pure Chromium runtime.
  - Release CI refuses to publish without `SINGULARITY_RELEASE_SIGNING_KEY` and a valid `SHA256SUMS.txt.sig`. Release binary builds (`updater.rs`) always fail closed without a valid Ed25519 verifying key (`SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX` or compiled-in fallback); explicit unsigned opt-outs exist strictly for non-production development/testing (`SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1` in debug/test Rust builds, or `-AllowUnsigned` / `SINGULARITY_ALLOW_UNSIGNED=1` when the key is explicitly cleared in the `dist/` scripts).

> **Transparency Note on the Embedded WireGuard Module (`singularity-net-mullvad`)**:
> Singularity includes an experimental Rust WireGuard + DAITA cryptographic engine and application-level SSRF/network kill-switch. Currently, the WireGuard module operates as a **local cryptographic simulation** (frame encryption, key exchange, DAITA 1360-byte padding, and relay route management) and does **not** create a system-wide OS TUN interface for Chromium traffic yet. For full OS-level VPN routing, please use the official [Mullvad VPN](https://mullvad.net) application.

---

## Download & Installation

Prebuilt binaries and cryptographic checksums are published exclusively through [**GitHub Releases**](https://github.com/MyMasha/Singularity/releases/latest) (no compiled executables are committed to Git history).

### Windows 10 / 11 (x64)

| Release Asset | Description |
| :--- | :--- |
| **`Singularity-setup.exe`** | Self-contained native Win32 C-ABI GUI installer (`<10ms` launch, zero PowerShell dependency). Bundles `singularity.exe` + Pure Chromium (CEF 150 / OBS 7871) runtime (while optional Hybrid DRM tabs use the Windows WebView2 runtime when present), installs per-user into `%LOCALAPPDATA%\Programs\Singularity` (no UAC admin elevation required), initializes `%APPDATA%\.singularity`, creates Start Menu & Desktop shortcuts, and registers clean uninstallation (`singularity.exe --uninstall`). |
| **`SHA256SUMS.txt`** | Signed SHA-256 checksum manifest paired with mandatory detached Ed25519 signature **`SHA256SUMS.txt.sig`**. |

Silent unattended installation on Windows:
```powershell
.\Singularity-setup.exe --silent
```

### Linux (x64)

Static zero-dependency packages are built for each supported distribution on [GitHub Releases](https://github.com/MyMasha/Singularity/releases/latest):

| Release Asset | Distribution | Install Command |
| :--- | :--- | :--- |
| **`Singularity.(Debian)`** | Debian (`amd64` `.deb`) | `sudo apt install ./Singularity-Debian.deb` |
| **`Singularity.(Ubuntu)`** | Ubuntu (`amd64` `.deb`) | `sudo apt install ./Singularity-Ubuntu.deb` |
| **`Singularity.(Mint)`** | Linux Mint (`amd64` `.deb`) | `sudo apt install ./Singularity-Mint.deb` |
| **`Singularity.(Bazzite)`** | Bazzite / Fedora Atomic (`x86_64` `.rpm`) | `rpm-ostree install ./Singularity-Bazzite.rpm` |
| **`singularity-linux-x86_64`** | Any Linux x64 (portable static binary) | `chmod +x singularity-linux-x86_64 && ./singularity-linux-x86_64` |


### Command-Line Updating

Singularity also includes built-in self-update flags and helper scripts under [`dist/`](dist/):
```bash
# Built-in verified self-updater
singularity --update

# Or via helper scripts
./dist/update-singularity.sh        # Linux / macOS
.\dist\Update-Singularity.ps1       # Windows PowerShell
```

---

## Encrypted Profile Layout (`.singularity`)

On first launch, Singularity creates an isolated data directory (`%APPDATA%\.singularity` on Windows, `~/.singularity` on Linux/macOS):

- `master.dpapi` *(Windows)* / OS Keyring entry *(Linux/macOS)*: 256-bit CSPRNG master key bound to the local OS user account.
- `tokens.enc`: `XChaCha20-Poly1305` encrypted session token records (192-bit random nonces).
- `vault.singularity-vault`: Zero-knowledge password & 2FA TOTP vault (`Argon2id` + `XChaCha20-Poly1305`).
- `profile.json` & `profile.json.bak`: Crash-proof atomic mirror of language, theme, bookmarks, tab groups, open tabs, and media playback timestamps.
- `settings.toml`: Modified overrides from the 2,580+ engine settings registry.
- `cef-profile/`: Isolated Pure Chromium (CEF 150) profile directory for web content, caches, and Chrome extensions (shared cleanly across all Singularity windows in a single shared browser process, with separate multi-process renderer isolation).

---

## Workspace Architecture

```text
Singularity/
├── .github/workflows/release.yml           # Automated Windows & Linux release builds + SHA-256 / Ed25519 signing
├── assets/
│   ├── logo.png                            # Official Singularity emblem (512x512)
│   └── singularity.ico                     # Multi-resolution Windows icon (16px -> 256px)
├── chromium/args.gn                        # Reference Chromium hardening GN flags (with codec licensing notice)
├── crates/
│   ├── singularity-app/                    # Sandboxed Windows entry point (singularity.dll loaded by the CEF bootstrap)
│   ├── singularity-ui/                     # Pure Chromium CEF 150 shell, Hybrid DRM WebView2, UI assets, IPC server, extensions, updater
│   ├── singularity-installer/              # Native Win32 GUI installer (Singularity-setup.exe, SGX1 Ed25519 SFX)
│   ├── singularity-core/                   # 0-RTT hover preconnect, Adblock-syntax filter engine, RAM cache, downloader, DoH/DoQ
│   ├── singularity-vault/                  # Argon2id + XChaCha20-Poly1305 vault, Passkeys (Ed25519/ES256), RFC 6238 TOTP & breach filter
│   ├── singularity-settings-registry/      # Typed 2,580+ settings registry (<0.2ms fuzzy search + TOML export)
│   ├── singularity-net-mullvad/            # WireGuard + DAITA local crypto simulation, proxy bridge & atomic SSRF kill-switch
│   ├── singularity-media/                  # Hardware decode pipeline, 10-band biquad EQ, audio boost, recorder, TTS & live captions
│   ├── singularity-chromium-ffi/           # Zero-telemetry C-ABI bridge, Canvas/WebGL/Audio noise, letterboxing
│   ├── singularity-sync/                   # E2EE Zero-Knowledge sync (24+1 BIP-39 words, CRDT, encrypted LAN TCP & folder backends)
│   ├── singularity-translate/              # Offline language detection & local translation engine
│   ├── singularity-cast/                   # Strictly opt-in Cast/DLNA discovery (0 sockets open at rest)
│   ├── singularity-browser-stores/         # Bookmarks, history, profiles, containers, workspaces & browser importer
│   ├── singularity-omnibox/                # Frecency Omnibox engine, bangs, instant answers & SVG QR code generator
│   ├── singularity-page-tools/             # Reader Mode, collections, notes, reading list, PDF annotations & 36 browser:// pages
│   ├── singularity-browser-extras/         # Appearance, themes, shaders, keybinds, Vim mode, userscripts, cursors & PWA registry
│   └── singularity-browser-data/           # Umbrella re-export facade unifying stores, omnibox, page-tools & browser-extras
├── dist/                                   # Public update & launcher helper scripts (no binaries tracked in Git)
├── scripts/                                # CEF 150 OBS 7871 downloader, Windows/Linux packagers & local offline debug tooling
├── SECURITY.md                             # Security architecture, Ed25519 release signing & vulnerability reporting
├── THIRD_PARTY_NOTICES.md                  # Third-party open-source, OBS CEF 150 & WebView2 runtime attributions
└── LICENSE                                 # Mozilla Public License 2.0 (MPL-2.0)
```

---

## Building from Source

### Prerequisites

- **Rust** stable toolchain (`rustup` / `cargo`, edition 2021)
- **Windows**: Visual Studio Build Tools (MSVC), CMake, Ninja, and Python 3.10+ (run `python scripts/prepare-cef-win64.py .cef-sdk` and set `CEF_PATH` to stage OBS Studio's CEF 150/7871 SDK with proprietary H.264/AAC codecs; standard tabs use Pure Chromium CEF while optional VMP/DRM tabs use Windows WebView2 via `wry` / `webview2-com`)
- **Linux**: Zero GTK or WebKitGTK development libraries required — builds as a standalone pure-Rust binary with a local loopback UI server (optional `secret-tool` for GNOME/KDE Secret Service keyring integration)

### Build & Test

```bash
# Run the complete Rust workspace test suite
cargo test --workspace

# Build the browser binary in release mode
cargo build --release -p singularity-app                    # Windows
cargo build --release -p singularity-ui --bin singularity  # Linux

# Build the native Windows installer (after staging dist/singularity-bundle.zip)
cargo build --release -p singularity-installer --bin Singularity-Setup
```

---

## Security & Licensing

- **Security Policy**: See [`SECURITY.md`](SECURITY.md) for local IPC isolation details, Ed25519 release manifest signing instructions, and private vulnerability disclosure.
- **Third-Party Attributions**: See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- **License**: Singularity Browser is open-source software licensed under the [**Mozilla Public License 2.0 (MPL-2.0)**](LICENSE).
