# Third-Party Notices & Attributions

Singularity Browser is licensed under the **Mozilla Public License Version 2.0 (MPL-2.0)** (see [`LICENSE`](LICENSE)).

This software incorporates and/or links against the following third-party open-source libraries, assets, and platform redistributables. All Rust crate dependencies are permissively licensed (MIT, Apache-2.0, BSD-3-Clause, ISC, Zlib, Unicode-3.0, or compatible combinations such as `Apache-2.0 AND ISC`).

---

## 1. Embedded Browser Engine Runtimes (Windows)

### Chromium Embedded Framework (CEF 150 / OBS 7871) & Chromium
- **Copyright**: Copyright (c) 2008–2026 Marshall A. Greenblatt, The Chromium Authors, and OBS Project contributors. All rights reserved.
- **License**: BSD 3-Clause License (CEF) and Chromium open-source licenses (`https://bitbucket.org/chromiumembedded/cef/src/master/LICENSE.txt`).
- **Source & Codecs**: Bundled by Singularity on Windows via `cef` / `cef-dll-sys` (`=150.2.1+150.0.14`, `tauri-apps/cef-rs`, Apache-2.0 OR MIT) staged by `scripts/prepare-cef-win64.py` and `.github/workflows/release.yml` from **OBS Studio's official CEF 150 / branch 7871 Windows x64 build** (`https://cdn-fastly.obsproject.com/downloads/cef_binary_7871_windows_x64.zip`, pinned by SHA-256 `54cd191a3f56bb1f05be22b95e1fa8041061b38bd5fe94e0776fb34dd599f341`). CI explicitly blocks fallback to Spotify's default CDN (`CEF_DOWNLOAD_URL=http://127.0.0.1:1/forbidden-spotify-fallback`).
- **Proprietary Media Codecs**: Unlike Spotify's default CEF binaries (`proprietary_codecs=false`), OBS Studio's CEF 150/7871 build is compiled with `proprietary_codecs=true` and `ffmpeg_branding=Chrome`, enabling H.264 (`avc1`) and AAC (`mp4a`) decoding in addition to open codecs (VP8/VP9/AV1/Opus/Vorbis/WebM). Redistributors remain responsible for any applicable patent licensing obligations in their jurisdiction (see also `chromium/args.gn`).

### Microsoft Edge WebView2 Runtime (Optional Hybrid DRM Host on Windows)
- **Copyright**: Copyright (c) Microsoft Corporation.
- **License**: Microsoft Edge WebView2 Runtime redistribution terms (`https://developer.microsoft.com/en-us/microsoft-edge/webview2/`).
- **Usage**: Invoked strictly for VMP/Hardware PlayReady DRM streaming tabs (e.g., Netflix, Disney+, Prime Video, Canal+) on Windows via `crates/singularity-ui/src/drm_webview.rs` (`wry 0.57` + `webview2-com 0.39`). Standard web browsing tabs and Chrome extensions use Pure Chromium (CEF 150).

---

## 2. Embedded Shaders & UI Iconography

### Procedural Hash Utility (`hash33`)
- **Author**: Dave Hoskins
- **License**: MIT License
- **Usage**: Used in the WebGL2 procedural starfield shader in `crates/singularity-ui/assets/ui/app.js` (line 11988, loaded/embedded by `crates/singularity-ui/src/ui_app.rs`).

### UI Icon Paths
- **Sources**: Feather Icons (MIT License) & Lucide Icons (ISC License), plus custom geometric SVG paths.
- **Usage**: Inline SVG toolbar, sidebar, and control iconography in `crates/singularity-ui/assets/ui/body.html` and `crates/singularity-ui/assets/ui/app.js` (loaded/embedded by `crates/singularity-ui/src/ui_app.rs`).

---

## 3. Rust Workspace Dependencies

The complete dependency tree is pinned in [`Cargo.lock`](Cargo.lock). Key direct & transitive dependencies include:

| Crate(s) | License |
| --- | --- |
| `serde`, `serde_json`, `toml`, `thiserror`, `hex`, `base64`, `rand_core`, `sha1`, `sha2`, `hmac`, `argon2`, `chacha20poly1305`, `zeroize`, `flate2`, `tao`, `cef`, `cef-dll-sys`, `wry`, `windows`, `windows-sys`, `windows-core` | MIT OR Apache-2.0 |
| `webview2-com`, `zip` | MIT |
| `subtle`, `curve25519-dalek`, `ed25519-dalek`, `x25519-dalek` | BSD-3-Clause |
| `ring` | Apache-2.0 AND ISC |
| `rustls` | Apache-2.0 OR ISC OR MIT |
| `unicode-ident`, `unicode-xid`, `icu_*` | MIT / Apache-2.0 / Unicode-3.0 |

To inspect the full license list for your build target, run:
```bash
cargo metadata --format-version 1 | jq -r '.packages[] | "\(.name) \(.version): \(.license)"' | sort -u
```
