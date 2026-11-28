//! Singularity v1.0 — Production End-User Frontend.
//! - Real-time WebGL2 3D Schwarzschild Gargantua raymarcher (512x512 tileable FBM/ridge noise + RK2 geodesic integrator)
//! - Frameless macOS Safari-inspired unified bar with three-color Apple traffic-light controls & studio Singularity logo
//! - Encrypted `%APPDATA%\.singularity` session/token manager (Google, Microsoft, GitHub, Discord, etc.)
//! - Zero-knowledge Argon2id Vault, Local WireGuard/Kill-Switch module, Bookmarks/History, Mandatory Onboarding & 2,165+ Settings
//!
//! Frontend assets are split under `crates/singularity-ui/assets/ui/` for native CSS/HTML/JS editing
//! (`node --check crates/singularity-ui/assets/ui/app.js`) and faster incremental compilation,
//! assembled byte-for-byte into `SINGULARITY_UI_HTML` at compile time.

pub const SINGULARITY_UI_HTML: &str = concat!(
    include_str!("../assets/ui/head.html"),
    include_str!("../assets/ui/styles.css"),
    include_str!("../assets/ui/body.html"),
    include_str!("../assets/ui/app.js"),
    include_str!("../assets/ui/tail.html"),
);
