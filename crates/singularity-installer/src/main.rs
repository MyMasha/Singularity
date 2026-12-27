#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Singularity Official Pure Native Win32 Setup Wizard (`Singularity-Setup.exe`).
//!
//! Engineered with 100% pure Win32 C-ABI (`user32`, `gdi32`, `dwmapi`, `advapi32`, `ole32`, `shell32`):
//! - ZERO WebView2 / Edge subprocesses (eliminates elevated/PCA WebView2 `wait_with_pump` freezes).
//! - ZERO `powershell.exe`, `cmd.exe`, or `taskkill.exe` child processes (eliminates AMSI/stdin hangs).
//! - Embedded `asInvoker` + `PerMonitorV2` Win32 manifest for instant (<10ms) high-DPI launch.
//! - 60 FPS double-buffered SDF + ClearType GDI UI on main thread; 100% of disk, Registry, and COM
//!   `.lnk` shortcut work runs asynchronously on a background worker thread via `PostMessageW`.

use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fallback 64-hex-character Ed25519 release signing public key pinned to match
/// `crates/singularity-ui/src/updater.rs::RELEASE_SIGNING_PUBKEY_HEX` when
/// `SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX` is not injected at compile time via `option_env!`.
const PINNED_RELEASE_SIGNING_PUBKEY_HEX: &str =
    "3af87c325effee5f8f23e1ba7d9b8c5e7cebda70388718e87cf308237e70c155";

/// Compile-time optional 64-hex-character Ed25519 release signing public key injected by CI
/// (`.github/workflows/release.yml`) from `SINGULARITY_RELEASE_SIGNING_KEY`.
/// When absent or empty, falls back to `PINNED_RELEASE_SIGNING_PUBKEY_HEX`.
/// Every `SGX1` SFX ZIP overlay in release builds MUST carry a valid Ed25519 signature.
const EMBEDDED_RELEASE_SIGNING_PUBKEY_HEX: Option<&str> =
    option_env!("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX");

/// Fixed 116-byte authenticated SFX trailer format synchronized with `scripts/package-windows-cef.py`:
/// - [0..4]    : magic_start = b"SGX1"
/// - [4..12]   : zip_len (u64 little-endian)
/// - [12..44]  : zip_sha256 ([u8; 32]) over exact ZIP bytes [zip_start .. zip_start + zip_len]
/// - [44]      : flags (0x00 = SHA-256 sealed, 0x01 = SHA-256 + Ed25519 signed; other bits reserved)
/// - [45..48]  : reserved ([0, 0, 0])
/// - [48..112] : ed25519_sig ([u8; 64]) over bytes [0..48], or all zeroes when flags == 0x00
/// - [112..116]: magic_end = b"SGX1"
const SFX_TRAILER_MAGIC: &[u8; 4] = b"SGX1";
const SFX_TRAILER_LEN: usize = 116;
const SFX_SIGNED_HEADER_LEN: usize = 48;
const SFX_FLAG_ED25519_SIGNED: u8 = 0x01;

const EMBEDDED_SINGULARITY_EXE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_singularity.bin"));
const EMBEDDED_SINGULARITY_ICO: &[u8] =
    include_bytes!("../../../assets/singularity.ico");

#[cfg(target_os = "windows")]
const EMBEDDED_LOGO_128_RGBA: &[u8] =
    include_bytes!("../../singularity-ui/assets/logo_128.rgba");

/// Audited cryptographic verification wrappers (`sha2` FIPS 180-4 SHA-256/SHA-512 and
/// `ed25519-dalek` strict RFC 8032 Ed25519 verification) used to authenticate the `SGX1` SFX ZIP
/// overlay before extracting a single byte to disk.
mod crypto_verify {
    use ed25519_dalek::{Signature, VerifyingKey};
    use sha2::Digest;

    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
        let s = hex_str.trim();
        if s.len() != 64 {
            return Err(format!(
                "Ed25519 public key must be 64 hex characters (got {}).",
                s.len()
            ));
        }
        let mut out = [0u8; 32];
        let bytes = s.as_bytes();
        for i in 0..32 {
            let hi = hex_nibble(bytes[i * 2])
                .ok_or_else(|| "Invalid hex digit in Ed25519 public key.".to_string())?;
            let lo = hex_nibble(bytes[i * 2 + 1])
                .ok_or_else(|| "Invalid hex digit in Ed25519 public key.".to_string())?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    pub struct Sha256(sha2::Sha256);

    impl Sha256 {
        pub fn new() -> Self {
            Self(sha2::Sha256::new())
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }
    }

    #[cfg(test)]
    pub struct Sha512(sha2::Sha512);

    #[cfg(test)]
    impl Sha512 {
        pub fn new() -> Self {
            Self(sha2::Sha512::new())
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub fn finalize(self) -> [u8; 64] {
            self.0.finalize().into()
        }
    }

    /// Verifies an RFC 8032 Ed25519 signature over `msg` using `ed25519-dalek::VerifyingKey::verify_strict`
    /// (rejecting small-order keys, non-canonical S, and malleable signatures).
    pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), String> {
        let vk = VerifyingKey::from_bytes(pubkey)
            .map_err(|_| "Invalid Ed25519 public key encoding.".to_string())?;
        let signature = Signature::from_bytes(sig);
        vk.verify_strict(msg, &signature)
            .map_err(|_| "Ed25519 cryptographic signature verification failed.".to_string())
    }
}

/// Read+Seek window restricting `zip::ZipArchive` strictly to the verified `[offset .. offset + len]`
/// byte range of the already-open file handle (eliminating both trailing-footer confusion and TOCTOU).
struct BoundedSectionReader<R> {
    inner: R,
    start: u64,
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> BoundedSectionReader<R> {
    fn new(mut inner: R, start: u64, len: u64) -> std::io::Result<Self> {
        start.checked_add(len).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Verified SFX ZIP section range overflowed u64",
            )
        })?;
        inner.seek(SeekFrom::Start(start))?;
        Ok(Self {
            inner,
            start,
            len,
            pos: 0,
        })
    }
}

impl<R: Read> Read for BoundedSectionReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let max_read = (self.len - self.pos).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.pos = self.pos.saturating_add(n as u64).min(self.len);
        Ok(n)
    }
}

impl<R: Seek> Seek for BoundedSectionReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new_pos: i128 = match pos {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::End(off) => (self.len as i128) + (off as i128),
            SeekFrom::Current(off) => (self.pos as i128) + (off as i128),
        };
        if new_pos < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Seek before start of verified SFX ZIP section",
            ));
        }
        let clamped = u64::try_from(new_pos).unwrap_or(u64::MAX).min(self.len);
        if clamped != self.pos {
            let delta = (clamped as i128) - (self.pos as i128);
            if let Ok(delta_i64) = i64::try_from(delta) {
                self.inner.seek(SeekFrom::Current(delta_i64))?;
            } else {
                let target_abs = self.start.checked_add(clamped).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Seek offset overflowed verified SFX ZIP section",
                    )
                })?;
                self.inner.seek(SeekFrom::Start(target_abs))?;
            }
            self.pos = clamped;
        }
        Ok(self.pos)
    }
}

#[derive(Debug, Clone)]
struct InstallOptions {
    install_dir: String,
    #[cfg(target_os = "windows")]
    desktop_shortcut: bool,
    #[cfg(target_os = "windows")]
    start_menu_shortcut: bool,
    init_roaming_vault: bool,
    launch_after_install: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallPhase {
    Idle,
    Running,
    Done,
    Error,
}

#[derive(Debug, Clone)]
struct SharedProgress {
    phase: InstallPhase,
    target_pct: f32,
    step_label: String,
    installed_exe: String,
    error_msg: String,
}

#[cfg(not(target_os = "windows"))]
fn resolve_unix_home_dir() -> Result<PathBuf, String> {
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    // Fallback to the real UID's home directory in /etc/passwd (never /tmp)
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(uid_str) = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().next())
        {
            if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
                for line in passwd.lines() {
                    let mut fields = line.split(':');
                    if fields.nth(2) == Some(uid_str) {
                        if let Some(home) = fields.nth(2).map(str::trim) {
                            if !home.is_empty()
                                && Path::new(home).is_absolute()
                                && Path::new(home).is_dir()
                            {
                                return Ok(PathBuf::from(home));
                            }
                        }
                    }
                }
            }
        }
    }
    Err(
        "Cannot determine user home directory: HOME is unset or empty and /etc/passwd lookup failed. \
         Refusing insecure /tmp fallback; set HOME or pass --dir explicitly."
            .to_string(),
    )
}

fn default_install_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let trimmed = local.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join("Programs").join(singularity_channel::INSTALL_DIR_NAME));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed)
                    .join("AppData")
                    .join("Local")
                    .join("Programs")
                    .join(singularity_channel::INSTALL_DIR_NAME));
            }
        }
        Err(
            "Cannot determine default Windows installation directory (LOCALAPPDATA and USERPROFILE are unset)."
                .to_string(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(resolve_unix_home_dir()?
            .join(".local")
            .join("share")
            .join(singularity_channel::INSTALL_DIR_NAME))
    }
}

fn roaming_singularity_dir() -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("SINGULARITY_ROAMING_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            if trimmed.bytes().any(|b| b < 0x20) {
                return Err("Refusing SINGULARITY_ROAMING_DIR containing control characters.".into());
            }
            let p = PathBuf::from(trimmed);
            let has_parent = p
                .components()
                .any(|c| matches!(c, Component::ParentDir))
                || trimmed.split(['/', '\\']).any(|seg| seg == "..");
            if !p.is_absolute() || has_parent {
                return Err(format!(
                    "Refusing relative or traversal SINGULARITY_ROAMING_DIR '{}'.",
                    trimmed
                ));
            }
            #[cfg(target_os = "windows")]
            {
                validate_windows_install_dir_with_env(trimmed)?;
            }
            return Ok(p);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join(singularity_channel::PROFILE_DIR_NAME));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed)
                    .join("AppData")
                    .join("Roaming")
                    .join(singularity_channel::PROFILE_DIR_NAME));
            }
        }
        Err(
            "Cannot determine Windows roaming profile directory (APPDATA and USERPROFILE are unset)."
                .to_string(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(resolve_unix_home_dir()?.join(singularity_channel::PROFILE_DIR_NAME))
    }
}

fn embedded_release_pubkey_hex() -> Option<&'static str> {
    let candidate = EMBEDDED_RELEASE_SIGNING_PUBKEY_HEX
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| PINNED_RELEASE_SIGNING_PUBKEY_HEX.trim());
    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

type SfxZipResult<R> = Result<Option<(zip::ZipArchive<BoundedSectionReader<R>>, u64)>, String>;

struct Sgx1Trailer {
    raw: [u8; SFX_TRAILER_LEN],
    zip_len: u64,
    zip_start: u64,
    flags: u8,
}

/// Reads and structurally validates the trailing 116-byte `SGX1` SFX trailer at EOF.
/// Returns `Ok(None)` when no `SGX1` trailer magic is present, or `Err(...)` when a trailer
/// header is present but malformed / out of bounds.
fn read_sgx1_trailer<R: Read + Seek>(reader: &mut R) -> Result<Option<Sgx1Trailer>, String> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("Failed seeking installer executable: {e}"))?;
    if file_len < SFX_TRAILER_LEN as u64 {
        return Ok(None);
    }
    let mut raw = [0u8; SFX_TRAILER_LEN];
    reader
        .seek(SeekFrom::End(-(SFX_TRAILER_LEN as i64)))
        .map_err(|e| format!("Failed reading SFX integrity trailer: {e}"))?;
    reader
        .read_exact(&mut raw)
        .map_err(|e| format!("Failed reading SFX integrity trailer: {e}"))?;
    if &raw[0..4] != SFX_TRAILER_MAGIC
        || &raw[SFX_TRAILER_LEN - 4..SFX_TRAILER_LEN] != SFX_TRAILER_MAGIC
    {
        return Ok(None);
    }

    let zip_len = u64::from_le_bytes([
        raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
    ]);
    let flags = raw[44];
    if (flags & !SFX_FLAG_ED25519_SIGNED) != 0 || raw[45..48] != [0u8; 3] {
        return Err("Malformed SGX1 SFX integrity trailer (invalid flags or reserved bytes).".into());
    }

    let trailer_offset = file_len
        .checked_sub(SFX_TRAILER_LEN as u64)
        .ok_or_else(|| "Installer executable smaller than SGX1 SFX trailer.".to_string())?;
    if zip_len < 22 || zip_len >= trailer_offset {
        return Err(format!(
            "Invalid SGX1 SFX payload length ({zip_len} bytes vs executable size {file_len})."
        ));
    }
    let zip_start = trailer_offset
        .checked_sub(zip_len)
        .ok_or_else(|| "SGX1 SFX payload offset underflowed.".to_string())?;
    Ok(Some(Sgx1Trailer {
        raw,
        zip_len,
        zip_start,
        flags,
    }))
}

/// Validates an appended `SGX1` SFX ZIP overlay on `reader`:
/// - Requires a well-formed 116-byte `SGX1` trailer at EOF.
/// - Streams and verifies the exact SHA-256 digest of `[zip_start .. zip_start + zip_len]`.
/// - When `pubkey_hex` is `Some(...)`, requires `flags & 0x01` and verifies the RFC 8032 Ed25519
///   signature over the 48-byte signed header (`SGX1 || zip_len || zip_sha256 || flags || reserved`).
/// - Refuses any arbitrary unsealed ZIP overlay attached without a valid `SGX1` trailer.
fn open_verified_sfx_zip<R: Read + Seek>(
    mut reader: R,
    pubkey_hex: Option<&str>,
) -> SfxZipResult<R> {
    let Some(trailer) = read_sgx1_trailer(&mut reader)? else {
        // Detect and reject any arbitrary unsealed ZIP overlay appended to the executable!
        if reader.seek(SeekFrom::Start(0)).is_ok() {
            if let Ok(raw_zip) = zip::ZipArchive::new(&mut reader) {
                if raw_zip.offset() > 0 && !raw_zip.is_empty() {
                    return Err(
                        "Refusing unsealed/unauthenticated ZIP SFX overlay (missing SGX1 integrity trailer)."
                            .to_string(),
                    );
                }
            }
        }
        return Ok(None);
    };

    let mut expected_sha256 = [0u8; 32];
    expected_sha256.copy_from_slice(&trailer.raw[12..44]);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&trailer.raw[48..112]);

    if let Some(pk_hex) = pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) {
        if (trailer.flags & SFX_FLAG_ED25519_SIGNED) == 0 {
            return Err(
                "SFX bundle is unsigned, but this release installer requires a valid Ed25519 signature."
                    .to_string(),
            );
        }
        let pk_bytes = crypto_verify::decode_hex_32(pk_hex)?;
        crypto_verify::ed25519_verify(
            &pk_bytes,
            &trailer.raw[0..SFX_SIGNED_HEADER_LEN],
            &sig_bytes,
        )
        .map_err(|e| format!("SFX overlay Ed25519 signature verification failed: {e}"))?;
    } else {
        #[cfg(not(debug_assertions))]
        {
            return Err(
                "Refusing unsigned SGX1 SFX overlay in release build: Ed25519 signing public key is required."
                    .to_string(),
            );
        }
    }

    // Stream exact ZIP slice `[zip_start .. zip_start + zip_len]` through SHA-256 on the same handle
    reader
        .seek(SeekFrom::Start(trailer.zip_start))
        .map_err(|e| format!("Failed seeking to SFX ZIP overlay: {e}"))?;
    let mut hasher = crypto_verify::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = trailer.zip_len;
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        reader
            .read_exact(&mut buf[..to_read])
            .map_err(|e| format!("Failed reading SFX ZIP overlay for SHA-256 check: {e}"))?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    let actual_sha256 = hasher.finalize();
    if !crypto_verify::ct_eq(&actual_sha256, &expected_sha256) {
        return Err(
            "SFX ZIP overlay SHA-256 integrity verification failed (bundle corrupted or tampered)."
                .to_string(),
        );
    }

    let bounded = BoundedSectionReader::new(reader, trailer.zip_start, trailer.zip_len)
        .map_err(|e| format!("Failed initializing bounded SFX reader: {e}"))?;
    let archive = zip::ZipArchive::new(bounded)
        .map_err(|e| format!("Failed parsing verified SGX1 SFX ZIP archive: {e}"))?;
    if archive.is_empty() {
        return Err("Verified SGX1 SFX ZIP archive is empty.".to_string());
    }
    Ok(Some((archive, trailer.zip_len)))
}

fn open_self_sfx_zip() -> SfxZipResult<BufReader<std::fs::File>> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed locating current installer executable: {e}"))?;
    let file = std::fs::File::open(&exe_path)
        .map_err(|e| format!("Failed opening installer executable '{}': {e}", exe_path.display()))?;
    let buffered = BufReader::with_capacity(256 * 1024, file);
    open_verified_sfx_zip(buffered, embedded_release_pubkey_hex())
}

/// Fast O(1) metadata peek reading only the trailing 116-byte `SGX1` SFX trailer
/// to obtain the ZIP payload byte length for UI display and `--version`, without
/// reading, hashing, or parsing the full ~100-150 MiB SFX archive.
///
/// Full SHA-256 + Ed25519 verification remains unconditionally enforced by
/// `open_verified_sfx_zip()` for `--verify-only` and `perform_installation()`.
fn peek_sfx_payload_size_from_reader<R: Read + Seek>(mut reader: R) -> Option<u64> {
    read_sgx1_trailer(&mut reader).ok().flatten().map(|t| t.zip_len)
}

fn peek_self_sfx_payload_size_bytes() -> Option<u64> {
    let exe_path = std::env::current_exe().ok()?;
    let file = std::fs::File::open(exe_path).ok()?;
    peek_sfx_payload_size_from_reader(file)
}

fn detect_payload_size_bytes() -> u64 {
    static CACHED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        if let Some(sz) = peek_self_sfx_payload_size_bytes() {
            return sz;
        }
        EMBEDDED_SINGULARITY_EXE.len() as u64
    })
}

/// Refuses to follow symbolic links or Windows NTFS reparse points / junctions at `path`.
fn reject_symlink_or_reparse(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to follow symbolic link at '{}'.",
                    path.display()
                ));
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "Refusing to follow Windows reparse point / junction at '{}'.",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed inspecting '{}': {e}", path.display())),
    }
}

/// Resolves the nearest existing ancestor of `target_dir` via `canonicalize` and re-attaches
/// any not-yet-created trailing components, rejecting any symlink/NTFS reparse point on
/// every existing prefix and rejecting parent-directory traversal (`..`).
fn resolve_canonical_with_existing_ancestor(target_dir: &Path) -> Result<PathBuf, String> {
    if target_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "Refusing parent traversal component in '{}'.",
            target_dir.display()
        ));
    }
    let mut existing = target_dir.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while matches!(
        std::fs::symlink_metadata(&existing),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    // Verify every existing prefix against symlinks / NTFS junctions
    let mut walk = PathBuf::new();
    for comp in existing.components() {
        walk.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_)) {
            reject_symlink_or_reparse(&walk)?;
        }
    }
    let mut resolved = std::fs::canonicalize(&existing).map_err(|e| {
        format!(
            "Failed canonicalizing existing ancestor '{}': {e}",
            existing.display()
        )
    })?;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

/// Tracks filesystem mutations during installation/extraction so any mid-way failure
/// can cleanly restore replaced files and remove partially extracted files/directories.
#[derive(Default)]
struct InstallRollback {
    ops: Vec<RollbackOp>,
}

enum RollbackOp {
    RemoveFile(PathBuf),
    RestoreFile { dest: PathBuf, backup: PathBuf },
    RemoveDir(PathBuf),
}

impl InstallRollback {
    fn new() -> Self {
        Self { ops: Vec::new() }
    }

    fn record_created_dir(&mut self, dir: PathBuf) {
        self.ops.push(RollbackOp::RemoveDir(dir));
    }

    fn record_created_file(&mut self, path: PathBuf) {
        self.ops.push(RollbackOp::RemoveFile(path));
    }

    fn record_replaced_file(&mut self, dest: PathBuf, backup: PathBuf) {
        self.ops.push(RollbackOp::RestoreFile { dest, backup });
    }

    fn commit(self) {
        for op in self.ops {
            if let RollbackOp::RestoreFile { backup, .. } = op {
                remove_file_best_effort(&backup);
            }
        }
    }

    fn rollback(self) {
        for op in self.ops.into_iter().rev() {
            match op {
                RollbackOp::RemoveFile(path) => {
                    if reject_symlink_or_reparse(&path).is_ok() {
                        remove_file_best_effort(&path);
                    }
                }
                RollbackOp::RestoreFile { dest, backup } => {
                    if reject_symlink_or_reparse(&backup).is_ok()
                        && reject_symlink_or_reparse(&dest).is_ok()
                        && std::fs::symlink_metadata(&backup).is_ok_and(|m| m.is_file())
                        && std::fs::rename(&backup, &dest).is_err()
                    {
                        if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                            if meta.permissions().readonly() {
                                let mut perms = meta.permissions();
                                #[allow(clippy::permissions_set_readonly_false)]
                                perms.set_readonly(false);
                                let _ = std::fs::set_permissions(&dest, perms);
                            }
                        }
                        // Never delete `dest` before `backup` successfully replaces it.
                        let _ = std::fs::rename(&backup, &dest);
                    }
                }
                RollbackOp::RemoveDir(dir) => {
                    if reject_symlink_or_reparse(&dir).is_ok() {
                        let _ = std::fs::remove_dir(&dir);
                    }
                }
            }
        }
    }
}

fn remove_file_best_effort(path: &Path) {
    if std::fs::remove_file(path).is_err() {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.permissions().readonly() {
                let mut perms = meta.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Ensures `dir` is an existing real directory (not a symlink/reparse point or non-directory),
/// creating it if absent and re-checking immediately after creation.
/// Returns `Ok(true)` if the directory was newly created.
fn ensure_dir_segment_no_symlink(dir: &Path, not_dir_label: &str) -> Result<bool, String> {
    reject_symlink_or_reparse(dir)?;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(format!("{not_dir_label} '{}'.", dir.display()));
            }
            Ok(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(dir)
                .map_err(|e| format!("Failed to create directory '{}': {e}", dir.display()))?;
            reject_symlink_or_reparse(dir)?;
            Ok(true)
        }
        Err(e) => Err(format!("Failed inspecting '{}': {e}", dir.display())),
    }
}

/// Ensures `base_dir` exists and is a real directory by walking and creating missing segments
/// one by one without ever traversing a symlink or NTFS junction ancestor.
fn ensure_real_root_dir(base_dir: &Path) -> Result<(), String> {
    ensure_real_root_dir_tracked(base_dir, None)
}

fn ensure_real_root_dir_tracked(
    base_dir: &Path,
    mut rollback: Option<&mut InstallRollback>,
) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in base_dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "Refusing parent traversal component in '{}'.",
                    base_dir.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                let created = ensure_dir_segment_no_symlink(
                    &cur,
                    "Target path exists and is not a directory:",
                )?;
                if created {
                    if let Some(rb) = rollback.as_deref_mut() {
                        rb.record_created_dir(cur.clone());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sets Unix directory permissions via `fchmod` on an opened directory descriptor only after
/// verifying `(dev, ino)` matches `lstat`, preventing symlink TOCTOU `chmod` races.
#[cfg(unix)]
fn set_dir_mode_no_symlink(dir: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let lmeta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed inspecting directory '{}': {e}", dir.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return Err(format!(
            "Refusing to chmod symlink or non-directory '{}'.",
            dir.display()
        ));
    }
    let dir_file = std::fs::File::open(dir)
        .map_err(|e| format!("Failed opening directory '{}': {e}", dir.display()))?;
    let fmeta = dir_file
        .metadata()
        .map_err(|e| format!("Failed fstat on directory '{}': {e}", dir.display()))?;
    if !fmeta.is_dir() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(format!(
            "Directory '{}' changed identity during open; refusing chmod.",
            dir.display()
        ));
    }
    dir_file
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Failed setting permissions on '{}': {e}", dir.display()))
}

/// Walks every component of `rel_dir` under `target_dir`, creating missing directories while
/// rejecting any symbolic link or Windows reparse point at every single step.
fn ensure_subpath_dirs_no_symlink(target_dir: &Path, rel_dir: &Path) -> Result<PathBuf, String> {
    ensure_subpath_dirs_no_symlink_tracked(target_dir, rel_dir, None)
}

fn ensure_subpath_dirs_no_symlink_tracked(
    target_dir: &Path,
    rel_dir: &Path,
    mut rollback: Option<&mut InstallRollback>,
) -> Result<PathBuf, String> {
    reject_symlink_or_reparse(target_dir)?;
    let mut cur = target_dir.to_path_buf();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let created = ensure_dir_segment_no_symlink(
                    &cur,
                    "Expected directory but found non-directory at",
                )?;
                if created {
                    if let Some(rb) = rollback.as_deref_mut() {
                        rb.record_created_dir(cur.clone());
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Refusing unsafe relative path '{}' during extraction.",
                    rel_dir.display()
                ));
            }
        }
    }
    Ok(cur)
}

fn next_stage_seq() -> u64 {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn allocate_unique_backup_path(parent_dir: &Path) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for attempt in 0..32u32 {
        let seq = next_stage_seq();
        let candidate = parent_dir.join(format!(".singularity-backup-{pid}-{seq}-{attempt}.tmp"));
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(e) => {
                return Err(format!(
                    "Failed inspecting backup staging path in '{}': {e}",
                    parent_dir.display()
                ));
            }
        }
    }
    Err(format!(
        "Failed to allocate unique backup staging path in '{}'.",
        parent_dir.display()
    ))
}

#[cfg(target_os = "windows")]
fn replace_file_atomic_with_backup(
    dest_path: &Path,
    tmp_path: &Path,
    backup_path: &Path,
) -> std::io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    const REPLACEFILE_WRITE_THROUGH: u32 = 0x0000_0001;
    const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 0x0000_0002;
    #[link(name = "kernel32")]
    extern "system" {
        fn ReplaceFileW(
            lp_replaced_file_name: *const u16,
            lp_replacement_file_name: *const u16,
            lp_backup_file_name: *const u16,
            dw_replace_flags: u32,
            lp_exclude: *mut c_void,
            lp_reserved: *mut c_void,
        ) -> i32;
    }
    let dest_w: Vec<u16> = dest_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let tmp_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let backup_w: Vec<u16> = backup_path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: All three paths are valid NUL-terminated UTF-16 buffers alive across the call.
    let ok = unsafe {
        ReplaceFileW(
            dest_w.as_ptr(),
            tmp_w.as_ptr(),
            backup_w.as_ptr(),
            REPLACEFILE_WRITE_THROUGH | REPLACEFILE_IGNORE_MERGE_ERRORS,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Creates a fresh temporary staging file in `parent_dir` using `create_new(true)` (never follows
/// symlinks), runs `write_fn`, flushes and fsyncs, verifies `dest_path` is not a symlink/reparse
/// point, and atomically replaces `dest_path`.
fn write_file_safely_no_symlink<W>(
    parent_dir: &Path,
    dest_path: &Path,
    write_fn: W,
) -> Result<(), String>
where
    W: FnMut(&mut std::fs::File) -> Result<(), String>,
{
    write_file_safely_no_symlink_tracked(parent_dir, dest_path, None, write_fn)
}

fn write_file_safely_no_symlink_tracked<W>(
    parent_dir: &Path,
    dest_path: &Path,
    rollback: Option<&mut InstallRollback>,
    mut write_fn: W,
) -> Result<(), String>
where
    W: FnMut(&mut std::fs::File) -> Result<(), String>,
{
    reject_symlink_or_reparse(parent_dir)?;
    reject_symlink_or_reparse(dest_path)?;

    let pid = std::process::id();
    let mut staged: Option<(PathBuf, std::fs::File)> = None;
    for attempt in 0..32u32 {
        let seq = next_stage_seq();
        let candidate = parent_dir.join(format!(".singularity-stage-{pid}-{seq}-{attempt}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                staged = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to create staging file in '{}': {e}",
                    parent_dir.display()
                ));
            }
        }
    }
    let (tmp_path, mut tmp_file) = staged.ok_or_else(|| {
        format!(
            "Failed to allocate unique staging file in '{}'.",
            parent_dir.display()
        )
    })?;

    if let Err(e) = write_fn(&mut tmp_file).and_then(|()| {
        tmp_file
            .flush()
            .and_then(|()| tmp_file.sync_all())
            .map_err(|fe| format!("Disk flush/sync error for '{}': {fe}", dest_path.display()))
    }) {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(tmp_file);

    // Re-verify destination is not a symlink / reparse point or directory right before replacing
    if let Err(e) = reject_symlink_or_reparse(dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    let dest_exists = match std::fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if meta.is_dir() {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "Refusing to overwrite directory '{}' with a file.",
                    dest_path.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed inspecting '{}': {e}", dest_path.display()));
        }
    };

    if let Some(rb) = rollback {
        if dest_exists {
            let backup_path = match allocate_unique_backup_path(parent_dir) {
                Ok(p) => p,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
            };
            #[cfg(target_os = "windows")]
            {
                if let Err(e) = replace_file_atomic_with_backup(dest_path, &tmp_path, &backup_path)
                {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!(
                        "Failed to replace '{}' (close Singularity if it is open): {e}",
                        dest_path.display()
                    ));
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                if let Err(e) = std::fs::hard_link(dest_path, &backup_path) {
                    if let Err(ce) = std::fs::copy(dest_path, &backup_path).and_then(|_| {
                        std::fs::File::open(&backup_path).and_then(|f| f.sync_all())
                    }) {
                        let _ = std::fs::remove_file(&backup_path);
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(format!(
                            "Failed to back up existing '{}' for update ({e}; fallback {ce})",
                            dest_path.display()
                        ));
                    }
                }
                if let Err(e) = std::fs::rename(&tmp_path, dest_path) {
                    let _ = std::fs::remove_file(&backup_path);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!(
                        "Failed to write '{}' (close Singularity if it is open): {e}",
                        dest_path.display()
                    ));
                }
            }
            rb.record_replaced_file(dest_path.to_path_buf(), backup_path);
            return Ok(());
        }
        if let Err(e) = std::fs::rename(&tmp_path, dest_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to write '{}' (close Singularity if it is open): {e}",
                dest_path.display()
            ));
        }
        rb.record_created_file(dest_path.to_path_buf());
        return Ok(());
    }

    if let Err(e) = std::fs::rename(&tmp_path, dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to write '{}' (close Singularity if it is open): {e}",
            dest_path.display()
        ));
    }
    Ok(())
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let base = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim_end_matches([' ', '.']);
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a ZIP archive entry path against ZIP Slip, backslash traversal, drive prefixes,
/// NTFS Alternate Data Streams (`:`), NUL/control bytes, trailing dots/spaces, and Windows
/// reserved DOS device names.
fn validate_zip_entry_rel_path(
    raw_name: &str,
    enclosed: Option<&Path>,
    is_dir: bool,
) -> Result<PathBuf, String> {
    if raw_name.is_empty()
        || raw_name.starts_with('/')
        || raw_name.starts_with('\\')
        || raw_name.bytes().any(|b| b < 0x20 || b == b':')
    {
        return Err(format!(
            "Refusing unsafe path traversal entry '{}' inside SFX bundle.",
            raw_name
        ));
    }

    let trimmed = if is_dir {
        raw_name.trim_end_matches(['/', '\\'])
    } else {
        raw_name
    };
    if trimmed.is_empty() {
        return Err(format!(
            "Refusing empty path entry '{}' inside SFX bundle.",
            raw_name
        ));
    }

    let mut normal_seg_count = 0usize;
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_device_name(seg)
        {
            return Err(format!(
                "Refusing unsafe path traversal entry '{}' inside SFX bundle.",
                raw_name
            ));
        }
        normal_seg_count += 1;
    }
    if normal_seg_count == 0 {
        return Err(format!(
            "Refusing unsafe path traversal entry '{}' inside SFX bundle.",
            raw_name
        ));
    }

    let Some(rel_path) = enclosed else {
        return Err(format!(
            "Refusing unsafe path traversal entry '{}' inside SFX bundle.",
            raw_name
        ));
    };

    let mut clean = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Refusing unsafe path traversal entry '{}' inside SFX bundle.",
                    raw_name
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() || (!is_dir && clean.file_name().is_none()) {
        return Err(format!(
            "Refusing invalid file entry '{}' inside SFX bundle.",
            raw_name
        ));
    }
    Ok(clean)
}

fn validate_zip_entry_mode(
    raw_name: &str,
    is_symlink: bool,
    unix_mode: Option<u32>,
) -> Result<(), String> {
    if is_symlink {
        return Err(format!(
            "Refusing symbolic link entry '{}' inside SFX bundle.",
            raw_name
        ));
    }
    if let Some(mode) = unix_mode {
        let file_type = mode & 0o170_000;
        if file_type == 0o120_000 {
            return Err(format!(
                "Refusing symbolic link entry '{}' inside SFX bundle.",
                raw_name
            ));
        }
        if file_type != 0 && file_type != 0o100_000 && file_type != 0o040_000 {
            return Err(format!(
                "Refusing unsupported special file entry '{}' (mode 0o{:o}) inside SFX bundle.",
                raw_name, mode
            ));
        }
    }
    Ok(())
}

const MAX_ZIP_ENTRIES: usize = 2_048;
const MAX_ZIP_SINGLE_ENTRY_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

#[cfg(test)]
fn extract_zip_archive_to_dir<R: Read + Seek, F: Fn()>(
    archive: &mut zip::ZipArchive<R>,
    target_dir: &Path,
    progress: &Arc<Mutex<SharedProgress>>,
    notify: &F,
) -> Result<u64, String> {
    extract_zip_archive_to_dir_with_limits(
        archive,
        target_dir,
        progress,
        notify,
        MAX_ZIP_ENTRIES,
        MAX_ZIP_SINGLE_ENTRY_BYTES,
        MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES,
    )
}

#[cfg(test)]
fn extract_zip_archive_to_dir_with_limits<R: Read + Seek, F: Fn()>(
    archive: &mut zip::ZipArchive<R>,
    target_dir: &Path,
    progress: &Arc<Mutex<SharedProgress>>,
    notify: &F,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<u64, String> {
    let mut rollback = InstallRollback::new();
    match extract_zip_archive_to_dir_tracked(
        archive,
        target_dir,
        progress,
        notify,
        max_entries,
        max_entry_bytes,
        max_total_bytes,
        &mut rollback,
    ) {
        Ok(written) => {
            rollback.commit();
            Ok(written)
        }
        Err(err) => {
            rollback.rollback();
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_zip_archive_to_dir_tracked<R: Read + Seek, F: Fn()>(
    archive: &mut zip::ZipArchive<R>,
    target_dir: &Path,
    progress: &Arc<Mutex<SharedProgress>>,
    notify: &F,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    rollback: &mut InstallRollback,
) -> Result<u64, String> {
    if archive.len() > max_entries {
        return Err(format!(
            "Refusing SFX ZIP archive with {} entries (exceeds limit of {max_entries}).",
            archive.len()
        ));
    }

    // Pass 1: Pre-validate EVERY entry (quotas, symlinks/special files, ZIP-slip/ADS/reserved names,
    // and duplicate/case-colliding paths) before touching the filesystem so rejected archives write
    // zero bytes to disk.
    let mut declared_total: u64 = 0;
    let mut validated_paths: Vec<PathBuf> = Vec::with_capacity(archive.len());
    let mut seen_lower: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed inspecting bundle entry #{i}: {e}"))?;
        validate_zip_entry_mode(entry.name(), entry.is_symlink(), entry.unix_mode())?;
        let rel_path = validate_zip_entry_rel_path(
            entry.name(),
            entry.enclosed_name().as_deref(),
            entry.is_dir(),
        )?;
        let norm_lower = rel_path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if !seen_lower.insert(norm_lower) {
            return Err(format!(
                "Refusing duplicate or case-colliding SFX bundle entry '{}'.",
                entry.name()
            ));
        }
        let sz = entry.size();
        if sz > max_entry_bytes {
            return Err(format!(
                "Refusing SFX bundle entry '{}' with declared size {} bytes (exceeds limit of {max_entry_bytes} bytes).",
                entry.name(),
                sz
            ));
        }
        declared_total = declared_total.checked_add(sz).ok_or_else(|| {
            "SFX bundle declared uncompressed size overflowed u64.".to_string()
        })?;
        if declared_total > max_total_bytes {
            return Err(format!(
                "Refusing SFX bundle with total declared size {} bytes (exceeds limit of {max_total_bytes} bytes).",
                declared_total
            ));
        }
        validated_paths.push(rel_path);
    }

    ensure_real_root_dir_tracked(target_dir, Some(rollback))?;
    set_step(
        progress,
        24.0,
        "Extracting Singularity + Pure Chromium runtime...",
        notify,
    );

    let total_uncompressed = declared_total.max(1);
    let mut written_total: u64 = 0;
    let mut last_reported_pct: f32 = 24.0;
    const IO_BUF_CAP: usize = 256 * 1024;
    let mut buf = vec![0u8; IO_BUF_CAP];

    for (i, rel_path) in validated_paths.into_iter().enumerate() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading bundle entry #{i}: {e}"))?;
        if entry.is_dir() {
            ensure_subpath_dirs_no_symlink_tracked(target_dir, &rel_path, Some(rollback))?;
            continue;
        }
        let parent_dir = if let Some(rel_parent) = rel_path.parent() {
            ensure_subpath_dirs_no_symlink_tracked(target_dir, rel_parent, Some(rollback))?
        } else {
            reject_symlink_or_reparse(target_dir)?;
            target_dir.to_path_buf()
        };
        let file_name = rel_path.file_name().ok_or_else(|| {
            format!("Invalid file entry '{}' in SFX bundle.", rel_path.display())
        })?;
        let out_path = parent_dir.join(file_name);
        reject_symlink_or_reparse(&out_path)?;

        let display_name = file_name.to_str().unwrap_or("runtime");
        let step_lbl = format!("Extracting Pure Chromium ({display_name})...");
        #[cfg(unix)]
        let set_exec_mode =
            file_name == "singularity" || entry.unix_mode().is_some_and(|m| (m & 0o111) != 0);
        write_file_safely_no_symlink_tracked(&parent_dir, &out_path, Some(rollback), |out_file| {
            let mut entry_written: u64 = 0;
            let mut buffered: usize = 0;
            loop {
                let n = match Read::read(&mut entry, &mut buf[buffered..]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(format!("Decompression error on '{display_name}': {e}"));
                    }
                };
                if n == 0 {
                    break;
                }
                entry_written = entry_written.checked_add(n as u64).ok_or_else(|| {
                    format!("Decompressed size overflow on '{display_name}'.")
                })?;
                if entry_written > max_entry_bytes {
                    return Err(format!(
                        "Refusing ZIP entry '{display_name}' exceeding maximum decompressed size of {max_entry_bytes} bytes."
                    ));
                }
                written_total = written_total.checked_add(n as u64).ok_or_else(|| {
                    "Total decompressed SFX bundle size overflowed u64.".to_string()
                })?;
                if written_total > max_total_bytes {
                    return Err(format!(
                        "Refusing SFX bundle exceeding total decompressed quota of {max_total_bytes} bytes."
                    ));
                }
                buffered += n;
                if buffered >= IO_BUF_CAP {
                    out_file
                        .write_all(&buf[..buffered])
                        .map_err(|e| format!("Disk write error on '{display_name}': {e}"))?;
                    buffered = 0;
                    let pct =
                        24.0 + (written_total as f32 / total_uncompressed as f32).min(1.0) * 48.0;
                    if (pct - last_reported_pct) >= 0.25 {
                        last_reported_pct = pct;
                        set_step(progress, pct, &step_lbl, notify);
                    }
                }
            }
            if buffered > 0 {
                out_file
                    .write_all(&buf[..buffered])
                    .map_err(|e| format!("Disk write error on '{display_name}': {e}"))?;
            }
            let pct = 24.0 + (written_total as f32 / total_uncompressed as f32).min(1.0) * 48.0;
            last_reported_pct = pct;
            set_step(progress, pct, &step_lbl, notify);
            #[cfg(unix)]
            if set_exec_mode {
                use std::os::unix::fs::PermissionsExt;
                out_file
                    .set_permissions(std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("Failed setting permissions on '{display_name}': {e}"))?;
            }
            Ok(())
        })?;
    }
    Ok(written_total)
}

#[cfg(test)]
fn parse_custom_dir_arg(args: &[String]) -> Option<String> {
    parse_custom_dir_arg_checked(args).ok().flatten()
}

fn parse_custom_dir_arg_checked(args: &[String]) -> Result<Option<String>, String> {
    let mut custom_dir: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--dir" || args[i] == "-d" {
            let Some(raw_val) = args.get(i + 1) else {
                return Err(format!("Flag '{}' requires a directory path argument.", args[i]));
            };
            let val = raw_val.trim();
            if val.is_empty() {
                return Err(format!("Flag '{}' requires a non-empty directory path.", args[i]));
            }
            custom_dir = Some(val.to_string());
            i += 2;
            continue;
        }
        if let Some(raw_val) = args[i].strip_prefix("--dir=") {
            let val = raw_val.trim();
            if val.is_empty() {
                return Err("Flag '--dir=' requires a non-empty directory path.".to_string());
            }
            custom_dir = Some(val.to_string());
        }
        i += 1;
    }
    Ok(custom_dir)
}

fn run_verify_only() -> Result<String, String> {
    if EMBEDDED_SINGULARITY_ICO.len() <= 4096 {
        return Err(format!(
            "Embedded singularity.ico looks truncated ({} bytes).",
            EMBEDDED_SINGULARITY_ICO.len()
        ));
    }
    let sfx = open_self_sfx_zip().map_err(|e| format!("SFX integrity verification failed: {e}"))?;
    if let Some((mut archive, payload_len)) = sfx {
        if payload_len <= 10 * 1024 * 1024 {
            return Err(format!(
                "SFX Pure Chromium CEF bundle looks truncated ({payload_len} bytes)."
            ));
        }
        for required in [
            "singularity.exe",
            "singularity.dll",
            "chrome_elf.dll",
            "libcef.dll",
            "icudtl.dat",
            "resources.pak",
        ] {
            if archive.by_name(required).is_err() {
                return Err(format!("SFX bundle missing required file '{required}'."));
            }
        }
        let auth_mode = if embedded_release_pubkey_hex().is_some() {
            "SGX1 SHA-256 + Ed25519"
        } else {
            "SGX1 SHA-256"
        };
        Ok(format!(
            "[OK] Singularity-Setup v{} (Pure Native Win32 + Pure Chromium CEF SFX, {}) verified — bundle = {:.2} MB ({} files), icon = {} KB",
            APP_VERSION,
            auth_mode,
            payload_len as f64 / (1024.0 * 1024.0),
            archive.len(),
            EMBEDDED_SINGULARITY_ICO.len() / 1024
        ))
    } else if EMBEDDED_SINGULARITY_EXE.starts_with(b"PK\x03\x04") {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(EMBEDDED_SINGULARITY_EXE))
            .map_err(|e| format!("Embedded ZIP bundle is corrupted: {e}"))?;
        for required in ["singularity.exe", "singularity.dll", "chrome_elf.dll", "libcef.dll"] {
            if archive.by_name(required).is_err() {
                return Err(format!(
                    "Embedded ZIP bundle missing required file '{required}'."
                ));
            }
        }
        Ok(format!(
            "[OK] Singularity-Setup v{} (Pure Native Win32 + Pure Chromium CEF) verified — bundle = {:.2} MB ({} files), icon = {} KB",
            APP_VERSION,
            EMBEDDED_SINGULARITY_EXE.len() as f64 / (1024.0 * 1024.0),
            archive.len(),
            EMBEDDED_SINGULARITY_ICO.len() / 1024
        ))
    } else {
        if cfg!(target_os = "windows") {
            return Err(
                "Windows Singularity-Setup requires a sealed SGX1 Pure Chromium CEF SFX bundle (none attached)."
                    .to_string(),
            );
        }
        if EMBEDDED_SINGULARITY_EXE.len() <= 512 * 1024 {
            return Err(format!(
                "Embedded singularity payload looks truncated ({} bytes, no SFX ZIP overlay attached).",
                EMBEDDED_SINGULARITY_EXE.len()
            ));
        }
        Ok(format!(
            "[OK] Singularity-Setup v{} (Pure Native) verified — payload = {:.2} MB, icon = {} KB",
            APP_VERSION,
            EMBEDDED_SINGULARITY_EXE.len() as f64 / (1024.0 * 1024.0),
            EMBEDDED_SINGULARITY_ICO.len() / 1024
        ))
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        // Restrict default DLL search order strictly to System32 before loading any COM/Shell/GDI DLLs
        // to neutralize DLL hijacking from the user's Downloads or working directory.
        unsafe {
            let _ = windows::Win32::System::LibraryLoader::SetDefaultDllDirectories(
                windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
        }
    }

    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--help" || a == "-h" || a == "/?") {
        println!(
            "Singularity-Setup v{APP_VERSION}\n\
             Usage: Singularity-Setup [OPTIONS]\n\
             \n\
             Options:\n\
               -d, --dir <PATH>   Install into a custom absolute Singularity directory\n\
                   --silent, /S   Run headless silent installation without GUI\n\
                   --launch       Launch Singularity automatically after installation\n\
                   --verify-only  Verify embedded/SFX payload cryptographic integrity and exit\n\
               -V, --version      Print installer version and payload size\n\
               -h, --help         Print this help message"
        );
        return;
    }

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "Singularity-Setup v{} (native Win32 installer, payload: {} bytes)",
            APP_VERSION,
            detect_payload_size_bytes()
        );
        return;
    }

    if args.iter().any(|a| a == "--verify-only") {
        match run_verify_only() {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("[ERROR] {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let silent = args
        .iter()
        .any(|a| a == "--silent" || a.eq_ignore_ascii_case("/s") || a == "--quiet");
    let launch_flag = args.iter().any(|a| a == "--launch");
    let custom_dir = match parse_custom_dir_arg_checked(&args) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("[Singularity-Setup] Error: {e}");
            std::process::exit(1);
        }
    };

    if silent || cfg!(not(target_os = "windows")) {
        let install_dir = match custom_dir {
            Some(dir) => dir,
            None => match default_install_dir() {
                Ok(dir) => dir.to_string_lossy().into_owned(),
                Err(e) => {
                    eprintln!("[Singularity-Setup] Error: {e}");
                    std::process::exit(1);
                }
            },
        };
        let opts = InstallOptions {
            install_dir,
            #[cfg(target_os = "windows")]
            desktop_shortcut: true,
            #[cfg(target_os = "windows")]
            start_menu_shortcut: true,
            init_roaming_vault: true,
            launch_after_install: launch_flag,
        };
        let progress = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));
        if let Err(e) = perform_installation(&opts, &progress, || {}) {
            eprintln!("[Singularity-Setup] Error: {e}");
            std::process::exit(1);
        }
        let g = progress.lock().unwrap_or_else(|e| e.into_inner());
        println!(
            "[Singularity-Setup] Installed Singularity v{} to {}",
            APP_VERSION, g.installed_exe
        );
    } else {
        #[cfg(target_os = "windows")]
        {
            if let Err(e) = win32_gui::run_native_installer(custom_dir) {
                eprintln!("[Singularity-Setup] GUI error: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn set_step<F: Fn()>(
    progress: &Arc<Mutex<SharedProgress>>,
    pct: f32,
    label: &str,
    notify: &F,
) {
    {
        let mut g = progress.lock().unwrap_or_else(|e| e.into_inner());
        g.phase = InstallPhase::Running;
        g.target_pct = pct;
        if g.step_label != label {
            g.step_label.clear();
            g.step_label.push_str(label);
        }
    }
    notify();
}

fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

#[cfg(any(target_os = "windows", test))]
fn normalize_win_path_str(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut s = String::with_capacity(trimmed.len() + 1);
    for ch in trimmed.chars() {
        if ch == '/' {
            s.push('\\');
        } else {
            s.push(ch.to_ascii_lowercase());
        }
    }
    if let Some(unc_rest) = s.strip_prefix(r"\\?\unc\") {
        s = format!(r"\\{unc_rest}");
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    let bytes = s.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        s.push('\\');
    }
    s
}

#[cfg(any(target_os = "windows", test))]
fn append_normalized_win_segments<'a>(
    out: &mut String,
    parts: impl Iterator<Item = &'a str>,
    prepend_sep_before_first: bool,
) {
    let mut segs: Vec<&str> = Vec::new();
    for seg in parts {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    for (idx, seg) in segs.into_iter().enumerate() {
        if idx > 0 || prepend_sep_before_first {
            out.push('\\');
        }
        out.push_str(seg);
    }
}

#[cfg(any(target_os = "windows", test))]
fn lexically_normalize_win_str(raw: &str) -> String {
    let s = normalize_win_path_str(raw);
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(s.len());
        out.push_str(&s[..2]);
        out.push('\\');
        append_normalized_win_segments(
            &mut out,
            s[2..].trim_start_matches('\\').split('\\'),
            false,
        );
        out
    } else if let Some(unc_rest) = s.strip_prefix(r"\\") {
        let mut parts = unc_rest.split('\\').filter(|seg| !seg.is_empty());
        let Some(server) = parts.next() else {
            return s;
        };
        let Some(share) = parts.next() else {
            return format!(r"\\{server}");
        };
        let mut out = String::with_capacity(s.len());
        out.push_str(r"\\");
        out.push_str(server);
        out.push('\\');
        out.push_str(share);
        append_normalized_win_segments(&mut out, parts, true);
        out
    } else {
        s
    }
}

#[cfg(any(target_os = "windows", test))]
fn validate_windows_install_dir_str(raw: &str, env_vars: &[(&str, &str)]) -> Result<(), String> {
    if raw.bytes().any(|b| b < 0x20) {
        return Err("Installation path contains invalid control characters.".into());
    }
    let trimmed_raw = raw.trim();
    let slash_norm = trimmed_raw.replace('/', "\\");
    let slash_lower = slash_norm.to_ascii_lowercase();
    if slash_lower.starts_with(r"\\.\") || slash_lower == r"\\." {
        return Err(format!(
            "Refusing Win32 device namespace installation path '{}'.",
            raw
        ));
    }
    if let Some(after_ext) = slash_lower.strip_prefix(r"\\?\") {
        let is_drive = after_ext.len() >= 3
            && after_ext.as_bytes()[0].is_ascii_alphabetic()
            && after_ext.as_bytes()[1] == b':'
            && after_ext.as_bytes()[2] == b'\\';
        let is_unc = after_ext.starts_with(r"unc\");
        if !is_drive && !is_unc {
            return Err(format!(
                "Refusing Win32 extended device/namespace installation path '{}'.",
                raw
            ));
        }
    }
    // Reject NTFS Alternate Data Streams (`:`), trailing dots/spaces, and reserved DOS device
    // names on every path segment (stripping only the valid leading drive/UNC prefix).
    let seg_tail = if slash_lower.starts_with(r"\\?\unc\") {
        &slash_norm[8..]
    } else if slash_lower.starts_with(r"\\?\") {
        let after = &slash_norm[4..];
        after.get(3..).unwrap_or("")
    } else if slash_lower.starts_with(r"\\")
        || (slash_norm.len() >= 2
            && slash_norm.as_bytes()[0].is_ascii_alphabetic()
            && slash_norm.as_bytes()[1] == b':')
    {
        &slash_norm[2..]
    } else {
        slash_norm.as_str()
    };
    for seg in seg_tail.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if seg.contains(':')
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_device_name(seg)
        {
            return Err(format!(
                "Refusing unsafe Windows path segment '{}' in '{}'.",
                seg, raw
            ));
        }
    }
    let norm = lexically_normalize_win_str(raw);
    if norm.is_empty() {
        return Err("Installation path is empty.".into());
    }
    if let Some(unc_rest) = norm.strip_prefix(r"\\") {
        let seg_count = unc_rest.split('\\').filter(|s| !s.is_empty()).count();
        if seg_count <= 2 {
            return Err(format!(
                "Refusing unsafe root/share installation directory '{}'. Choose a dedicated Singularity subfolder.",
                raw
            ));
        }
    }
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let after_drive = norm.get(3..).unwrap_or("");
        if after_drive.is_empty() {
            return Err(format!(
                "Refusing drive root installation directory '{}'. Choose a dedicated Singularity subfolder.",
                raw
            ));
        }
        if after_drive == "windows"
            || after_drive.starts_with("windows\\")
            || after_drive == "$recycle.bin"
            || after_drive.starts_with("$recycle.bin\\")
            || after_drive == "system volume information"
            || after_drive.starts_with("system volume information\\")
        {
            return Err(format!(
                "Refusing protected Windows system directory '{}'. Choose a dedicated Singularity subfolder.",
                raw
            ));
        }
        if matches!(
            after_drive,
            "program files" | "program files (x86)" | "programdata" | "users"
        ) {
            return Err(format!(
                "Refusing shared system directory '{}'. Choose a dedicated subfolder such as '{}\\Singularity'.",
                raw,
                raw.trim_end_matches(['\\', '/'])
            ));
        }
    } else if norm == "\\" || norm == "/" {
        return Err("Refusing root installation directory.".into());
    }

    for &(var_name, var_val) in env_vars {
        let trimmed = var_val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let env_norm = lexically_normalize_win_str(trimmed);
        if env_norm.is_empty() {
            continue;
        }
        if matches!(var_name, "SystemRoot" | "WINDIR") {
            let is_under = norm == env_norm
                || norm
                    .strip_prefix(&env_norm)
                    .is_some_and(|rest| env_norm.ends_with('\\') || rest.starts_with('\\'));
            if is_under {
                return Err(format!(
                    "Refusing protected system directory '{}' (%{}%).",
                    raw, var_name
                ));
            }
            continue;
        }
        if norm == env_norm {
            return Err(format!(
                "Refusing shared directory '{}' (%{}%). Choose a dedicated Singularity subfolder.",
                raw, var_name
            ));
        }
        if let Some(sub) = norm
            .strip_prefix(&env_norm)
            .and_then(|rest| rest.strip_prefix('\\'))
        {
            if var_name.eq_ignore_ascii_case("LOCALAPPDATA")
                && matches!(sub, "programs" | "temp")
            {
                return Err(format!(
                    "Refusing shared directory '{}'. Choose a dedicated Singularity subfolder.",
                    raw
                ));
            }
            if var_name.eq_ignore_ascii_case("USERPROFILE")
                && matches!(
                    sub,
                    "desktop"
                        | "documents"
                        | "downloads"
                        | "appdata"
                        | "appdata\\local"
                        | "appdata\\local\\programs"
                        | "appdata\\roaming"
                )
            {
                return Err(format!(
                    "Refusing shared user profile directory '{}'. Choose a dedicated Singularity subfolder.",
                    raw
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn validate_windows_install_dir_with_env(raw: &str) -> Result<(), String> {
    const WIN_ENV_NAMES: &[&str] = &[
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "PUBLIC",
        "TEMP",
        "TMP",
        "SystemRoot",
        "WINDIR",
    ];
    let env_owned: Vec<(&str, String)> = WIN_ENV_NAMES
        .iter()
        .filter_map(|&name| std::env::var(name).ok().map(|val| (name, val)))
        .collect();
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    validate_windows_install_dir_str(raw, &env_refs)
}

/// Validates that `target_dir` is a safe, dedicated, absolute installation directory and NOT a
/// drive/filesystem root, OS system directory, or shared user/program parent folder.
fn validate_install_dir(target_dir: &Path) -> Result<(), String> {
    if target_dir.as_os_str().is_empty() {
        return Err("Installation path is empty.".into());
    }
    if target_dir.to_string_lossy().contains('\0') {
        return Err("Installation path contains an invalid NUL byte.".into());
    }
    if !target_dir.is_absolute() {
        return Err(format!(
            "Installation path '{}' must be an absolute path.",
            target_dir.display()
        ));
    }
    let lexical = normalize_path_lexically(target_dir);
    let has_normal_component = lexical
        .components()
        .any(|c| matches!(c, Component::Normal(_)));
    if !has_normal_component {
        return Err(format!(
            "Refusing root installation directory '{}'. Choose a dedicated Singularity subfolder.",
            target_dir.display()
        ));
    }

    let candidates = [
        lexical,
        resolve_canonical_with_existing_ancestor(target_dir)?,
    ];

    #[cfg(target_os = "windows")]
    {
        for cand in &candidates {
            let s = cand.to_string_lossy();
            validate_windows_install_dir_with_env(&s)?;
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let home_opt = resolve_unix_home_dir()
            .ok()
            .map(|h| normalize_path_lexically(&h));
        for cand in &candidates {
            let norm = normalize_path_lexically(cand);
            let s = norm.to_string_lossy();
            let trimmed = s.trim_end_matches('/');
            if trimmed.is_empty()
                || matches!(
                    trimmed,
                    "/bin"
                        | "/sbin"
                        | "/usr"
                        | "/usr/bin"
                        | "/usr/local"
                        | "/usr/local/bin"
                        | "/etc"
                        | "/var"
                        | "/lib"
                        | "/lib64"
                        | "/boot"
                        | "/dev"
                        | "/proc"
                        | "/sys"
                        | "/root"
                        | "/tmp"
                        | "/opt"
                        | "/home"
                )
                || trimmed.starts_with("/etc/")
                || trimmed.starts_with("/proc/")
                || trimmed.starts_with("/sys/")
                || trimmed.starts_with("/dev/")
                || trimmed.starts_with("/boot/")
            {
                return Err(format!(
                    "Refusing protected system installation directory '{}'. Choose a dedicated Singularity subfolder.",
                    target_dir.display()
                ));
            }
            if let Some(ref home) = home_opt {
                if let Ok(rel) = norm.strip_prefix(home) {
                    if matches!(
                        rel.to_str(),
                        Some("" | ".local" | ".local/share" | ".local/bin" | ".config")
                    ) {
                        return Err(format!(
                            "Refusing shared home directory '{}'. Choose a dedicated Singularity subfolder.",
                            target_dir.display()
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Returns `true` ONLY when `actual_norm_path` refers strictly to an executable named
/// `singularity.exe` (case-insensitive) located under `target_dir`.
#[cfg(any(target_os = "windows", test))]
fn is_matching_singularity_process_path(
    actual_norm_path: &str,
    expected_dir_prefix: &str,
    expected_exe: &str,
) -> bool {
    let file_name = actual_norm_path.rsplit(['\\', '/']).next().unwrap_or("");
    if !file_name.eq_ignore_ascii_case("singularity.exe") {
        return false;
    }
    if !expected_exe.is_empty() && actual_norm_path == expected_exe {
        return true;
    }
    if !expected_dir_prefix.is_empty() {
        if expected_dir_prefix.ends_with('\\') || expected_dir_prefix.ends_with('/') {
            return actual_norm_path.starts_with(expected_dir_prefix);
        }
        if let Some(rest) = actual_norm_path.strip_prefix(expected_dir_prefix) {
            return rest.starts_with('\\') || rest.starts_with('/');
        }
    }
    false
}

fn perform_installation<F: Fn()>(
    opts: &InstallOptions,
    progress: &Arc<Mutex<SharedProgress>>,
    notify: F,
) -> Result<PathBuf, String> {
    match perform_installation_inner(opts, progress, &notify) {
        Ok(exe_path) => Ok(exe_path),
        Err(err) => {
            {
                let mut g = progress.lock().unwrap_or_else(|e| e.into_inner());
                g.phase = InstallPhase::Error;
                g.error_msg = err.clone();
            }
            notify();
            Err(err)
        }
    }
}

/// A BETA written over the stable program would replace it and take over its updates.
fn refuse_other_channel_dir(target_dir: &Path) -> Result<(), String> {
    let is_stable_dir = target_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.trim_end_matches(['.', ' '])
                .eq_ignore_ascii_case(singularity_channel::STABLE_INSTALL_DIR_NAME)
        });
    if singularity_channel::IS_BETA && is_stable_dir {
        return Err(format!(
            "Refusing to install {} over the stable version in '{}'. Choose another folder.",
            singularity_channel::PRODUCT_NAME,
            target_dir.display()
        ));
    }
    Ok(())
}

fn perform_installation_inner<F: Fn()>(
    opts: &InstallOptions,
    progress: &Arc<Mutex<SharedProgress>>,
    notify: &F,
) -> Result<PathBuf, String> {
    let sfx_opt = open_self_sfx_zip()?;
    if sfx_opt.is_none() {
        if cfg!(target_os = "windows") && !EMBEDDED_SINGULARITY_EXE.starts_with(b"PK\x03\x04") {
            return Err(
                "Windows installer is missing its sealed SGX1 Pure Chromium CEF bundle (single-binary fallback is unsupported on Windows). Please re-download the official Singularity-Setup.exe."
                    .into(),
            );
        }
        if EMBEDDED_SINGULARITY_EXE.is_empty() {
            return Err("Installer binary was built without an embedded singularity payload.".into());
        }
    }
    let target_dir = PathBuf::from(opts.install_dir.trim());
    validate_install_dir(&target_dir)?;
    refuse_other_channel_dir(&target_dir)?;

    let exe_name = if cfg!(target_os = "windows") {
        "singularity.exe"
    } else {
        "singularity"
    };
    let exe_path = target_dir.join(exe_name);
    let ico_path = target_dir.join("singularity.ico");

    set_step(
        progress,
        12.0,
        "Checking for running Singularity processes...",
        notify,
    );

    #[cfg(target_os = "windows")]
    {
        let terminated_live = win32_ops::terminate_running_singularity(&target_dir, &exe_path)?;
        // Clear any running.lock left by a terminated live instance or a previous version before
        // upgrade so the newly installed version starts cleanly without a stale crash dialog.
        if let Ok(roam) = roaming_singularity_dir() {
            if ensure_real_root_dir(&roam).is_ok() {
                let lock_file = roam.join("running.lock");
                let had_lock = lock_file.exists();
                if had_lock && reject_symlink_or_reparse(&lock_file).is_ok() {
                    let _ = std::fs::remove_file(&lock_file);
                }
                if terminated_live || had_lock {
                    let flag_file = roam.join("planned_restart.flag");
                    if reject_symlink_or_reparse(&flag_file).is_ok() {
                        let _ = write_file_safely_no_symlink(&roam, &flag_file, |f| {
                            f.write_all(b"1").map_err(|e| e.to_string())
                        });
                    }
                }
            }
        }
    }

    let mut rollback = InstallRollback::new();
    let extract_res: Result<u64, String> = (|| {
        ensure_real_root_dir_tracked(&target_dir, Some(&mut rollback))?;

        // Extract verified Pure Chromium CEF ZIP bundle (SGX1 SFX overlay preferred) or Unix single binary
        let installed_bytes: u64 = if let Some((mut archive, _)) = sfx_opt {
            extract_zip_archive_to_dir_tracked(
                &mut archive,
                &target_dir,
                progress,
                notify,
                MAX_ZIP_ENTRIES,
                MAX_ZIP_SINGLE_ENTRY_BYTES,
                MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES,
                &mut rollback,
            )?
        } else if EMBEDDED_SINGULARITY_EXE.starts_with(b"PK\x03\x04") {
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(EMBEDDED_SINGULARITY_EXE))
                .map_err(|e| format!("Corrupted embedded Chromium bundle: {e}"))?;
            extract_zip_archive_to_dir_tracked(
                &mut archive,
                &target_dir,
                progress,
                notify,
                MAX_ZIP_ENTRIES,
                MAX_ZIP_SINGLE_ENTRY_BYTES,
                MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES,
                &mut rollback,
            )?
        } else {
            if cfg!(target_os = "windows") {
                return Err(
                    "Windows installer requires a Pure Chromium CEF bundle; single-binary fallback is unsupported."
                        .into(),
                );
            }
            let extract_label = format!("Extracting native browser {}...", exe_name);
            set_step(progress, 24.0, &extract_label, notify);
            reject_symlink_or_reparse(&exe_path)?;
            let total = EMBEDDED_SINGULARITY_EXE.len().max(1);
            let chunk_size = 256 * 1024; // 256 KB
            let mut written = 0usize;
            write_file_safely_no_symlink_tracked(
                &target_dir,
                &exe_path,
                Some(&mut rollback),
                |file| {
                    {
                        let mut writer = BufWriter::with_capacity(256 * 1024, &mut *file);
                        for chunk in EMBEDDED_SINGULARITY_EXE.chunks(chunk_size) {
                            writer
                                .write_all(chunk)
                                .map_err(|e| format!("Disk write error: {e}"))?;
                            written += chunk.len();
                            let pct = 24.0 + (written as f32 / total as f32) * 48.0;
                            set_step(progress, pct, &extract_label, notify);
                        }
                        writer
                            .flush()
                            .map_err(|e| format!("Disk flush error: {e}"))?;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(std::fs::Permissions::from_mode(0o755))
                            .map_err(|e| format!("Failed setting executable permissions: {e}"))?;
                    }
                    Ok(())
                },
            )?;
            EMBEDDED_SINGULARITY_EXE.len() as u64
        };

        if installed_bytes == 0 {
            return Err("Installed payload was empty (0 bytes extracted).".into());
        }

        reject_symlink_or_reparse(&ico_path)?;
        write_file_safely_no_symlink_tracked(&target_dir, &ico_path, Some(&mut rollback), |f| {
            f.write_all(EMBEDDED_SINGULARITY_ICO)
                .map_err(|e| format!("Failed writing singularity.ico: {e}"))
        })?;
        Ok(installed_bytes)
    })();

    let installed_bytes = match extract_res {
        Ok(bytes) => {
            rollback.commit();
            bytes
        }
        Err(err) => {
            rollback.rollback();
            return Err(err);
        }
    };

    // Remove legacy v1.0.x WebView2Loader.dll only after the new payload is committed (never follow symlinks)
    let legacy_wv2 = target_dir.join("WebView2Loader.dll");
    if reject_symlink_or_reparse(&legacy_wv2).is_ok() {
        let _ = std::fs::remove_file(&legacy_wv2);
    }

    if opts.init_roaming_vault {
        set_step(
            progress,
            76.0,
            "Preparing encrypted Roaming\\.singularity profile...",
            notify,
        );
        let roaming = roaming_singularity_dir()?;
        ensure_real_root_dir(&roaming)?;
        let _cef_dir = ensure_subpath_dirs_no_symlink(&roaming, Path::new("cef-profile"))?;
        #[cfg(unix)]
        {
            let _ = set_dir_mode_no_symlink(&roaming, 0o700);
            let _ = set_dir_mode_no_symlink(&_cef_dir, 0o700);
        }
        let readme_sec = roaming.join("SECURITY-README.txt");
        reject_symlink_or_reparse(&readme_sec)?;
        if std::fs::symlink_metadata(&readme_sec).is_err() {
            let _ = write_file_safely_no_symlink(&roaming, &readme_sec, |f| {
                f.write_all(
                    b"Singularity Encrypted Roaming Profile (.singularity)\r\n\
                     ====================================================\r\n\
                     - master.dpapi : 256-bit key sealed by Windows DPAPI (CryptProtectData)\r\n\
                     - tokens.enc   : XChaCha20-Poly1305 AEAD encrypted session tokens (Google, Microsoft, GitHub, Discord, OAuth/SSO)\r\n\
                     - vault.singularity-vault : Argon2id + XChaCha20-Poly1305 encrypted password & 2FA vault\r\n\
                     - profile.json : User preferences, bookmarks, and workspace configuration\r\n\
                     - settings.toml: Custom overrides across the 2,165 Singularity engine settings\r\n",
                )
                .map_err(|e| e.to_string())
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        set_step(
            progress,
            88.0,
            "Registering in Windows Installed Apps...",
            notify,
        );
        let est_kb = ((installed_bytes / 1024).max(1024)).min(u32::MAX as u64) as u32;
        win32_ops::register_uninstall_registry(&target_dir, &exe_path, &ico_path, est_kb)?;

        if opts.desktop_shortcut || opts.start_menu_shortcut {
            set_step(
                progress,
                95.0,
                "Creating Desktop and Start Menu shortcuts...",
                notify,
            );
            win32_ops::create_shell_shortcuts(
                &target_dir,
                &exe_path,
                &ico_path,
                opts.desktop_shortcut,
                opts.start_menu_shortcut,
            );
        }
    }

    {
        let mut g = progress.lock().unwrap_or_else(|e| e.into_inner());
        g.phase = InstallPhase::Done;
        g.target_pct = 100.0;
        g.step_label = "Installation complete — Singularity is ready!".to_string();
        g.installed_exe = exe_path.to_string_lossy().into_owned();
        g.error_msg.clear();
    }
    notify();

    if opts.launch_after_install {
        #[cfg(target_os = "windows")]
        win32_ops::launch_exe_detached(&exe_path, &target_dir);

        #[cfg(not(target_os = "windows"))]
        if reject_symlink_or_reparse(&exe_path).is_ok()
            && reject_symlink_or_reparse(&target_dir).is_ok()
            && std::fs::symlink_metadata(&exe_path).is_ok_and(|m| m.is_file())
        {
            let _ = std::process::Command::new(&exe_path)
                .current_dir(&target_dir)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }

    let _ = installed_bytes;
    Ok(exe_path)
}

#[cfg(target_os = "windows")]
mod win32_ops {
    use super::APP_VERSION;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use windows::core::{Interface, BOOL, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HWND, LPARAM, WPARAM};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows::Win32::System::Threading::{
        CreateProcessW, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, CREATE_DEFAULT_ERROR_MODE, CREATE_NEW_PROCESS_GROUP,
        DETACHED_PROCESS, PROCESS_ACCESS_RIGHTS, PROCESS_INFORMATION, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Programs, IShellLinkW, SHGetKnownFolderPath, ShellLink,
        KF_FLAG_DEFAULT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, SW_SHOWNORMAL, WM_CLOSE,
    };

    pub fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn path_to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn normalize_win_path(p: &Path) -> String {
        let s = std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .into_owned();
        super::normalize_win_path_str(&s)
    }

    struct VerifiedProcess {
        pid: u32,
        handle: windows::Win32::Foundation::HANDLE,
        creation_time: (u32, u32),
    }

    impl Drop for VerifiedProcess {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    fn verify_handle_image_and_time(
        proc_h: windows::Win32::Foundation::HANDLE,
        expected_dir_prefix: &str,
        expected_exe: &str,
        path_buf: &mut [u16],
    ) -> Option<(u32, u32)> {
        unsafe {
            let mut len = path_buf.len() as u32;
            QueryFullProcessImageNameW(
                proc_h,
                PROCESS_NAME_FORMAT(0),
                PWSTR(path_buf.as_mut_ptr()),
                &mut len,
            )
            .ok()?;
            let safe_len = (len as usize).min(path_buf.len());
            let actual = String::from_utf16_lossy(&path_buf[..safe_len]);
            let norm = normalize_win_path(Path::new(&actual));
            if !super::is_matching_singularity_process_path(&norm, expected_dir_prefix, expected_exe)
            {
                return None;
            }
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            GetProcessTimes(proc_h, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
            Some((creation.dwLowDateTime, creation.dwHighDateTime))
        }
    }

    /// Opens and returns verified handles (keeping them open to prevent PID-reuse TOCTOU races
    /// before `WaitForSingleObject` / `TerminateProcess`).
    fn find_matching_install_processes(
        expected_dir_prefix: &str,
        expected_exe: &str,
        access: PROCESS_ACCESS_RIGHTS,
    ) -> Vec<VerifiedProcess> {
        let mut procs = Vec::new();
        let mut path_buf = vec![0u16; 4096];
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return procs;
            };
            let my_pid = std::process::id();
            let mut entry = PROCESSENTRY32W {
                dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };

            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    if entry.th32ProcessID != my_pid {
                        if let Ok(proc_h) = OpenProcess(access, false, entry.th32ProcessID) {
                            if let Some(creation_time) = verify_handle_image_and_time(
                                proc_h,
                                expected_dir_prefix,
                                expected_exe,
                                &mut path_buf,
                            ) {
                                procs.push(VerifiedProcess {
                                    pid: entry.th32ProcessID,
                                    handle: proc_h,
                                    creation_time,
                                });
                            } else {
                                let _ = CloseHandle(proc_h);
                            }
                        }
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        procs
    }

    fn locked_binaries_released(target_dir: &Path, target_exe: &Path) -> bool {
        for candidate in [target_exe.to_path_buf(), target_dir.join("libcef.dll")] {
            if super::reject_symlink_or_reparse(&candidate).is_err() {
                return true;
            }
            if std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file())
                && std::fs::OpenOptions::new()
                    .write(true)
                    .open(&candidate)
                    .is_err()
            {
                return false;
            }
        }
        true
    }

    /// Posts `WM_CLOSE` to every top-level window owned by any PID in `pids`, allowing
    /// `singularity.exe` to flush Chromium's SQLite `Network/Cookies` store and commit
    /// `tokens.enc` / `profile.json` cleanly before installation overwrites binaries.
    fn post_wm_close_to_pids(pids: &[u32]) -> usize {
        struct CloseCtx<'a> {
            pids: &'a [u32],
            signaled: usize,
        }

        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            if lparam.0 == 0 {
                return BOOL(0);
            }
            let ctx = &mut *(lparam.0 as *mut CloseCtx<'_>);
            let mut win_pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid != 0 && ctx.pids.contains(&win_pid) {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                ctx.signaled = ctx.signaled.saturating_add(1);
            }
            BOOL(1)
        }

        let mut ctx = CloseCtx { pids, signaled: 0 };
        unsafe {
            let _ = EnumWindows(
                Some(enum_proc),
                LPARAM((&mut ctx as *mut CloseCtx<'_>) as isize),
            );
        }
        ctx.signaled
    }

    /// Gracefully requests running `singularity.exe` windows to close via `WM_CLOSE` and waits
    /// up to 4 seconds for clean shutdown (flushing SQLite `Network/Cookies` + `tokens.enc`)
    /// before falling back to `TerminateProcess` for any remaining hung/headless subprocesses.
    /// Polls with timeout until all matching processes exit and file locks on `singularity.exe` /
    /// `libcef.dll` are released before overwriting.
    /// Returns `Ok(true)` if at least one live matching process was closed or terminated.
    pub fn terminate_running_singularity(
        target_dir: &Path,
        target_exe: &Path,
    ) -> Result<bool, String> {
        let expected_exe = normalize_win_path(target_exe);
        let dir_norm = normalize_win_path(target_dir);
        let expected_dir_prefix = if dir_norm.is_empty() {
            String::new()
        } else if dir_norm.ends_with('\\') {
            dir_norm
        } else {
            format!("{dir_norm}\\")
        };

        let mut terminated_any = false;
        let mut known_birth_times: std::collections::HashMap<u32, (u32, u32)> =
            std::collections::HashMap::new();
        let mut verify_buf = vec![0u16; 4096];

        // Phase 1: Graceful shutdown via WM_CLOSE + up to 4s wait (100ms polling / WaitForSingleObject)
        let initial_procs = find_matching_install_processes(
            &expected_dir_prefix,
            &expected_exe,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
        );
        if !initial_procs.is_empty() {
            terminated_any = true;
            let initial_pids: Vec<u32> = initial_procs
                .iter()
                .map(|p| {
                    known_birth_times.insert(p.pid, p.creation_time);
                    p.pid
                })
                .collect();
            let _ = post_wm_close_to_pids(&initial_pids);
            drop(initial_procs);
            let graceful_deadline = Instant::now() + Duration::from_secs(4);
            loop {
                let remaining = find_matching_install_processes(
                    &expected_dir_prefix,
                    &expected_exe,
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                );
                if remaining.is_empty() && locked_binaries_released(target_dir, target_exe) {
                    return Ok(true);
                }
                if Instant::now() >= graceful_deadline {
                    break;
                }
                if let Some(proc_item) = remaining.first() {
                    unsafe {
                        let _ = WaitForSingleObject(proc_item.handle, 100);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }

        // Phase 2: Forced fallback via TerminateProcess on the already-verified open handle
        // (re-checking image path and creation time immediately before terminating to defeat PID reuse).
        let deadline = Instant::now() + Duration::from_secs(10);

        loop {
            let procs = find_matching_install_processes(
                &expected_dir_prefix,
                &expected_exe,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            );
            if procs.is_empty() {
                if !terminated_any || locked_binaries_released(target_dir, target_exe) {
                    return Ok(terminated_any);
                }
            } else {
                terminated_any = true;
                for proc_item in procs {
                    let Some(live_birth) = verify_handle_image_and_time(
                        proc_item.handle,
                        &expected_dir_prefix,
                        &expected_exe,
                        &mut verify_buf,
                    ) else {
                        continue;
                    };
                    if let Some(&prev_birth) = known_birth_times.get(&proc_item.pid) {
                        if prev_birth != live_birth {
                            // PID was recycled since Phase 1; skip unless it still matches image path,
                            // updating birth time only after the fresh image check above passed.
                            known_birth_times.insert(proc_item.pid, live_birth);
                        }
                    } else {
                        known_birth_times.insert(proc_item.pid, live_birth);
                    }
                    unsafe {
                        let _ = TerminateProcess(proc_item.handle, 0);
                        let _ = WaitForSingleObject(proc_item.handle, 1_000);
                    }
                }
            }

            if Instant::now() >= deadline {
                return Err(
                    "Timed out waiting for running Singularity / Chromium (CEF) processes to exit. Please close Singularity and retry."
                        .to_string(),
                );
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    /// Writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Singularity` and
    /// Default Apps / App Paths registrations via `advapi32.dll`, propagating registry failures.
    pub fn register_uninstall_registry(
        install_dir: &Path,
        exe_path: &Path,
        ico_path: &Path,
        est_kb: u32,
    ) -> Result<(), String> {
        unsafe {
            let mut errors: Vec<String> = Vec::new();
            let subkey = to_wide(singularity_channel::UNINSTALL_SUBKEY);
            let mut hkey = HKEY::default();
            let err = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            );
            if err.0 != 0 {
                return Err(format!(
                    "Failed creating Uninstall registry key (Win32 error {})",
                    err.0
                ));
            }

            let set_sz = |errors: &mut Vec<String>, name: &str, val: &str| {
                let n = to_wide(name);
                let v = to_wide(val);
                let bytes = core::slice::from_raw_parts(
                    v.as_ptr() as *const u8,
                    v.len().saturating_mul(2),
                );
                let rc = RegSetValueExW(hkey, PCWSTR(n.as_ptr()), None, REG_SZ, Some(bytes));
                if rc.0 != 0 {
                    errors.push(format!("Uninstall\\{name}: Win32 error {}", rc.0));
                }
            };
            let set_dword = |errors: &mut Vec<String>, name: &str, val: u32| {
                let n = to_wide(name);
                let bytes = val.to_le_bytes();
                let rc = RegSetValueExW(hkey, PCWSTR(n.as_ptr()), None, REG_DWORD, Some(&bytes));
                if rc.0 != 0 {
                    errors.push(format!("Uninstall\\{name}: Win32 error {}", rc.0));
                }
            };

            let uninst_cmd = format!("\"{}\" --uninstall", exe_path.display());
            let quiet_uninst_cmd = format!("\"{}\" --uninstall --silent", exe_path.display());
            let icon_loc = format!("{},0", ico_path.display());

            set_sz(&mut errors, "DisplayName", singularity_channel::PRODUCT_NAME);
            set_sz(&mut errors, "DisplayVersion", APP_VERSION);
            set_sz(&mut errors, "Publisher", "Singularity");
            set_sz(&mut errors, "DisplayIcon", &icon_loc);
            set_sz(&mut errors, "InstallLocation", &install_dir.to_string_lossy());
            set_sz(&mut errors, "UninstallString", &uninst_cmd);
            set_sz(&mut errors, "QuietUninstallString", &quiet_uninst_cmd);
            set_dword(&mut errors, "EstimatedSize", est_kb);
            set_dword(&mut errors, "NoModify", 1);
            set_dword(&mut errors, "NoRepair", 1);

            let _ = RegCloseKey(hkey);

            // Also register Singularity Browser in HKCU Default Programs so Windows Settings →
            // Default apps lists Singularity immediately after installation (no UAC needed).
            let write_key_sz = |errors: &mut Vec<String>, path: &str, name: Option<&str>, val: &str| {
                let Some(path) = singularity_channel::registry_key(path) else {
                    return;
                };
                let p_w = to_wide(&path);
                let mut kh = HKEY::default();
                let crc = RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(p_w.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    None,
                    &mut kh,
                    None,
                );
                if crc.0 != 0 {
                    errors.push(format!("{path}: Win32 error {}", crc.0));
                    return;
                }
                let n_w = name.map(|n| to_wide(&singularity_channel::registry_text(n)));
                let v_w = to_wide(&singularity_channel::registry_text(val));
                let bytes = core::slice::from_raw_parts(
                    v_w.as_ptr() as *const u8,
                    v_w.len().saturating_mul(2),
                );
                let src = RegSetValueExW(
                    kh,
                    n_w.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())),
                    None,
                    REG_SZ,
                    Some(bytes),
                );
                if src.0 != 0 {
                    errors.push(format!(
                        "{path}\\{}: Win32 error {}",
                        name.unwrap_or("(Default)"),
                        src.0
                    ));
                }
                let _ = RegCloseKey(kh);
            };
            let write_key_dword = |errors: &mut Vec<String>, path: &str, name: &str, val: u32| {
                let Some(path) = singularity_channel::registry_key(path) else {
                    return;
                };
                let p_w = to_wide(&path);
                let mut kh = HKEY::default();
                let crc = RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(p_w.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    None,
                    &mut kh,
                    None,
                );
                if crc.0 != 0 {
                    errors.push(format!("{path}: Win32 error {}", crc.0));
                    return;
                }
                let n_w = to_wide(name);
                let bytes = val.to_le_bytes();
                let src = RegSetValueExW(kh, PCWSTR(n_w.as_ptr()), None, REG_DWORD, Some(&bytes));
                if src.0 != 0 {
                    errors.push(format!("{path}\\{name}: Win32 error {}", src.0));
                }
                let _ = RegCloseKey(kh);
            };
            let delete_key_value = |path: &str, name: &str| {
                let Some(path) = singularity_channel::registry_key(path) else {
                    return;
                };
                let p_w = to_wide(&path);
                let mut kh = HKEY::default();
                if RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(p_w.as_ptr()),
                    None,
                    KEY_WRITE,
                    &mut kh,
                )
                .0 == 0
                {
                    let n_w = to_wide(&singularity_channel::registry_text(name));
                    let _ = RegDeleteValueW(kh, PCWSTR(n_w.as_ptr()));
                    let _ = RegCloseKey(kh);
                }
            };
            let exe_quoted = format!("\"{}\"", exe_path.display());
            let open_cmd = format!("\"{}\" -- \"%1\"", exe_path.display());
            let app_desc = "Privacy-hardened Pure Chromium browser with built-in uBlock Shield, encrypted Vault, and Mullvad VPN.";
            let cap = r"Software\Clients\StartMenuInternet\SingularityBrowser\Capabilities";
            write_key_sz(&mut errors, r"Software\RegisteredApplications", Some("SingularityBrowser"), cap);
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser", None, "Singularity Browser");
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\DefaultIcon", None, &icon_loc);
            // Bare quoted executable path (matching Chrome/Edge/Brave StartMenuInternet registration).
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\shell\open\command", None, &exe_quoted);
            write_key_dword(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\InstallInfo", "IconsVisible", 1);
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\InstallInfo", Some("ReinstallCommand"), &exe_quoted);
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\InstallInfo", Some("ShowIconsCommand"), &exe_quoted);
            write_key_sz(&mut errors, r"Software\Clients\StartMenuInternet\SingularityBrowser\InstallInfo", Some("HideIconsCommand"), &exe_quoted);
            write_key_sz(&mut errors, cap, Some("ApplicationCompany"), "Singularity Browser");
            write_key_sz(&mut errors, cap, Some("ApplicationName"), "Singularity Browser");
            write_key_sz(&mut errors, cap, Some("ApplicationDescription"), app_desc);
            write_key_sz(&mut errors, cap, Some("ApplicationIcon"), &icon_loc);
            write_key_dword(&mut errors, cap, "Hidden", 0);
            write_key_sz(&mut errors, &format!(r"{}\Startmenu", cap), Some("StartMenuInternet"), "SingularityBrowser");
            for (proto, prog_id) in [
                ("http", "SingularityHTML"),
                ("https", "SingularityHTML"),
                ("singularity", "SingularityURL"),
            ] {
                write_key_sz(&mut errors, &format!(r"{}\URLAssociations", cap), Some(proto), prog_id);
            }
            for ext in [
                ".htm", ".html", ".shtml", ".xht", ".xhtm", ".xhtml", ".mht", ".mhtm", ".mhtml",
                ".svg", ".svgz", ".webp", ".avif", ".xml",
            ] {
                write_key_sz(&mut errors, &format!(r"{}\FileAssociations", cap), Some(ext), "SingularityHTML");
                write_key_sz(&mut errors, &format!(r"Software\Classes\{}\OpenWithProgids", ext), Some("SingularityHTML"), "");
                write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\SupportedTypes", Some(ext), "");
            }
            write_key_sz(&mut errors, &format!(r"{}\FileAssociations", cap), Some(".pdf"), "SingularityPDF");
            write_key_sz(&mut errors, r"Software\Classes\.pdf\OpenWithProgids", Some("SingularityPDF"), "");
            delete_key_value(r"Software\Classes\.pdf\OpenWithProgids", "SingularityHTML");
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\SupportedTypes", Some(".pdf"), "");
            for (mime, prog_id) in [
                ("text/html", "SingularityHTML"),
                ("application/xhtml+xml", "SingularityHTML"),
                ("image/svg+xml", "SingularityHTML"),
                ("image/webp", "SingularityHTML"),
                ("image/avif", "SingularityHTML"),
                ("application/pdf", "SingularityPDF"),
            ] {
                write_key_sz(&mut errors, &format!(r"{}\MIMEAssociations", cap), Some(mime), prog_id);
            }

            for (prog_id, friendly) in [
                ("SingularityHTML", "Singularity HTML Document"),
                ("SingularityPDF", "Singularity PDF Document"),
                ("SingularityURL", "Singularity URL"),
            ] {
                let cls = format!(r"Software\Classes\{}", prog_id);
                write_key_sz(&mut errors, &cls, None, friendly);
                delete_key_value(&cls, "URL Protocol");
                write_key_sz(&mut errors, &format!(r"{}\DefaultIcon", cls), None, &icon_loc);
                write_key_sz(&mut errors, &format!(r"{}\Application", cls), Some("ApplicationCompany"), "Singularity Browser");
                write_key_sz(&mut errors, &format!(r"{}\Application", cls), Some("ApplicationName"), "Singularity Browser");
                write_key_sz(&mut errors, &format!(r"{}\Application", cls), Some("ApplicationDescription"), app_desc);
                write_key_sz(&mut errors, &format!(r"{}\Application", cls), Some("ApplicationIcon"), &icon_loc);
                write_key_sz(&mut errors, &format!(r"{}\Application", cls), Some("AppUserModelId"), "Singularity.Browser");
                write_key_sz(&mut errors, &format!(r"{}\shell\open\command", cls), None, &open_cmd);
            }
            write_key_sz(&mut errors, r"Software\Classes\singularity", None, "URL:Singularity Protocol");
            write_key_sz(&mut errors, r"Software\Classes\singularity", Some("URL Protocol"), "");
            write_key_sz(&mut errors, r"Software\Classes\singularity\DefaultIcon", None, &icon_loc);
            write_key_sz(&mut errors, r"Software\Classes\singularity\shell\open\command", None, &open_cmd);
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe", Some("FriendlyAppName"), "Singularity Browser");
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\DefaultIcon", None, &icon_loc);
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\Application", Some("ApplicationCompany"), "Singularity Browser");
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\Application", Some("ApplicationName"), "Singularity Browser");
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\Application", Some("ApplicationDescription"), app_desc);
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\Application", Some("ApplicationIcon"), &icon_loc);
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\Application", Some("AppUserModelId"), "Singularity.Browser");
            write_key_sz(&mut errors, r"Software\Classes\Applications\singularity.exe\shell\open\command", None, &open_cmd);
            let app_paths = r"Software\Microsoft\Windows\CurrentVersion\App Paths\singularity.exe";
            write_key_sz(&mut errors, app_paths, None, &exe_path.display().to_string());
            if let Some(dir) = exe_path.parent() {
                write_key_sz(&mut errors, app_paths, Some("Path"), &dir.display().to_string());
            }
            if !errors.is_empty() {
                return Err(format!(
                    "Failed registering Singularity in Windows Registry ({})",
                    errors.into_iter().take(4).collect::<Vec<_>>().join("; ")
                ));
            }
            Ok(())
        }
    }

    fn known_folder(rfid: *const windows::core::GUID) -> Option<PathBuf> {
        unsafe {
            let pwstr = SHGetKnownFolderPath(rfid, KF_FLAG_DEFAULT, None).ok()?;
            if pwstr.0.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 32_768 && *pwstr.0.add(len) != 0 {
                len += 1;
            }
            let slice = core::slice::from_raw_parts(pwstr.0, len);
            let s = String::from_utf16_lossy(slice);
            CoTaskMemFree(Some(pwstr.0 as *const _));
            if s.is_empty() {
                None
            } else {
                Some(PathBuf::from(s))
            }
        }
    }

    /// Creates real Windows `.lnk` shortcuts via COM `IShellLinkW` + `IPersistFile` (zero `WScript.Shell`).
    pub fn create_shell_shortcuts(
        install_dir: &Path,
        exe_path: &Path,
        ico_path: &Path,
        desktop: bool,
        start_menu: bool,
    ) {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let need_uninit = hr.is_ok();

            let write_lnk = |lnk_path: &Path| {
                if super::reject_symlink_or_reparse(lnk_path).is_err() {
                    return;
                }
                let Ok(link) =
                    CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER)
                else {
                    return;
                };
                let exe_w = path_to_wide(exe_path);
                let dir_w = path_to_wide(install_dir);
                let ico_w = path_to_wide(ico_path);
                let desc_w = to_wide(&format!(
                    "{} — Privacy & High Performance",
                    singularity_channel::BROWSER_NAME
                ));

                let _ = link.SetPath(PCWSTR(exe_w.as_ptr()));
                let _ = link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()));
                let _ = link.SetIconLocation(PCWSTR(ico_w.as_ptr()), 0);
                let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));

                if let Ok(persist) = link.cast::<IPersistFile>() {
                    let lnk_w = path_to_wide(lnk_path);
                    let _ = persist.Save(PCWSTR(lnk_w.as_ptr()), true);
                }
            };

            if desktop {
                if let Some(desk) = known_folder(&FOLDERID_Desktop) {
                    write_lnk(&desk.join(singularity_channel::SHORTCUT_FILE_NAME));
                }
            }
            if start_menu {
                if let Some(progs) = known_folder(&FOLDERID_Programs) {
                    write_lnk(&progs.join(singularity_channel::SHORTCUT_FILE_NAME));
                }
            }

            if need_uninit {
                CoUninitialize();
            }
        }
    }

    pub fn launch_exe_detached(exe_path: &Path, work_dir: &Path) {
        if super::reject_symlink_or_reparse(exe_path).is_err()
            || super::reject_symlink_or_reparse(work_dir).is_err()
        {
            return;
        }
        if !std::fs::symlink_metadata(exe_path).is_ok_and(|m| m.is_file()) {
            return;
        }
        let app = path_to_wide(exe_path);
        let dir = path_to_wide(work_dir);
        // Pass explicit quoted argv[0] in a mutable UTF-16 buffer alongside lpApplicationName
        let mut cmd_line = Vec::with_capacity(app.len() + 2);
        cmd_line.push(b'"' as u16);
        if app.len() > 1 {
            cmd_line.extend_from_slice(&app[..app.len() - 1]);
        }
        cmd_line.push(b'"' as u16);
        cmd_line.push(0);

        let si = STARTUPINFOW {
            cb: core::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: SW_SHOWNORMAL.0 as u16,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        unsafe {
            if CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd_line.as_mut_ptr())),
                None,
                None,
                false,
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_DEFAULT_ERROR_MODE,
                None,
                PCWSTR(dir.as_ptr()),
                &si,
                &mut pi,
            )
            .is_ok()
            {
                let _ = CloseHandle(pi.hThread);
                let _ = CloseHandle(pi.hProcess);
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod win32_gui {
    use super::win32_ops::{launch_exe_detached, to_wide};
    use super::{
        default_install_dir, detect_payload_size_bytes, perform_installation,
        roaming_singularity_dir, InstallOptions, InstallPhase, SharedProgress, APP_VERSION,
        EMBEDDED_LOGO_128_RGBA,
    };
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND,
    };
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC,
        DeleteObject, DrawTextW, EndPaint, InvalidateRect, SelectObject, SetBkMode, SetTextColor,
        UpdateWindow, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS,
        DEFAULT_CHARSET, DIB_RGB_COLORS, DT_CALCRECT, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX,
        DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FW_BOLD, FW_MEDIUM, FW_NORMAL,
        FW_SEMIBOLD, HFONT, OUT_DEFAULT_PRECIS, PAINTSTRUCT, SRCCOPY, TRANSPARENT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE,
        VK_RETURN,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetMessageW, GetSystemMetrics, GetWindowLongPtrW, IsWindow, KillTimer, LoadCursorW,
        LoadIconW, PostMessageW, PostQuitMessage, RegisterClassExW, SetCursor, SetTimer,
        SetWindowLongPtrW, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA,
        HTCAPTION, HTCLIENT, IDC_ARROW, IDC_HAND, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_MINIMIZE,
        SW_SHOW, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN,
        WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCHITTEST, WM_PAINT, WM_SETCURSOR,
        WM_TIMER, WNDCLASSEXW, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU,
    };

    const WM_MOUSELEAVE: u32 = 0x02A3;
    const WM_APP_PROGRESS: u32 = WM_APP + 1;
    const TIMER_ANIM: usize = 1;

    const LOGICAL_W: f32 = 660.0;
    const LOGICAL_H: f32 = 500.0;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HitZone {
        None,
        CloseDot,
        MinDot,
        BrowseBtn,
        ChkDesktop,
        ChkStartMenu,
        ChkRoaming,
        ChkLaunch,
        CancelBtn,
        PrimaryBtn,
    }

    #[derive(Clone, Copy, Default)]
    struct RectF {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
    }

    impl RectF {
        fn contains(&self, x: f32, y: f32) -> bool {
            x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
        }
        fn to_win_rect(self) -> RECT {
            RECT {
                left: self.x0.round() as i32,
                top: self.y0.round() as i32,
                right: self.x1.round() as i32,
                bottom: self.y1.round() as i32,
            }
        }
    }

    struct Layout {
        scale: f32,
        close_dot: (f32, f32, f32),
        min_dot: (f32, f32, f32),
        dis_dot: (f32, f32, f32),
        titlebar_h: f32,
        logo_rect: RectF,
        card_rect: RectF,
        dir_box: RectF,
        browse_btn: RectF,
        roaming_box: RectF,
        chk_rects: [RectF; 4],
        chk_boxes: [RectF; 4],
        prog_bar: RectF,
        cancel_btn: RectF,
        primary_btn: RectF,
    }

    impl Layout {
        fn compute(w: f32, h: f32, s: f32) -> Self {
            let titlebar_h = 40.0 * s;
            let dot_y = titlebar_h * 0.5;
            let dot_r = 6.2 * s;
            let close_dot = (22.0 * s, dot_y, dot_r);
            let min_dot = (42.0 * s, dot_y, dot_r);
            let dis_dot = (62.0 * s, dot_y, dot_r);

            let pad_x = 30.0 * s;
            let logo_size = 68.0 * s;
            let hero_top = titlebar_h + 20.0 * s;
            let logo_rect = RectF {
                x0: pad_x,
                y0: hero_top,
                x1: pad_x + logo_size,
                y1: hero_top + logo_size,
            };

            let card_top = hero_top + logo_size + 18.0 * s;
            let footer_h = 62.0 * s;
            let card_bot = h - footer_h;
            let card_rect = RectF {
                x0: pad_x,
                y0: card_top,
                x1: w - pad_x,
                y1: card_bot,
            };

            let cx0 = card_rect.x0 + 18.0 * s;
            let cx1 = card_rect.x1 - 18.0 * s;

            let browse_w = 96.0 * s;
            let dir_y0 = card_top + 36.0 * s;
            let dir_y1 = dir_y0 + 34.0 * s;
            let dir_box = RectF {
                x0: cx0,
                y0: dir_y0,
                x1: cx1 - browse_w - 8.0 * s,
                y1: dir_y1,
            };
            let browse_btn = RectF {
                x0: cx1 - browse_w,
                y0: dir_y0,
                x1: cx1,
                y1: dir_y1,
            };

            let roam_y0 = dir_y1 + 12.0 * s;
            let roam_y1 = roam_y0 + 32.0 * s;
            let roaming_box = RectF {
                x0: cx0,
                y0: roam_y0,
                x1: cx1,
                y1: roam_y1,
            };

            let chk_top1 = roam_y1 + 15.0 * s;
            let chk_top2 = chk_top1 + 28.0 * s;
            let mid_x = (cx0 + cx1) * 0.5 + 8.0 * s;
            let box_sz = 16.0 * s;

            let chk_rects = [
                RectF {
                    x0: cx0,
                    y0: chk_top1,
                    x1: mid_x - 8.0 * s,
                    y1: chk_top1 + 22.0 * s,
                },
                RectF {
                    x0: mid_x,
                    y0: chk_top1,
                    x1: cx1,
                    y1: chk_top1 + 22.0 * s,
                },
                RectF {
                    x0: cx0,
                    y0: chk_top2,
                    x1: mid_x - 8.0 * s,
                    y1: chk_top2 + 22.0 * s,
                },
                RectF {
                    x0: mid_x,
                    y0: chk_top2,
                    x1: cx1,
                    y1: chk_top2 + 22.0 * s,
                },
            ];
            let mut chk_boxes = [RectF::default(); 4];
            for i in 0..4 {
                let cy = (chk_rects[i].y0 + chk_rects[i].y1) * 0.5;
                chk_boxes[i] = RectF {
                    x0: chk_rects[i].x0,
                    y0: cy - box_sz * 0.5,
                    x1: chk_rects[i].x0 + box_sz,
                    y1: cy + box_sz * 0.5,
                };
            }

            let prog_y0 = chk_top2 + 38.0 * s;
            let prog_bar = RectF {
                x0: cx0,
                y0: prog_y0 + 20.0 * s,
                x1: cx1,
                y1: prog_y0 + 29.0 * s,
            };

            let btn_h = 36.0 * s;
            let btn_y0 = h - footer_h + (footer_h - btn_h) * 0.5 - 2.0 * s;
            let btn_y1 = btn_y0 + btn_h;
            let prim_w = 205.0 * s;
            let canc_w = 94.0 * s;

            let primary_btn = RectF {
                x0: w - pad_x - prim_w,
                y0: btn_y0,
                x1: w - pad_x,
                y1: btn_y1,
            };
            let cancel_btn = RectF {
                x0: primary_btn.x0 - 10.0 * s - canc_w,
                y0: btn_y0,
                x1: primary_btn.x0 - 10.0 * s,
                y1: btn_y1,
            };

            Self {
                scale: s,
                close_dot,
                min_dot,
                dis_dot,
                titlebar_h,
                logo_rect,
                card_rect,
                dir_box,
                browse_btn,
                roaming_box,
                chk_rects,
                chk_boxes,
                prog_bar,
                cancel_btn,
                primary_btn,
            }
        }

        fn hit_test(&self, x: f32, y: f32, phase: InstallPhase) -> HitZone {
            let pad = 3.0 * self.scale;
            let in_circle = |(cx, cy, r): (f32, f32, f32)| -> bool {
                let dx = x - cx;
                let dy = y - cy;
                let hit_r = r + pad;
                dx * dx + dy * dy <= hit_r * hit_r
            };
            if in_circle(self.close_dot) && phase != InstallPhase::Running {
                return HitZone::CloseDot;
            }
            if in_circle(self.min_dot) {
                return HitZone::MinDot;
            }
            if phase == InstallPhase::Idle || phase == InstallPhase::Error {
                if self.browse_btn.contains(x, y) || self.dir_box.contains(x, y) {
                    return HitZone::BrowseBtn;
                }
                if self.chk_rects[0].contains(x, y) {
                    return HitZone::ChkDesktop;
                }
                if self.chk_rects[1].contains(x, y) {
                    return HitZone::ChkStartMenu;
                }
                if self.chk_rects[2].contains(x, y) {
                    return HitZone::ChkRoaming;
                }
                if self.cancel_btn.contains(x, y) {
                    return HitZone::CancelBtn;
                }
            }
            if phase != InstallPhase::Running && self.chk_rects[3].contains(x, y) {
                return HitZone::ChkLaunch;
            }
            if phase != InstallPhase::Running && self.primary_btn.contains(x, y) {
                return HitZone::PrimaryBtn;
            }
            HitZone::None
        }
    }

    struct AppState {
        install_dir: String,
        roaming_dir: String,
        chk_desktop: bool,
        chk_start_menu: bool,
        chk_roaming: bool,
        chk_launch: bool,
        hover: HitZone,
        pressed: HitZone,
        tracking_mouse: bool,
        visual_pct: f32,
        progress: Arc<Mutex<SharedProgress>>,
        window_alive: Arc<AtomicBool>,
    }

    struct ComGuard(bool);

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    #[inline]
    fn lparam_xy(lparam: LPARAM) -> (i32, i32) {
        (
            (lparam.0 & 0xFFFF) as i16 as i32,
            ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
        )
    }

    pub fn run_native_installer(initial_install_dir: Option<String>) -> Result<(), String> {
        let initial_dir = match initial_install_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(dir) => dir,
            None => default_install_dir()?.to_string_lossy().into_owned(),
        };
        let initial_roaming = roaming_singularity_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| format!("%APPDATA%\\{}", singularity_channel::PROFILE_DIR_NAME));

        unsafe {
            let _com_guard = ComGuard(CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok());
            let hinst = GetModuleHandleW(PCWSTR::null())
                .map_err(|e| format!("GetModuleHandleW: {e}"))?;

            let class_name = to_wide("SingularityNativeSetupWndClass");
            // MAKEINTRESOURCEW(1): Win32 integer resource ID, not a dangling pointer.
            #[allow(clippy::manual_dangling_ptr)]
            let app_icon = LoadIconW(Some(hinst.into()), PCWSTR(1usize as *const u16)).ok();
            let arrow_cur = LoadCursorW(None, IDC_ARROW).ok();

            let wc = WNDCLASSEXW {
                cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst.into(),
                hIcon: app_icon.unwrap_or_default(),
                hIconSm: app_icon.unwrap_or_default(),
                hCursor: arrow_cur.unwrap_or_default(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            RegisterClassExW(&wc);

            let screen_w = GetSystemMetrics(SM_CXSCREEN);
            let screen_h = GetSystemMetrics(SM_CYSCREEN);

            // Initial size at 96 DPI, resized cleanly once GetDpiForWindow is queried
            let init_w = LOGICAL_W as i32;
            let init_h = LOGICAL_H as i32;
            let init_x = ((screen_w - init_w) / 2).max(0);
            let init_y = ((screen_h - init_h) / 2).max(0);

            let state = Box::new(std::cell::RefCell::new(AppState {
                install_dir: initial_dir,
                roaming_dir: initial_roaming,
                chk_desktop: true,
                chk_start_menu: true,
                chk_roaming: true,
                chk_launch: true,
                hover: HitZone::None,
                pressed: HitZone::None,
                tracking_mouse: false,
                visual_pct: 0.0,
                progress: Arc::new(Mutex::new(SharedProgress {
                    phase: InstallPhase::Idle,
                    target_pct: 0.0,
                    step_label: "Ready to install Singularity on this computer.".into(),
                    installed_exe: String::new(),
                    error_msg: String::new(),
                })),
                window_alive: Arc::new(AtomicBool::new(true)),
            }));
            let state_ptr = Box::into_raw(state);

            let title = to_wide(&format!("{} Setup", singularity_channel::BROWSER_NAME));
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
                init_x,
                init_y,
                init_w,
                init_h,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .map_err(|e| {
                let _ = Box::from_raw(state_ptr);
                format!("CreateWindowExW: {e}")
            })?;

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

            // Scale window cleanly to monitor DPI
            let dpi = GetDpiForWindow(hwnd);
            let scale = if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 };
            if (scale - 1.0).abs() > 0.01 {
                let sw = (LOGICAL_W * scale).round() as i32;
                let sh = (LOGICAL_H * scale).round() as i32;
                let sx = ((screen_w - sw) / 2).max(0);
                let sy = ((screen_h - sh) / 2).max(0);
                let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowPos(
                    hwnd,
                    None,
                    sx,
                    sy,
                    sw,
                    sh,
                    windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER
                        | windows::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE,
                );
            }

            // Enable Windows 11 hardware rounded corners + dark window frame
            let dark: i32 = 1;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark as *const _ as *const _,
                4,
            );
            let corner = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &corner as *const _ as *const _,
                4,
            );

            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);

            // Exit cleanly on both WM_QUIT (0) and Win32 error (-1)
            let mut msg = MSG::default();
            loop {
                let ret = GetMessageW(&mut msg, None, 0, 0).0;
                if ret <= 0 {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            // Ensure GWLP_USERDATA is cleared before reclaiming heap state
            if IsWindow(Some(hwnd)).as_bool() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            let _ = Box::from_raw(state_ptr);
            Ok(())
        }
    }

    fn dpi_scale(hwnd: HWND) -> f32 {
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi > 0 {
            dpi as f32 / 96.0
        } else {
            1.0
        }
    }

    fn pick_folder_dialog(hwnd: HWND, current: &str) -> Option<PathBuf> {
        unsafe {
            let dlg: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let opts = dlg.GetOptions().ok()?;
            dlg.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR)
                .ok()?;
            let title = to_wide("Choose Singularity installation folder");
            let _ = dlg.SetTitle(PCWSTR(title.as_ptr()));

            // Pre-select the existing current directory (or its closest existing ancestor)
            let mut seed = PathBuf::from(current.trim());
            while !seed.as_os_str().is_empty() && !seed.exists() {
                if !seed.pop() {
                    break;
                }
            }
            if seed.is_dir() {
                let wide_dir = to_wide(&seed.to_string_lossy());
                if let Ok(folder_item) =
                    SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(wide_dir.as_ptr()), None)
                {
                    let _ = dlg.SetFolder(&folder_item);
                }
            }

            if dlg.Show(Some(hwnd)).is_err() {
                return None;
            }
            let item = dlg.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            if pwstr.0.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 32_768 && *pwstr.0.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(pwstr.0, len));
            CoTaskMemFree(Some(pwstr.0 as *const _));
            if s.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(s))
            }
        }
    }

    fn finish_and_close(hwnd: HWND, cell: &std::cell::RefCell<AppState>) {
        let Some((chk_launch, exe)) = cell.try_borrow().ok().map(|st| {
            let exe = st
                .progress
                .lock()
                .map(|g| g.installed_exe.clone())
                .unwrap_or_default();
            (st.chk_launch, exe)
        }) else {
            return;
        };
        if chk_launch && !exe.is_empty() {
            let p = Path::new(&exe);
            let wd = p.parent().unwrap_or_else(|| Path::new("."));
            launch_exe_detached(p, wd);
        }
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
    }

    fn start_async_install(hwnd: HWND, cell: &std::cell::RefCell<AppState>) {
        let (opts, prog_bg, alive_bg) = {
            let Ok(mut st) = cell.try_borrow_mut() else {
                return;
            };
            {
                let mut g = st.progress.lock().unwrap_or_else(|e| e.into_inner());
                if g.phase == InstallPhase::Running {
                    return;
                }
                g.phase = InstallPhase::Running;
                g.target_pct = 8.0;
                g.step_label = "Starting installation...".into();
                g.error_msg.clear();
            }
            st.visual_pct = 4.0;
            let opts = InstallOptions {
                install_dir: st.install_dir.clone(),
                desktop_shortcut: st.chk_desktop,
                start_menu_shortcut: st.chk_start_menu,
                init_roaming_vault: st.chk_roaming,
                launch_after_install: false,
            };
            let prog_bg = Arc::clone(&st.progress);
            let alive_bg = Arc::clone(&st.window_alive);
            (opts, prog_bg, alive_bg)
        };

        unsafe {
            let _ = SetTimer(Some(hwnd), TIMER_ANIM, 16, None);
            let _ = InvalidateRect(Some(hwnd), None, false);
        }

        let hwnd_raw = hwnd.0 as isize;
        std::thread::spawn(move || {
            let notify = || unsafe {
                if !alive_bg.load(Ordering::Acquire) {
                    return;
                }
                let h = HWND(hwnd_raw as *mut _);
                if IsWindow(Some(h)).as_bool() {
                    let _ = PostMessageW(Some(h), WM_APP_PROGRESS, WPARAM(0), LPARAM(0));
                }
            };
            let _ = perform_installation(&opts, &prog_bg, notify);
        });
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const std::cell::RefCell<AppState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;

        match msg {
            WM_ERASEBKGND => LRESULT(1),

            WM_NCHITTEST => {
                let (screen_x, screen_y) = lparam_xy(lparam);
                let mut pt = POINT {
                    x: screen_x,
                    y: screen_y,
                };
                let _ = windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let s = dpi_scale(hwnd);
                let lay = Layout::compute(rc.right as f32, rc.bottom as f32, s);
                let phase = cell
                    .try_borrow()
                    .ok()
                    .and_then(|st| st.progress.lock().ok().map(|g| g.phase))
                    .unwrap_or(InstallPhase::Idle);

                if pt.y >= 0
                    && (pt.y as f32) < lay.titlebar_h
                    && lay.hit_test(pt.x as f32, pt.y as f32, phase) == HitZone::None
                {
                    return LRESULT(HTCAPTION as isize);
                }
                LRESULT(HTCLIENT as isize)
            }

            WM_SETCURSOR => {
                let hover = cell
                    .try_borrow()
                    .map(|st| st.hover)
                    .unwrap_or(HitZone::None);
                let cur_id = if hover != HitZone::None {
                    IDC_HAND
                } else {
                    IDC_ARROW
                };
                if let Ok(c) = LoadCursorW(None, cur_id) {
                    SetCursor(Some(c));
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }

            WM_MOUSEMOVE => {
                let need_track = cell
                    .try_borrow()
                    .map(|st| !st.tracking_mouse)
                    .unwrap_or(false);
                if need_track {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: core::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    if TrackMouseEvent(&mut tme).is_ok() {
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.tracking_mouse = true;
                        }
                    }
                }
                let (mxi, myi) = lparam_xy(lparam);
                let mx = mxi as f32;
                let my = myi as f32;
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let lay = Layout::compute(rc.right as f32, rc.bottom as f32, dpi_scale(hwnd));
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    let phase = st
                        .progress
                        .lock()
                        .map(|g| g.phase)
                        .unwrap_or(InstallPhase::Idle);
                    let new_hover = lay.hit_test(mx, my, phase);
                    if new_hover != st.hover {
                        st.hover = new_hover;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if changed {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }

            WM_MOUSELEAVE => {
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    st.tracking_mouse = false;
                    if st.hover != HitZone::None {
                        st.hover = HitZone::None;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if changed {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }

            WM_LBUTTONDOWN => {
                let (mxi, myi) = lparam_xy(lparam);
                let mx = mxi as f32;
                let my = myi as f32;
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let lay = Layout::compute(rc.right as f32, rc.bottom as f32, dpi_scale(hwnd));
                let pressed_any = if let Ok(mut st) = cell.try_borrow_mut() {
                    let phase = st
                        .progress
                        .lock()
                        .map(|g| g.phase)
                        .unwrap_or(InstallPhase::Idle);
                    st.pressed = lay.hit_test(mx, my, phase);
                    st.pressed != HitZone::None
                } else {
                    false
                };
                if pressed_any {
                    SetCapture(hwnd);
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }

            WM_LBUTTONUP => {
                let _ = ReleaseCapture();
                let (mxi, myi) = lparam_xy(lparam);
                let mx = mxi as f32;
                let my = myi as f32;
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let lay = Layout::compute(rc.right as f32, rc.bottom as f32, dpi_scale(hwnd));

                let Some((phase, clicked, cur_dir)) = cell.try_borrow_mut().ok().map(|mut st| {
                    let phase = st
                        .progress
                        .lock()
                        .map(|g| g.phase)
                        .unwrap_or(InstallPhase::Idle);
                    let released_on = lay.hit_test(mx, my, phase);
                    let clicked = if st.pressed != HitZone::None && st.pressed == released_on {
                        released_on
                    } else {
                        HitZone::None
                    };
                    st.pressed = HitZone::None;
                    (phase, clicked, st.install_dir.clone())
                }) else {
                    return LRESULT(0);
                };

                match clicked {
                    HitZone::CloseDot | HitZone::CancelBtn => {
                        if phase != InstallPhase::Running {
                            let _ = DestroyWindow(hwnd);
                            return LRESULT(0);
                        }
                    }
                    HitZone::MinDot => {
                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                    }
                    HitZone::BrowseBtn => {
                        if let Some(chosen) = pick_folder_dialog(hwnd, &cur_dir) {
                            let final_dir = if chosen
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|s| s.eq_ignore_ascii_case(singularity_channel::INSTALL_DIR_NAME))
                            {
                                chosen
                            } else {
                                chosen.join(singularity_channel::INSTALL_DIR_NAME)
                            };
                            if let Ok(mut st) = cell.try_borrow_mut() {
                                st.install_dir = final_dir.to_string_lossy().into_owned();
                                let mut g = st.progress.lock().unwrap_or_else(|e| e.into_inner());
                                if g.phase == InstallPhase::Error {
                                    g.phase = InstallPhase::Idle;
                                    g.error_msg.clear();
                                    g.step_label =
                                        "Ready to install Singularity on this computer.".into();
                                }
                            }
                        }
                    }
                    HitZone::ChkDesktop => {
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.chk_desktop = !st.chk_desktop;
                        }
                    }
                    HitZone::ChkStartMenu => {
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.chk_start_menu = !st.chk_start_menu;
                        }
                    }
                    HitZone::ChkRoaming => {
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.chk_roaming = !st.chk_roaming;
                        }
                    }
                    HitZone::ChkLaunch => {
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.chk_launch = !st.chk_launch;
                        }
                    }
                    HitZone::PrimaryBtn => {
                        if phase == InstallPhase::Done {
                            finish_and_close(hwnd, cell);
                            return LRESULT(0);
                        } else if phase == InstallPhase::Idle || phase == InstallPhase::Error {
                            start_async_install(hwnd, cell);
                        }
                    }
                    HitZone::None => {}
                }
                let _ = InvalidateRect(Some(hwnd), None, false);
                LRESULT(0)
            }

            WM_KEYDOWN => {
                let vk = wparam.0 as u16;
                let phase = cell
                    .try_borrow()
                    .ok()
                    .and_then(|st| st.progress.lock().ok().map(|g| g.phase))
                    .unwrap_or(InstallPhase::Idle);
                if vk == VK_ESCAPE.0 && phase != InstallPhase::Running {
                    let _ = DestroyWindow(hwnd);
                    return LRESULT(0);
                }
                if vk == VK_RETURN.0 {
                    if phase == InstallPhase::Done {
                        finish_and_close(hwnd, cell);
                        return LRESULT(0);
                    } else if phase == InstallPhase::Idle || phase == InstallPhase::Error {
                        start_async_install(hwnd, cell);
                        return LRESULT(0);
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }

            WM_APP_PROGRESS => {
                let _ = InvalidateRect(Some(hwnd), None, false);
                LRESULT(0)
            }

            WM_CLOSE => {
                let phase = cell
                    .try_borrow()
                    .ok()
                    .and_then(|st| st.progress.lock().ok().map(|g| g.phase))
                    .unwrap_or(InstallPhase::Idle);
                if phase != InstallPhase::Running {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }

            WM_TIMER => {
                if wparam.0 == TIMER_ANIM {
                    let mut kill = false;
                    let mut redraw = false;
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        let (phase, target) = {
                            let g = st.progress.lock().unwrap_or_else(|e| e.into_inner());
                            (g.phase, g.target_pct)
                        };
                        let diff = target - st.visual_pct;
                        if diff.abs() > 0.25 {
                            st.visual_pct += diff * 0.24 + diff.signum() * 0.35;
                            if (diff > 0.0 && st.visual_pct > target)
                                || (diff < 0.0 && st.visual_pct < target)
                            {
                                st.visual_pct = target;
                            }
                            redraw = true;
                        } else {
                            st.visual_pct = target;
                            if phase != InstallPhase::Running {
                                kill = true;
                                redraw = true;
                            }
                        }
                    }
                    if kill {
                        let _ = KillTimer(Some(hwnd), TIMER_ANIM);
                    }
                    if redraw {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                LRESULT(0)
            }

            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_window(hwnd, &st);
                } else {
                    let mut ps = PAINTSTRUCT::default();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                LRESULT(0)
            }

            WM_DESTROY => {
                if let Ok(st) = cell.try_borrow() {
                    st.window_alive.store(false, Ordering::SeqCst);
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = KillTimer(Some(hwnd), TIMER_ANIM);
                PostQuitMessage(0);
                LRESULT(0)
            }

            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    // -------------------------------------------------------------------------
    // 60 FPS Anti-Aliased SDF Pixel Compositor + ClearType GDI Typography
    // -------------------------------------------------------------------------

    #[inline]
    fn pack_bgra(r: u8, g: u8, b: u8) -> u32 {
        0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    }

    #[inline]
    fn blend_pixel(dst: u32, r: u8, g: u8, b: u8, alpha: f32) -> u32 {
        let a = alpha.clamp(0.0, 1.0);
        if a <= 0.001 {
            return dst;
        }
        if a >= 0.999 {
            return pack_bgra(r, g, b);
        }
        let dr = ((dst >> 16) & 0xFF) as f32;
        let dg = ((dst >> 8) & 0xFF) as f32;
        let db = (dst & 0xFF) as f32;
        let inv = 1.0 - a;
        let or = (r as f32 * a + dr * inv).round() as u8;
        let og = (g as f32 * a + dg * inv).round() as u8;
        let ob = (b as f32 * a + db * inv).round() as u8;
        pack_bgra(or, og, ob)
    }

    #[inline]
    fn sdf_rounded_rect(px: f32, py: f32, r: RectF, rad: f32) -> f32 {
        let cx = (r.x0 + r.x1) * 0.5;
        let cy = (r.y0 + r.y1) * 0.5;
        let hx = (r.x1 - r.x0) * 0.5 - rad;
        let hy = (r.y1 - r.y0) * 0.5 - rad;
        let qx = (px - cx).abs() - hx;
        let qy = (py - cy).abs() - hy;
        let out_x = qx.max(0.0);
        let out_y = qy.max(0.0);
        (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - rad
    }

    #[inline]
    fn clamp_span(start: f32, end: f32, limit: usize) -> (usize, usize) {
        if limit == 0 || !start.is_finite() || !end.is_finite() {
            return (0, 0);
        }
        let max_f = limit as f32;
        let s = start.floor().clamp(0.0, max_f) as usize;
        let e = end.ceil().clamp(0.0, max_f) as usize;
        (s.min(e), e)
    }

    fn draw_rounded_box(
        buf: &mut [u32],
        bw: usize,
        bh: usize,
        rect: RectF,
        rad: f32,
        fill: (u8, u8, u8, f32),
        border: Option<(u8, u8, u8, f32)>,
    ) {
        if buf.len() < bw.saturating_mul(bh) {
            return;
        }
        let (x0, x1) = clamp_span(rect.x0 - 2.0, rect.x1 + 2.0, bw);
        let (y0, y1) = clamp_span(rect.y0 - 2.0, rect.y1 + 2.0, bh);

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let row = y * bw;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let d = sdf_rounded_rect(px, py, rect, rad);
                if d < 0.75 {
                    let cov = (0.5 - d).clamp(0.0, 1.0);
                    let mut p = buf[row + x];
                    if fill.3 > 0.0 {
                        p = blend_pixel(p, fill.0, fill.1, fill.2, fill.3 * cov);
                    }
                    if let Some((br, bg, bb, ba)) = border {
                        // 1px crisp inner-centered stroke
                        let bd = (d + 0.5).abs();
                        if bd < 0.95 {
                            let bcov = (0.95 - bd).clamp(0.0, 1.0) * cov;
                            p = blend_pixel(p, br, bg, bb, ba * bcov);
                        }
                    }
                    buf[row + x] = p;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_gradient_button(
        buf: &mut [u32],
        bw: usize,
        bh: usize,
        rect: RectF,
        rad: f32,
        top_rgb: (u8, u8, u8),
        bot_rgb: (u8, u8, u8),
        alpha: f32,
    ) {
        if buf.len() < bw.saturating_mul(bh) {
            return;
        }
        let (x0, x1) = clamp_span(rect.x0 - 2.0, rect.x1 + 2.0, bw);
        let (y0, y1) = clamp_span(rect.y0 - 2.0, rect.y1 + 2.0, bh);
        let h_span = (rect.y1 - rect.y0).max(1.0);

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let t = ((py - rect.y0) / h_span).clamp(0.0, 1.0);
            let cr = (top_rgb.0 as f32 * (1.0 - t) + bot_rgb.0 as f32 * t).round() as u8;
            let cg = (top_rgb.1 as f32 * (1.0 - t) + bot_rgb.1 as f32 * t).round() as u8;
            let cb = (top_rgb.2 as f32 * (1.0 - t) + bot_rgb.2 as f32 * t).round() as u8;
            let row = y * bw;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let d = sdf_rounded_rect(px, py, rect, rad);
                if d < 0.75 {
                    let cov = (0.5 - d).clamp(0.0, 1.0);
                    buf[row + x] = blend_pixel(buf[row + x], cr, cg, cb, alpha * cov);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_circle(
        buf: &mut [u32],
        bw: usize,
        bh: usize,
        cx: f32,
        cy: f32,
        r: f32,
        rgb: (u8, u8, u8),
        alpha: f32,
    ) {
        if buf.len() < bw.saturating_mul(bh) {
            return;
        }
        let (x0, x1) = clamp_span(cx - r - 2.0, cx + r + 2.0, bw);
        let (y0, y1) = clamp_span(cy - r - 2.0, cy + r + 2.0, bh);

        for y in y0..y1 {
            let dy = y as f32 + 0.5 - cy;
            let row = y * bw;
            for x in x0..x1 {
                let dx = x as f32 + 0.5 - cx;
                let dist = (dx * dx + dy * dy).sqrt() - r;
                if dist < 0.75 {
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    buf[row + x] = blend_pixel(buf[row + x], rgb.0, rgb.1, rgb.2, alpha * cov);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_segment_aa(
        buf: &mut [u32],
        bw: usize,
        bh: usize,
        ax: f32,
        ay: f32,
        bx: f32,
        by: f32,
        thickness: f32,
        rgb: (u8, u8, u8),
    ) {
        if buf.len() < bw.saturating_mul(bh) {
            return;
        }
        let pad = thickness + 2.0;
        let (x0, x1) = clamp_span(ax.min(bx) - pad, ax.max(bx) + pad, bw);
        let (y0, y1) = clamp_span(ay.min(by) - pad, ay.max(by) + pad, bh);
        let vx = bx - ax;
        let vy = by - ay;
        let len2 = (vx * vx + vy * vy).max(0.0001);
        let half_t = thickness * 0.5;

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let row = y * bw;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let t = (((px - ax) * vx + (py - ay) * vy) / len2).clamp(0.0, 1.0);
                let dx = px - (ax + t * vx);
                let dy = py - (ay + t * vy);
                let d = (dx * dx + dy * dy).sqrt() - half_t;
                if d < 0.75 {
                    let cov = (0.5 - d).clamp(0.0, 1.0);
                    buf[row + x] = blend_pixel(buf[row + x], rgb.0, rgb.1, rgb.2, cov);
                }
            }
        }
    }

    fn blit_logo_bilinear(buf: &mut [u32], bw: usize, bh: usize, dst: RectF) {
        if buf.len() < bw.saturating_mul(bh) || EMBEDDED_LOGO_128_RGBA.len() < 128 * 128 * 4 {
            return;
        }
        let (x0, x1) = clamp_span(dst.x0, dst.x1, bw);
        let (y0, y1) = clamp_span(dst.y0, dst.y1, bh);
        let dw = (dst.x1 - dst.x0).max(1.0);
        let dh = (dst.y1 - dst.y0).max(1.0);

        for y in y0..y1 {
            let v = ((y as f32 + 0.5 - dst.y0) / dh * 127.0).clamp(0.0, 127.0);
            let v0 = v.floor() as usize;
            let v1 = (v0 + 1).min(127);
            let fv = v - v0 as f32;
            let row = y * bw;

            for x in x0..x1 {
                let u = ((x as f32 + 0.5 - dst.x0) / dw * 127.0).clamp(0.0, 127.0);
                let u0 = u.floor() as usize;
                let u1 = (u0 + 1).min(127);
                let fu = u - u0 as f32;

                let sample = |sx: usize, sy: usize| -> (f32, f32, f32, f32) {
                    let idx = (sy * 128 + sx) * 4;
                    (
                        EMBEDDED_LOGO_128_RGBA[idx] as f32,
                        EMBEDDED_LOGO_128_RGBA[idx + 1] as f32,
                        EMBEDDED_LOGO_128_RGBA[idx + 2] as f32,
                        EMBEDDED_LOGO_128_RGBA[idx + 3] as f32 / 255.0,
                    )
                };
                let c00 = sample(u0, v0);
                let c10 = sample(u1, v0);
                let c01 = sample(u0, v1);
                let c11 = sample(u1, v1);

                let w00 = (1.0 - fu) * (1.0 - fv);
                let w10 = fu * (1.0 - fv);
                let w01 = (1.0 - fu) * fv;
                let w11 = fu * fv;

                let r = (c00.0 * w00 + c10.0 * w10 + c01.0 * w01 + c11.0 * w11).round() as u8;
                let g = (c00.1 * w00 + c10.1 * w10 + c01.1 * w01 + c11.1 * w11).round() as u8;
                let b = (c00.2 * w00 + c10.2 * w10 + c01.2 * w01 + c11.2 * w11).round() as u8;
                let a = c00.3 * w00 + c10.3 * w10 + c01.3 * w01 + c11.3 * w11;

                buf[row + x] = blend_pixel(buf[row + x], r, g, b, a);
            }
        }
    }

    unsafe fn make_font(px_height: f32, weight: i32, mono: bool) -> HFONT {
        let face = if mono {
            to_wide("Consolas")
        } else {
            to_wide("Segoe UI")
        };
        CreateFontW(
            -(px_height.round() as i32),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            0,
            PCWSTR(face.as_ptr()),
        )
    }

    #[inline]
    fn rgb_colorref(r: u8, g: u8, b: u8) -> COLORREF {
        COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
    }

    unsafe fn draw_str(
        hdc: windows::Win32::Graphics::Gdi::HDC,
        font: HFONT,
        color: COLORREF,
        text: &str,
        rect: RectF,
        flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
    ) {
        let old = SelectObject(hdc, font.into());
        let _ = SetTextColor(hdc, color);
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        let mut rc = rect.to_win_rect();
        let _ = DrawTextW(hdc, &mut wide, &mut rc, flags | DT_NOPREFIX);
        let _ = SelectObject(hdc, old);
    }

    unsafe fn paint_window(hwnd: HWND, st: &AppState) {
        let mut ps = PAINTSTRUCT::default();
        let paint_dc = BeginPaint(hwnd, &mut ps);

        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let bw = rc.right.max(1) as usize;
        let bh = rc.bottom.max(1) as usize;
        let wf = bw as f32;
        let hf = bh as f32;
        let s = dpi_scale(hwnd);
        let lay = Layout::compute(wf, hf, s);

        let (phase, step_label, err_msg) = {
            let g = st.progress.lock().unwrap_or_else(|e| e.into_inner());
            (g.phase, g.step_label.clone(), g.error_msg.clone())
        };

        let mem_dc = CreateCompatibleDC(Some(paint_dc));
        if mem_dc.is_invalid() {
            let _ = EndPaint(hwnd, &ps);
            return;
        }
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: core::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: bw as i32,
                biHeight: -(bh as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
        let Ok(dib) = CreateDIBSection(Some(mem_dc), &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0)
        else {
            let _ = DeleteDC(mem_dc);
            let _ = EndPaint(hwnd, &ps);
            return;
        };
        let Some(total_px) = bw.checked_mul(bh) else {
            let _ = DeleteObject(dib.into());
            let _ = DeleteDC(mem_dc);
            let _ = EndPaint(hwnd, &ps);
            return;
        };
        if bits_ptr.is_null() {
            let _ = DeleteObject(dib.into());
            let _ = DeleteDC(mem_dc);
            let _ = EndPaint(hwnd, &ps);
            return;
        }
        let old_bmp = SelectObject(mem_dc, dib.into());
        let pixels = core::slice::from_raw_parts_mut(bits_ptr as *mut u32, total_px);

        // 1. Background `#07070A` + warm gold ambient radial glow top-right & behind logo
        let gx1 = wf * 0.82;
        let gy1 = hf * 0.14;
        let gr1 = 290.0 * s;
        let gr1_sq = gr1 * gr1;
        let gx2 = (lay.logo_rect.x0 + lay.logo_rect.x1) * 0.5;
        let gy2 = (lay.logo_rect.y0 + lay.logo_rect.y1) * 0.5;
        let gr2 = 95.0 * s;
        let gr2_sq = gr2 * gr2;

        for y in 0..bh {
            let py = y as f32;
            let row = y * bw;
            let in_tb = py < lay.titlebar_h;
            let dy1_sq = (py - gy1) * (py - gy1);
            let dy2_sq = (py - gy2) * (py - gy2);
            let base_r = if in_tb { 12.0 } else { 7.0 };
            let base_g = if in_tb { 13.0 } else { 7.0 };
            let base_b = if in_tb { 18.0 } else { 10.0 };
            for x in 0..bw {
                let px = x as f32;
                let mut r = base_r;
                let mut g = base_g;
                let mut b = base_b;

                let dist1_sq = (px - gx1) * (px - gx1) + dy1_sq;
                if dist1_sq < gr1_sq {
                    let d1 = dist1_sq.sqrt() / gr1;
                    let k = (1.0 - d1).powi(2) * 0.11;
                    r += 240.0 * k;
                    g += 175.0 * k;
                    b += 85.0 * k;
                }
                let dist2_sq = (px - gx2) * (px - gx2) + dy2_sq;
                if dist2_sq < gr2_sq {
                    let d2 = dist2_sq.sqrt() / gr2;
                    let k = (1.0 - d2).powi(2) * 0.18;
                    r += 240.0 * k;
                    g += 175.0 * k;
                    b += 85.0 * k;
                }

                pixels[row + x] =
                    pack_bgra(r.min(255.0) as u8, g.min(255.0) as u8, b.min(255.0) as u8);
            }
        }

        // Subtle titlebar divider & outer window border
        let tb_row = (lay.titlebar_h.round() as usize).min(bh.saturating_sub(1));
        for x in 0..bw {
            pixels[tb_row * bw + x] = blend_pixel(pixels[tb_row * bw + x], 255, 255, 255, 0.07);
        }
        draw_rounded_box(
            pixels,
            bw,
            bh,
            RectF {
                x0: 0.5,
                y0: 0.5,
                x1: wf - 0.5,
                y1: hf - 0.5,
            },
            8.0 * s,
            (0, 0, 0, 0.0),
            Some((255, 255, 255, 0.13)),
        );

        // 2. Apple 3-dot traffic lights
        let close_col = if st.hover == HitZone::CloseDot {
            (255, 118, 110)
        } else {
            (255, 95, 87)
        };
        let min_col = if st.hover == HitZone::MinDot {
            (255, 206, 84)
        } else {
            (254, 188, 46)
        };
        draw_circle(
            pixels,
            bw,
            bh,
            lay.close_dot.0,
            lay.close_dot.1,
            lay.close_dot.2,
            close_col,
            if phase == InstallPhase::Running {
                0.35
            } else {
                1.0
            },
        );
        draw_circle(
            pixels,
            bw,
            bh,
            lay.min_dot.0,
            lay.min_dot.1,
            lay.min_dot.2,
            min_col,
            1.0,
        );
        draw_circle(
            pixels,
            bw,
            bh,
            lay.dis_dot.0,
            lay.dis_dot.1,
            lay.dis_dot.2,
            (255, 255, 255),
            0.14,
        );

        // 3. Studio Brand Logo + Version Pill (measured dynamically with DT_CALCRECT)
        blit_logo_bilinear(pixels, bw, bh, lay.logo_rect);

        let f_h1 = make_font(21.0 * s, FW_BOLD.0 as i32, false);
        let hx0 = lay.logo_rect.x1 + 18.0 * s;
        let h1_width_px = {
            let old_f = SelectObject(mem_dc, f_h1.into());
            let mut h1_wide: Vec<u16> = singularity_channel::BROWSER_NAME.encode_utf16().collect();
            let mut mrc = RECT::default();
            let _ = DrawTextW(
                mem_dc,
                &mut h1_wide,
                &mut mrc,
                DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
            );
            let _ = SelectObject(mem_dc, old_f);
            (mrc.right - mrc.left).max((180.0 * s) as i32) as f32
        };
        let pill_x0 = (hx0 + h1_width_px + 10.0 * s).min(wf - 90.0 * s);
        let ver_pill = RectF {
            x0: pill_x0,
            y0: lay.logo_rect.y0 + 3.0 * s,
            x1: pill_x0 + 58.0 * s,
            y1: lay.logo_rect.y0 + 24.0 * s,
        };
        draw_rounded_box(
            pixels,
            bw,
            bh,
            ver_pill,
            10.0 * s,
            (240, 179, 90, 0.15),
            Some((240, 179, 90, 0.38)),
        );

        // 4. Main Configuration Card
        draw_rounded_box(
            pixels,
            bw,
            bh,
            lay.card_rect,
            12.0 * s,
            (16, 17, 24, 0.96),
            Some((255, 255, 255, 0.09)),
        );

        // Install directory box + "Parcourir…" button
        let dir_hover = st.hover == HitZone::BrowseBtn;
        draw_rounded_box(
            pixels,
            bw,
            bh,
            lay.dir_box,
            7.5 * s,
            (9, 10, 15, 1.0),
            Some(if dir_hover {
                (240, 179, 90, 0.55)
            } else {
                (255, 255, 255, 0.13)
            }),
        );
        draw_rounded_box(
            pixels,
            bw,
            bh,
            lay.browse_btn,
            7.5 * s,
            (255, 255, 255, if dir_hover { 0.11 } else { 0.06 }),
            Some((255, 255, 255, 0.14)),
        );

        // Encrypted Roaming\.singularity hint box + vector padlock
        draw_rounded_box(
            pixels,
            bw,
            bh,
            lay.roaming_box,
            7.5 * s,
            (240, 179, 90, 0.07),
            Some((240, 179, 90, 0.22)),
        );
        let lx = lay.roaming_box.x0 + 14.0 * s;
        let ly = (lay.roaming_box.y0 + lay.roaming_box.y1) * 0.5;
        draw_rounded_box(
            pixels,
            bw,
            bh,
            RectF {
                x0: lx - 5.0 * s,
                y0: ly - 1.0 * s,
                x1: lx + 5.0 * s,
                y1: ly + 6.5 * s,
            },
            2.0 * s,
            (240, 179, 90, 0.95),
            None,
        );
        draw_rounded_box(
            pixels,
            bw,
            bh,
            RectF {
                x0: lx - 3.2 * s,
                y0: ly - 6.2 * s,
                x1: lx + 3.2 * s,
                y1: ly,
            },
            3.0 * s,
            (0, 0, 0, 0.0),
            Some((240, 179, 90, 0.95)),
        );

        // 5. Four Interactive Checkboxes
        let checks = [
            (st.chk_desktop, HitZone::ChkDesktop),
            (st.chk_start_menu, HitZone::ChkStartMenu),
            (st.chk_roaming, HitZone::ChkRoaming),
            (st.chk_launch, HitZone::ChkLaunch),
        ];
        for (i, &(checked, zone)) in checks.iter().enumerate() {
            let b = lay.chk_boxes[i];
            let hov = st.hover == zone;
            if checked {
                draw_rounded_box(
                    pixels,
                    bw,
                    bh,
                    b,
                    4.2 * s,
                    (240, 179, 90, if hov { 1.0 } else { 0.93 }),
                    None,
                );
                let bw_box = b.x1 - b.x0;
                let bh_box = b.y1 - b.y0;
                draw_segment_aa(
                    pixels,
                    bw,
                    bh,
                    b.x0 + bw_box * 0.24,
                    b.y0 + bh_box * 0.53,
                    b.x0 + bw_box * 0.44,
                    b.y0 + bh_box * 0.74,
                    1.9 * s,
                    (12, 12, 16),
                );
                draw_segment_aa(
                    pixels,
                    bw,
                    bh,
                    b.x0 + bw_box * 0.44,
                    b.y0 + bh_box * 0.74,
                    b.x0 + bw_box * 0.78,
                    b.y0 + bh_box * 0.28,
                    1.9 * s,
                    (12, 12, 16),
                );
            } else {
                draw_rounded_box(
                    pixels,
                    bw,
                    bh,
                    b,
                    4.2 * s,
                    (9, 10, 15, 1.0),
                    Some(if hov {
                        (240, 179, 90, 0.65)
                    } else {
                        (255, 255, 255, 0.24)
                    }),
                );
            }
        }

        // 6. Progress Bar Track & Smooth Animated Gold Fill
        draw_rounded_box(
            pixels,
            bw,
            bh,
            lay.prog_bar,
            4.5 * s,
            (255, 255, 255, 0.08),
            None,
        );
        let pct_clamped = (st.visual_pct / 100.0).clamp(0.0, 1.0);
        if pct_clamped > 0.005 {
            let fill_w = ((lay.prog_bar.x1 - lay.prog_bar.x0) * pct_clamped).max(9.0 * s);
            let fill_rect = RectF {
                x0: lay.prog_bar.x0,
                y0: lay.prog_bar.y0,
                x1: (lay.prog_bar.x0 + fill_w).min(lay.prog_bar.x1),
                y1: lay.prog_bar.y1,
            };
            draw_gradient_button(
                pixels,
                bw,
                bh,
                fill_rect,
                4.5 * s,
                (246, 196, 120),
                (218, 138, 44),
                1.0,
            );
        }

        // 7. Footer Buttons ("Annuler" + Primary Gold CTA)
        if phase == InstallPhase::Idle || phase == InstallPhase::Error {
            let canc_hov = st.hover == HitZone::CancelBtn;
            draw_rounded_box(
                pixels,
                bw,
                bh,
                lay.cancel_btn,
                8.5 * s,
                (255, 255, 255, if canc_hov { 0.11 } else { 0.05 }),
                Some((255, 255, 255, 0.12)),
            );
        }

        let prim_hov = st.hover == HitZone::PrimaryBtn;
        let prim_top = if prim_hov {
            (250, 200, 122)
        } else {
            (243, 186, 103)
        };
        let prim_bot = if prim_hov {
            (232, 152, 58)
        } else {
            (221, 140, 46)
        };
        draw_gradient_button(
            pixels,
            bw,
            bh,
            lay.primary_btn,
            8.5 * s,
            prim_top,
            prim_bot,
            if phase == InstallPhase::Running {
                0.45
            } else {
                1.0
            },
        );

        // 8. ClearType Typography Overlay
        let _ = SetBkMode(mem_dc, TRANSPARENT);

        let f_titlebar = make_font(12.0 * s, FW_MEDIUM.0 as i32, false);
        let f_badge = make_font(11.5 * s, FW_SEMIBOLD.0 as i32, false);
        let f_sub = make_font(12.5 * s, FW_NORMAL.0 as i32, false);
        let f_label = make_font(11.0 * s, FW_SEMIBOLD.0 as i32, false);
        let f_mono = make_font(12.5 * s, FW_NORMAL.0 as i32, true);
        let f_body = make_font(12.5 * s, FW_NORMAL.0 as i32, false);
        let f_btn = make_font(13.0 * s, FW_SEMIBOLD.0 as i32, false);

        let c_white = rgb_colorref(245, 246, 250);
        let c_muted = rgb_colorref(148, 153, 172);
        let c_gold = rgb_colorref(240, 179, 90);
        let c_dark = rgb_colorref(12, 12, 16);
        let c_soft = rgb_colorref(218, 222, 235);
        let c_err = rgb_colorref(255, 118, 110);

        draw_str(
            mem_dc,
            f_titlebar,
            c_muted,
            "Singularity Official Setup Wizard",
            RectF {
                x0: 84.0 * s,
                y0: 0.0,
                x1: wf - 20.0 * s,
                y1: lay.titlebar_h,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        draw_str(
            mem_dc,
            f_h1,
            c_white,
            singularity_channel::BROWSER_NAME,
            RectF {
                x0: hx0,
                y0: lay.logo_rect.y0 - 2.0 * s,
                x1: ver_pill.x0 - 4.0 * s,
                y1: lay.logo_rect.y0 + 28.0 * s,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_str(
            mem_dc,
            f_badge,
            c_gold,
            &format!("v{APP_VERSION}"),
            ver_pill,
            windows::Win32::Graphics::Gdi::DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        draw_str(
            mem_dc,
            f_sub,
            c_muted,
            "Native Rust desktop browser with Pure Chromium (CEF), built-in ad & tracker shield, Argon2id vault, and DPAPI-encrypted sessions.",
            RectF {
                x0: hx0,
                y0: lay.logo_rect.y0 + 30.0 * s,
                x1: wf - 30.0 * s,
                y1: lay.logo_rect.y1 + 6.0 * s,
            },
            DT_LEFT | DT_WORDBREAK,
        );

        // Card header labels
        let payload_mb = detect_payload_size_bytes() as f64 / (1024.0 * 1024.0);
        draw_str(
            mem_dc,
            f_label,
            c_muted,
            "INSTALLATION DIRECTORY",
            RectF {
                x0: lay.dir_box.x0,
                y0: lay.card_rect.y0 + 13.0 * s,
                x1: lay.browse_btn.x0,
                y1: lay.dir_box.y0 - 4.0 * s,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_str(
            mem_dc,
            f_label,
            c_muted,
            &format!("{payload_mb:.1} MB • native x64"),
            RectF {
                x0: lay.browse_btn.x0 - 80.0 * s,
                y0: lay.card_rect.y0 + 13.0 * s,
                x1: lay.browse_btn.x1,
                y1: lay.dir_box.y0 - 4.0 * s,
            },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        draw_str(
            mem_dc,
            f_mono,
            c_white,
            &st.install_dir,
            RectF {
                x0: lay.dir_box.x0 + 11.0 * s,
                y0: lay.dir_box.y0,
                x1: lay.dir_box.x1 - 10.0 * s,
                y1: lay.dir_box.y1,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_str(
            mem_dc,
            f_body,
            c_soft,
            "Browse…",
            lay.browse_btn,
            windows::Win32::Graphics::Gdi::DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        draw_str(
            mem_dc,
            f_body,
            c_soft,
            &format!(
                "Encrypted session store (DPAPI + XChaCha20): {}",
                st.roaming_dir
            ),
            RectF {
                x0: lay.roaming_box.x0 + 28.0 * s,
                y0: lay.roaming_box.y0,
                x1: lay.roaming_box.x1 - 10.0 * s,
                y1: lay.roaming_box.y1,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let chk_labels = [
            "Desktop shortcut",
            "Start Menu & Installed Apps",
            &format!("Initialize encrypted Roaming\\{}", singularity_channel::PROFILE_DIR_NAME),
            "Launch Singularity after setup",
        ];
        for (i, lbl) in chk_labels.iter().enumerate() {
            let r = lay.chk_rects[i];
            draw_str(
                mem_dc,
                f_body,
                c_soft,
                lbl,
                RectF {
                    x0: lay.chk_boxes[i].x1 + 9.0 * s,
                    y0: r.y0,
                    x1: r.x1,
                    y1: r.y1,
                },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        }

        // Progress status line
        let status_line = if phase == InstallPhase::Error {
            &err_msg
        } else {
            &step_label
        };
        let status_col = if phase == InstallPhase::Error {
            c_err
        } else if phase == InstallPhase::Done {
            c_gold
        } else {
            c_soft
        };
        draw_str(
            mem_dc,
            f_body,
            status_col,
            status_line,
            RectF {
                x0: lay.prog_bar.x0,
                y0: lay.prog_bar.y0 - 22.0 * s,
                x1: lay.prog_bar.x1 - 52.0 * s,
                y1: lay.prog_bar.y0 - 3.0 * s,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_str(
            mem_dc,
            f_btn,
            c_gold,
            &format!("{}%", st.visual_pct.clamp(0.0, 100.0).round() as u32),
            RectF {
                x0: lay.prog_bar.x1 - 50.0 * s,
                y0: lay.prog_bar.y0 - 22.0 * s,
                x1: lay.prog_bar.x1,
                y1: lay.prog_bar.y0 - 3.0 * s,
            },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        // Footer text + buttons
        draw_str(
            mem_dc,
            f_body,
            c_muted,
            "Native per-user install (no UAC elevation) • Clean uninstaller",
            RectF {
                x0: lay.card_rect.x0,
                y0: lay.primary_btn.y0,
                x1: lay.cancel_btn.x0 - 10.0 * s,
                y1: lay.primary_btn.y1,
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        if phase == InstallPhase::Idle || phase == InstallPhase::Error {
            draw_str(
                mem_dc,
                f_btn,
                c_soft,
                "Cancel",
                lay.cancel_btn,
                windows::Win32::Graphics::Gdi::DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }

        let primary_label = match phase {
            InstallPhase::Idle | InstallPhase::Error => "Install Singularity",
            InstallPhase::Running => "Installing…",
            InstallPhase::Done => {
                if st.chk_launch {
                    "Finish & Launch"
                } else {
                    "Finish"
                }
            }
        };
        draw_str(
            mem_dc,
            f_btn,
            c_dark,
            primary_label,
            lay.primary_btn,
            windows::Win32::Graphics::Gdi::DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        // Single tear-free BitBlt to window DC
        let _ = BitBlt(
            paint_dc,
            0,
            0,
            bw as i32,
            bh as i32,
            Some(mem_dc),
            0,
            0,
            SRCCOPY,
        );

        for f in [
            f_titlebar, f_h1, f_badge, f_sub, f_label, f_mono, f_body, f_btn,
        ] {
            let _ = DeleteObject(f.into());
        }
        let _ = SelectObject(mem_dc, old_bmp);
        let _ = DeleteObject(dib.into());
        let _ = DeleteDC(mem_dc);
        let _ = EndPaint(hwnd, &ps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beta_refuses_the_stable_install_folder() {
        for stable in ["/apps/Singularity", "/apps/singularity", "/apps/Singularity."] {
            assert_eq!(
                refuse_other_channel_dir(Path::new(stable)).is_err(),
                singularity_channel::IS_BETA,
                "{stable}"
            );
        }
        assert!(refuse_other_channel_dir(Path::new("/apps/Singularity-BETA")).is_ok());
        let default_dir = default_install_dir().expect("default folder");
        assert!(refuse_other_channel_dir(&default_dir).is_ok());
        assert!(default_dir.ends_with(singularity_channel::INSTALL_DIR_NAME));
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert_eq!(b.len() % 2, 0);
        (0..b.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(std::str::from_utf8(&b[i..i + 2]).unwrap(), 16).unwrap())
            .collect()
    }

    fn bytes_to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn build_sgx1_trailer(zip_bytes: &[u8], flags: u8, sig: [u8; 64]) -> [u8; SFX_TRAILER_LEN] {
        let mut h = crypto_verify::Sha256::new();
        h.update(zip_bytes);
        let digest = h.finalize();
        let mut trailer = [0u8; SFX_TRAILER_LEN];
        trailer[0..4].copy_from_slice(SFX_TRAILER_MAGIC);
        trailer[4..12].copy_from_slice(&(zip_bytes.len() as u64).to_le_bytes());
        trailer[12..44].copy_from_slice(&digest);
        trailer[44] = flags;
        trailer[45..48].copy_from_slice(&[0u8; 3]);
        trailer[48..112].copy_from_slice(&sig);
        trailer[112..116].copy_from_slice(SFX_TRAILER_MAGIC);
        trailer
    }

    fn make_synthetic_zip() -> Vec<u8> {
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("singularity.exe", opts).expect("start exe");
            zw.write_all(b"MZ-singularity-test").expect("write exe");
            zw.start_file("libcef.dll", opts).expect("start dll");
            zw.write_all(b"MZ-libcef-test").expect("write dll");
            zw.start_file("locales/fr.pak", opts).expect("start locale");
            zw.write_all(b"PAK-fr").expect("write locale");
            zw.finish().expect("finish zip");
        }
        zip_buf.into_inner()
    }

    fn make_synthetic_zip_with_traversal() -> Vec<u8> {
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("singularity.exe", opts).expect("start exe");
            zw.write_all(b"MZ-singularity-test").expect("write exe");
            zw.start_file("../escape.txt", opts).expect("start evil");
            zw.write_all(b"evil").expect("write evil");
            zw.finish().expect("finish zip");
        }
        zip_buf.into_inner()
    }

    #[test]
    fn test_sha256_and_sha512_fips_vectors() {
        let mut h256 = crypto_verify::Sha256::new();
        h256.update(b"");
        assert_eq!(
            bytes_to_hex(&h256.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut h256_abc = crypto_verify::Sha256::new();
        h256_abc.update(b"abc");
        assert_eq!(
            bytes_to_hex(&h256_abc.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let mut h512 = crypto_verify::Sha512::new();
        h512.update(b"abc");
        assert_eq!(
            bytes_to_hex(&h512.finalize()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn test_ed25519_rfc8032_test_vectors_and_tamper_rejection() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk1: [u8; 32] = crypto_verify::decode_hex_32(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let sig1: [u8; 64] = hex_to_bytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();
        assert!(crypto_verify::ed25519_verify(&pk1, b"", &sig1).is_ok());
        assert!(crypto_verify::ed25519_verify(&pk1, b"x", &sig1).is_err());

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let pk2: [u8; 32] = crypto_verify::decode_hex_32(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .unwrap();
        let sig2: [u8; 64] = hex_to_bytes(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .try_into()
        .unwrap();
        assert!(crypto_verify::ed25519_verify(&pk2, &[0x72], &sig2).is_ok());

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let pk3: [u8; 32] = crypto_verify::decode_hex_32(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        )
        .unwrap();
        let sig3: [u8; 64] = hex_to_bytes(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .try_into()
        .unwrap();
        assert!(crypto_verify::ed25519_verify(&pk3, &[0xaf, 0x82], &sig3).is_ok());

        // Tampered signature byte must fail
        let mut bad_sig = sig3;
        bad_sig[63] ^= 0x01;
        assert!(crypto_verify::ed25519_verify(&pk3, &[0xaf, 0x82], &bad_sig).is_err());

        // Non-canonical S >= L must fail
        let mut non_canonical = sig1;
        non_canonical[32..64].fill(0xFF);
        assert!(crypto_verify::ed25519_verify(&pk1, b"", &non_canonical).is_err());
    }

    #[test]
    fn test_sfx_zip_overlay_extraction_preserves_nested_locales_and_rejects_zip_slip() {
        let stub_prefix = vec![0x4Du8; 65_536];
        let zip_bytes = make_synthetic_zip();
        let trailer = build_sgx1_trailer(&zip_bytes, 0x00, [0u8; 64]);

        let mut sfx_bytes = stub_prefix.clone();
        sfx_bytes.extend_from_slice(&zip_bytes);
        sfx_bytes.extend_from_slice(&trailer);

        let (mut archive, payload_len) =
            open_verified_sfx_zip(std::io::Cursor::new(sfx_bytes), None)
                .expect("verified SGX1 SFX must open cleanly")
                .expect("SGX1 SFX archive present");
        assert_eq!(payload_len, zip_bytes.len() as u64);

        let out_dir = std::env::temp_dir().join(format!(
            "singularity_sfx_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&out_dir);
        std::fs::create_dir_all(&out_dir).expect("mkdir");

        let prog = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));
        extract_zip_archive_to_dir(&mut archive, &out_dir, &prog, &|| {})
            .expect("extract SFX zip");

        assert_eq!(
            std::fs::read(out_dir.join("singularity.exe")).expect("read exe"),
            b"MZ-singularity-test"
        );
        assert_eq!(
            std::fs::read(out_dir.join("libcef.dll")).expect("read dll"),
            b"MZ-libcef-test"
        );
        assert_eq!(
            std::fs::read(out_dir.join("locales").join("fr.pak")).expect("read fr.pak"),
            b"PAK-fr"
        );
        let _ = std::fs::remove_dir_all(&out_dir);

        // Archive containing a path traversal entry (`../escape.txt`) MUST fail closed
        let evil_zip = make_synthetic_zip_with_traversal();
        let mut evil_archive =
            zip::ZipArchive::new(std::io::Cursor::new(&evil_zip)).expect("open evil zip");
        let evil_out_dir = std::env::temp_dir().join(format!(
            "singularity_sfx_traversal_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&evil_out_dir);
        std::fs::create_dir_all(&evil_out_dir).expect("mkdir evil_out_dir");
        let traversal_res =
            extract_zip_archive_to_dir(&mut evil_archive, &evil_out_dir, &prog, &|| {});
        assert!(
            traversal_res.is_err(),
            "zip-slip traversal entry MUST fail closed with an error"
        );
        assert!(
            !evil_out_dir.parent().unwrap().join("escape.txt").exists(),
            "zip-slip entry must never escape target_dir"
        );
        let _ = std::fs::remove_dir_all(&evil_out_dir);
    }

    #[test]
    fn test_extract_zip_enforces_entry_count_and_decompression_quotas() {
        let zip_bytes = make_synthetic_zip();
        let prog = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));
        let out_dir = std::env::temp_dir().join(format!(
            "singularity_zip_quota_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&out_dir);
        std::fs::create_dir_all(&out_dir).expect("mkdir quota dir");

        // Entry-count quota exceeded (synthetic zip has 3 entries, limit = 2)
        let mut archive1 = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
        let res1 = extract_zip_archive_to_dir_with_limits(
            &mut archive1,
            &out_dir,
            &prog,
            &|| {},
            2,
            1024 * 1024,
            1024 * 1024,
        );
        assert!(res1.is_err(), "archive exceeding entry count must be rejected");

        // Total uncompressed quota exceeded (synthetic zip has >30 bytes, limit = 16)
        let mut archive2 = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
        let res2 = extract_zip_archive_to_dir_with_limits(
            &mut archive2,
            &out_dir,
            &prog,
            &|| {},
            64,
            1024 * 1024,
            16,
        );
        assert!(res2.is_err(), "archive exceeding total byte quota must be rejected");

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_ancestor_symlink_rejected_for_nonexistent_install_dir() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "singularity_ancestor_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let real_outside = base.join("real_outside");
        std::fs::create_dir_all(&real_outside).expect("mkdir real_outside");
        let link_ancestor = base.join("link_ancestor");
        symlink(&real_outside, &link_ancestor).expect("create ancestor symlink");

        let nested_nonexistent = link_ancestor.join("Singularity");
        assert!(
            resolve_canonical_with_existing_ancestor(&nested_nonexistent).is_err(),
            "resolve_canonical_with_existing_ancestor must reject symlinked ancestor"
        );
        assert!(
            ensure_real_root_dir(&nested_nonexistent).is_err(),
            "ensure_real_root_dir must reject symlinked ancestor"
        );
        assert!(
            !real_outside.join("Singularity").exists(),
            "must never create directory through symlinked ancestor"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sfx_rejects_unsealed_raw_zip_and_tampered_or_unsigned_sgx1() {
        let stub_prefix = vec![0x4Du8; 65_536];
        let zip_bytes = make_synthetic_zip();

        // 1. Unsealed raw ZIP overlay (missing SGX1 trailer) MUST be rejected!
        let mut unsealed = stub_prefix.clone();
        unsealed.extend_from_slice(&zip_bytes);
        let err = open_verified_sfx_zip(std::io::Cursor::new(unsealed), None)
            .err()
            .expect("unsealed ZIP overlay must be rejected");
        assert!(err.contains("SGX1"), "unexpected error: {err}");

        // 2. Sealed SGX1 with flipped payload byte MUST fail SHA-256 verification!
        let trailer = build_sgx1_trailer(&zip_bytes, 0x00, [0u8; 64]);
        let mut tampered = stub_prefix.clone();
        tampered.extend_from_slice(&zip_bytes);
        tampered.extend_from_slice(&trailer);
        tampered[stub_prefix.len() + 10] ^= 0xFF;
        let err = open_verified_sfx_zip(std::io::Cursor::new(tampered), None)
            .err()
            .expect("tampered SGX1 ZIP must fail SHA-256");
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        // 3. Unsigned SGX1 when Ed25519 pubkey is configured MUST be rejected!
        let mut unsigned = stub_prefix.clone();
        unsigned.extend_from_slice(&zip_bytes);
        unsigned.extend_from_slice(&trailer);
        let pubkey_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let err = open_verified_sfx_zip(std::io::Cursor::new(unsigned), Some(pubkey_hex))
            .err()
            .expect("unsigned SGX1 must fail when pubkey is configured");
        assert!(err.contains("unsigned"), "unexpected error: {err}");

        // 4. Forged Ed25519 signature on SGX1 MUST be rejected!
        let forged_trailer = build_sgx1_trailer(&zip_bytes, SFX_FLAG_ED25519_SIGNED, [0x11u8; 64]);
        let mut forged = stub_prefix.clone();
        forged.extend_from_slice(&zip_bytes);
        forged.extend_from_slice(&forged_trailer);
        let err = open_verified_sfx_zip(std::io::Cursor::new(forged), Some(pubkey_hex))
            .err()
            .expect("forged Ed25519 signature must be rejected");
        assert!(err.contains("Ed25519"), "unexpected error: {err}");

        // 5. Valid Ed25519-signed SGX1 trailer generated by scripts/package-windows-cef.py MUST pass!
        let signed_zip = hex_to_bytes(
            "504b0304140000000000000021002b5463af0e0000000e0000000f00000073696e67756c61726974792e6578654d5a2d7369676e65642d74657374504b01021403140000000000000021002b5463af0e0000000e0000000f000000000000000000000080010000000073696e67756c61726974792e657865504b050600000000010001003d0000003b0000000000",
        );
        let valid_sig: [u8; 64] = hex_to_bytes(
            "393f885c9414b25ccb7acc3596eb6a50ae76eb2104215a8f43be678f948fc1f9\
             ef8da186a56b6449dd3c3d9a4b9b3429e9e727bd7ab964db29579a8623e7390f",
        )
        .try_into()
        .unwrap();
        let signed_trailer = build_sgx1_trailer(&signed_zip, SFX_FLAG_ED25519_SIGNED, valid_sig);
        let mut valid_sfx = stub_prefix;
        valid_sfx.extend_from_slice(&signed_zip);
        valid_sfx.extend_from_slice(&signed_trailer);
        let (mut verified_archive, verified_len) =
            open_verified_sfx_zip(std::io::Cursor::new(valid_sfx), Some(pubkey_hex))
                .expect("valid Ed25519-signed SGX1 SFX must verify")
                .expect("signed SFX archive present");
        assert_eq!(verified_len, signed_zip.len() as u64);
        assert!(verified_archive.by_name("singularity.exe").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_extraction_rejects_symlinks_in_target_dir() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "singularity_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let target_dir_case = base.join("install_dir_symlink");
        let target_file_case = base.join("install_file_symlink");
        let outside = base.join("outside");
        std::fs::create_dir_all(&target_dir_case).expect("mkdir target_dir_case");
        std::fs::create_dir_all(&target_file_case).expect("mkdir target_file_case");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        // Plant a symlinked `locales` directory pointing outside `target_dir_case`
        symlink(&outside, target_dir_case.join("locales")).expect("create dir symlink");

        let zip_bytes = make_synthetic_zip();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
        let prog = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));
        let res = extract_zip_archive_to_dir(&mut archive, &target_dir_case, &prog, &|| {});
        assert!(res.is_err(), "extraction must reject symlinked subdirectory");
        assert!(
            !outside.join("fr.pak").exists(),
            "must never write through symlink outside install dir"
        );

        // Now test a symlinked destination file (`singularity.exe` -> outside file)
        let outside_file = outside.join("victim.bin");
        std::fs::write(&outside_file, b"original").unwrap();
        symlink(&outside_file, target_file_case.join("singularity.exe"))
            .expect("create file symlink");

        let mut archive2 = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
        let res2 = extract_zip_archive_to_dir(&mut archive2, &target_file_case, &prog, &|| {});
        assert!(res2.is_err(), "extraction must reject symlinked target file");
        assert_eq!(std::fs::read(&outside_file).unwrap(), b"original");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parse_custom_dir_arg_forms() {
        let a1 = vec!["setup".into(), "--dir".into(), "/opt/singularity".into()];
        assert_eq!(parse_custom_dir_arg(&a1).as_deref(), Some("/opt/singularity"));
        let a2 = vec!["setup".into(), "-d".into(), "C:\\My Apps\\Singularity".into()];
        assert_eq!(
            parse_custom_dir_arg(&a2).as_deref(),
            Some("C:\\My Apps\\Singularity")
        );
        let a3 = vec!["setup".into(), "--dir=/custom/path".into()];
        assert_eq!(parse_custom_dir_arg(&a3).as_deref(), Some("/custom/path"));
        let a4 = vec!["setup".into(), "--silent".into()];
        assert_eq!(parse_custom_dir_arg(&a4), None);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_unix_default_dirs_never_use_tmp() {
        let install = default_install_dir().expect("resolve default install dir");
        assert!(
            !install.starts_with("/tmp"),
            "default_install_dir must never fall back to /tmp: {}",
            install.display()
        );
        let roam = roaming_singularity_dir().expect("resolve roaming dir");
        assert!(
            !roam.starts_with("/tmp"),
            "roaming_singularity_dir must never fall back to /tmp: {}",
            roam.display()
        );
    }

    #[test]
    fn test_pinned_release_signing_pubkey_fallback_is_valid_ed25519_hex() {
        let pk_hex = embedded_release_pubkey_hex()
            .expect("pinned fallback Ed25519 pubkey must be resolved when env var is absent");
        assert_eq!(pk_hex.len(), 64);
        assert!(
            crypto_verify::decode_hex_32(pk_hex).is_ok(),
            "pinned pubkey hex must decode to 32 bytes"
        );
    }

    #[test]
    fn test_validate_install_dir_rejects_roots_and_protected_dirs() {
        let env_vars = [
            ("USERPROFILE", r"C:\Users\Alice"),
            ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
            ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            ("ProgramData", r"C:\ProgramData"),
            ("SystemRoot", r"C:\Windows"),
            ("WINDIR", r"C:\Windows"),
            ("TEMP", r"C:\Users\Alice\AppData\Local\Temp"),
        ];

        for bad in [
            r"C:\",
            r"D:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\Alice",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Local\Programs",
            r"C:\Users\Alice\AppData\Local\Programs\Singularity\..",
            r"C:\Users\Alice\AppData\Roaming",
            r"C:\Users\Alice\AppData\Local\Temp",
            r"\\server\share",
        ] {
            assert!(
                validate_windows_install_dir_str(bad, &env_vars).is_err(),
                "dangerous install dir '{}' MUST be rejected",
                bad
            );
        }

        for good in [
            r"C:\Users\Alice\AppData\Local\Programs\Singularity",
            r"C:\Program Files\Singularity",
            r"D:\Apps\Singularity",
        ] {
            assert!(
                validate_windows_install_dir_str(good, &env_vars).is_ok(),
                "legitimate install dir '{}' MUST be accepted",
                good
            );
        }
    }

    #[test]
    fn test_matching_singularity_process_path_restricts_to_singularity_exe_under_target_dir() {
        let dir_prefix = r"c:\users\alice\appdata\local\programs\singularity\";
        let expected_exe = r"c:\users\alice\appdata\local\programs\singularity\singularity.exe";

        // Matches singularity.exe (case-insensitive) directly or under target_dir
        assert!(is_matching_singularity_process_path(
            expected_exe,
            dir_prefix,
            expected_exe
        ));
        assert!(is_matching_singularity_process_path(
            r"c:\users\alice\appdata\local\programs\singularity\SINGULARITY.EXE",
            dir_prefix,
            expected_exe
        ));
        assert!(is_matching_singularity_process_path(
            r"c:\users\alice\appdata\local\programs\singularity\sub\singularity.exe",
            dir_prefix,
            expected_exe
        ));

        // Never matches unrelated executables even inside target_dir
        assert!(!is_matching_singularity_process_path(
            r"c:\users\alice\appdata\local\programs\singularity\explorer.exe",
            dir_prefix,
            expected_exe
        ));
        assert!(!is_matching_singularity_process_path(
            r"c:\users\alice\appdata\local\programs\singularity\singularity-setup.exe",
            dir_prefix,
            expected_exe
        ));
        assert!(!is_matching_singularity_process_path(
            r"c:\windows\system32\svchost.exe",
            dir_prefix,
            expected_exe
        ));

        // Never matches singularity.exe outside target_dir or sibling prefix
        assert!(!is_matching_singularity_process_path(
            r"c:\users\alice\appdata\local\programs\singularity-dev\singularity.exe",
            dir_prefix,
            expected_exe
        ));
        assert!(!is_matching_singularity_process_path(
            r"d:\other\singularity.exe",
            dir_prefix,
            expected_exe
        ));
    }

    struct CountingReader<R> {
        inner: R,
        bytes_read: usize,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read += n;
            Ok(n)
        }
    }

    impl<R: Seek> Seek for CountingReader<R> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn test_peek_sfx_payload_size_reads_only_trailer_without_scanning_zip_body() {
        let stub_prefix = vec![0x4Du8; 65_536];
        let zip_bytes = make_synthetic_zip();

        for flags in [0x00u8, SFX_FLAG_ED25519_SIGNED] {
            let trailer = build_sgx1_trailer(&zip_bytes, flags, [0x22u8; 64]);
            let mut sfx_bytes = stub_prefix.clone();
            sfx_bytes.extend_from_slice(&zip_bytes);
            sfx_bytes.extend_from_slice(&trailer);

            let mut reader = CountingReader {
                inner: std::io::Cursor::new(&sfx_bytes),
                bytes_read: 0,
            };
            let peeked = peek_sfx_payload_size_from_reader(&mut reader);
            assert_eq!(peeked, Some(zip_bytes.len() as u64));
            assert_eq!(
                reader.bytes_read, SFX_TRAILER_LEN,
                "peek must read only the 116-byte SGX1 trailer and never scan the stub or ZIP body"
            );
        }

        // Minimum valid boundary: 1-byte stub + 22-byte ZIP + 116-byte trailer
        let min_zip = vec![0u8; 22];
        let min_trailer = build_sgx1_trailer(&min_zip, 0x00, [0u8; 64]);
        let mut min_sfx = vec![0x4Du8; 1];
        min_sfx.extend_from_slice(&min_zip);
        min_sfx.extend_from_slice(&min_trailer);
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&min_sfx)),
            Some(22)
        );
    }

    #[test]
    fn test_peek_sfx_payload_size_returns_none_without_sgx1_trailer() {
        // Empty input
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&[][..])),
            None
        );

        // Input shorter than SFX_TRAILER_LEN
        let short = vec![0x4Du8; SFX_TRAILER_LEN - 1];
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&short)),
            None
        );

        // Plain binary without trailer
        let plain = vec![0x4Du8; 8192];
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&plain)),
            None
        );

        // Stub + unsealed raw ZIP without SGX1 trailer
        let mut unsealed = vec![0x4Du8; 4096];
        unsealed.extend_from_slice(&make_synthetic_zip());
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&unsealed)),
            None
        );
    }

    #[test]
    fn test_peek_sfx_payload_size_rejects_corrupted_trailer_fields_and_bounds() {
        let stub_prefix = vec![0x4Du8; 4096];
        let zip_bytes = make_synthetic_zip();
        let valid_trailer = build_sgx1_trailer(&zip_bytes, 0x00, [0u8; 64]);

        let build_with_trailer = |trailer: [u8; SFX_TRAILER_LEN]| {
            let mut buf = stub_prefix.clone();
            buf.extend_from_slice(&zip_bytes);
            buf.extend_from_slice(&trailer);
            buf
        };

        // 1. Corrupted start magic
        let mut bad_start_magic = valid_trailer;
        bad_start_magic[0] = b'X';
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(build_with_trailer(
                bad_start_magic
            ))),
            None
        );

        // 2. Corrupted end magic
        let mut bad_end_magic = valid_trailer;
        bad_end_magic[SFX_TRAILER_LEN - 1] = b'X';
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(build_with_trailer(
                bad_end_magic
            ))),
            None
        );

        // 3. Invalid flags bits
        for bad_flags in [0x02u8, 0x03u8, 0x80u8, 0xFFu8] {
            let mut t = valid_trailer;
            t[44] = bad_flags;
            assert_eq!(
                peek_sfx_payload_size_from_reader(std::io::Cursor::new(build_with_trailer(t))),
                None
            );
        }

        // 4. Non-zero reserved bytes
        for idx in 45..48 {
            let mut t = valid_trailer;
            t[idx] = 0x01;
            assert_eq!(
                peek_sfx_payload_size_from_reader(std::io::Cursor::new(build_with_trailer(t))),
                None
            );
        }

        // 5. Out-of-bounds zip_len (< 22, == trailer_offset, > trailer_offset, u64::MAX)
        let trailer_offset = (stub_prefix.len() + zip_bytes.len()) as u64;
        for bad_len in [0u64, 1, 21, trailer_offset, trailer_offset + 1, u64::MAX] {
            let mut t = valid_trailer;
            t[4..12].copy_from_slice(&bad_len.to_le_bytes());
            assert_eq!(
                peek_sfx_payload_size_from_reader(std::io::Cursor::new(build_with_trailer(t))),
                None,
                "zip_len={bad_len} must be rejected"
            );
        }
    }

    #[test]
    fn test_peek_fast_path_preserves_full_sha256_and_ed25519_verification_in_open_verified_sfx_zip() {
        let stub_prefix = vec![0x4Du8; 16_384];
        let pubkey_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

        // 1. Valid Ed25519-signed SGX1 SFX: peek and open_verified_sfx_zip agree on exact size
        let signed_zip = hex_to_bytes(
            "504b0304140000000000000021002b5463af0e0000000e0000000f00000073696e67756c61726974792e6578654d5a2d7369676e65642d74657374504b01021403140000000000000021002b5463af0e0000000e0000000f000000000000000000000080010000000073696e67756c61726974792e657865504b050600000000010001003d0000003b0000000000",
        );
        let valid_sig: [u8; 64] = hex_to_bytes(
            "393f885c9414b25ccb7acc3596eb6a50ae76eb2104215a8f43be678f948fc1f9\
             ef8da186a56b6449dd3c3d9a4b9b3429e9e727bd7ab964db29579a8623e7390f",
        )
        .try_into()
        .unwrap();
        let signed_trailer = build_sgx1_trailer(&signed_zip, SFX_FLAG_ED25519_SIGNED, valid_sig);
        let mut valid_sfx = stub_prefix.clone();
        valid_sfx.extend_from_slice(&signed_zip);
        valid_sfx.extend_from_slice(&signed_trailer);

        let mut counting = CountingReader {
            inner: std::io::Cursor::new(&valid_sfx),
            bytes_read: 0,
        };
        let peeked_len = peek_sfx_payload_size_from_reader(&mut counting)
            .expect("peek must return size for valid signed SGX1 SFX");
        assert_eq!(counting.bytes_read, SFX_TRAILER_LEN);

        let (_, verified_len) =
            open_verified_sfx_zip(std::io::Cursor::new(&valid_sfx), Some(pubkey_hex))
                .expect("valid signed SGX1 SFX must verify")
                .expect("SFX archive present");
        assert_eq!(peeked_len, verified_len);

        // 2. Tampered ZIP body: peek still only inspects trailer, while open_verified_sfx_zip rejects SHA-256
        let mut tampered_body = valid_sfx.clone();
        tampered_body[stub_prefix.len() + 4] ^= 0xFF;
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&tampered_body)),
            Some(signed_zip.len() as u64)
        );
        let err = open_verified_sfx_zip(std::io::Cursor::new(&tampered_body), Some(pubkey_hex))
            .err()
            .expect("open_verified_sfx_zip must reject tampered ZIP body via SHA-256");
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        // 3. Forged Ed25519 signature: open_verified_sfx_zip still strictly rejects signature
        let mut bad_sig = valid_sig;
        bad_sig[0] ^= 0x01;
        let forged_trailer = build_sgx1_trailer(&signed_zip, SFX_FLAG_ED25519_SIGNED, bad_sig);
        let mut forged_sfx = stub_prefix;
        forged_sfx.extend_from_slice(&signed_zip);
        forged_sfx.extend_from_slice(&forged_trailer);
        assert_eq!(
            peek_sfx_payload_size_from_reader(std::io::Cursor::new(&forged_sfx)),
            Some(signed_zip.len() as u64)
        );
        let err = open_verified_sfx_zip(std::io::Cursor::new(&forged_sfx), Some(pubkey_hex))
            .err()
            .expect("open_verified_sfx_zip must reject forged Ed25519 signature");
        assert!(err.contains("Ed25519"), "unexpected error: {err}");
    }

    #[test]
    fn test_unc_parent_traversal_and_bounded_section_reader_huge_seek() {
        // UNC path traversing back to share root must be rejected
        assert!(validate_windows_install_dir_str(r"\\server\share\Singularity\..", &[]).is_err());
        assert!(validate_windows_install_dir_str(r"\\server\share\Singularity", &[]).is_ok());

        // BoundedSectionReader::seek with SeekFrom::End(i64::MAX) clamps to len cleanly
        let data = b"0123456789abcdef";
        let mut reader = BoundedSectionReader::new(std::io::Cursor::new(&data[..]), 4, 8).unwrap();
        assert_eq!(reader.seek(SeekFrom::End(i64::MAX)).unwrap(), 8);
        assert_eq!(reader.seek(SeekFrom::Start(u64::MAX)).unwrap(), 8);
        assert!(reader.seek(SeekFrom::Current(-100)).is_err());

        // BoundedSectionReader::new rejects u64 range overflow
        assert!(BoundedSectionReader::new(std::io::Cursor::new(&data[..]), u64::MAX, 1).is_err());
    }

    #[test]
    fn test_zip_preflight_rejects_ads_backslash_reserved_names_and_symlinks_without_writing() {
        let prog = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));

        for (case_idx, bad_name, as_symlink) in [
            (0usize, r"..\escape.txt", false),
            (1, "singularity.exe:hidden_stream", false),
            (2, "C:\\evil.exe", false),
            (3, "locales/CON.txt", false),
            (4, "locales/nul", false),
            (5, "trailing_dot.", false),
            (6, "evil_link", true),
        ] {
            let mut zip_buf = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut zip_buf);
                let ok_opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated);
                zw.start_file("singularity.exe", ok_opts).unwrap();
                zw.write_all(b"MZ-valid-before-bad").unwrap();

                if as_symlink {
                    zw.add_symlink(bad_name, "/etc/passwd", ok_opts).unwrap();
                } else {
                    zw.start_file(bad_name, ok_opts).unwrap();
                    zw.write_all(b"bad").unwrap();
                }
                zw.finish().unwrap();
            }

            let out_dir = std::env::temp_dir().join(format!(
                "singularity_preflight_test_{}_{}",
                std::process::id(),
                case_idx
            ));
            let _ = std::fs::remove_dir_all(&out_dir);
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_buf.into_inner())).unwrap();
            let res = extract_zip_archive_to_dir(&mut archive, &out_dir, &prog, &|| {});
            assert!(res.is_err(), "malicious ZIP entry '{bad_name}' MUST be rejected");
            assert!(
                !out_dir.exists(),
                "pre-flight validation must reject '{bad_name}' before creating target_dir or writing any file"
            );
        }

        // Special Unix file modes (symlink, FIFO, char/block devices, socket) must also be rejected
        assert!(validate_zip_entry_mode("link", false, Some(0o120_777)).is_err());
        assert!(validate_zip_entry_mode("fifo", false, Some(0o010_644)).is_err());
        assert!(validate_zip_entry_mode("chr", false, Some(0o020_600)).is_err());
        assert!(validate_zip_entry_mode("sock", false, Some(0o140_755)).is_err());
        assert!(validate_zip_entry_mode("ok.bin", false, Some(0o100_755)).is_ok());
        assert!(validate_zip_entry_mode("locales/", false, Some(0o040_755)).is_ok());
    }

    #[test]
    fn test_extraction_rollback_restores_existing_files_and_cleans_partial_writes() {
        let prog = Arc::new(Mutex::new(SharedProgress {
            phase: InstallPhase::Idle,
            target_pct: 0.0,
            step_label: String::new(),
            installed_exe: String::new(),
            error_msg: String::new(),
        }));

        // Build a valid 3-entry ZIP where entry #2 is a subdirectory file that will collide with
        // a pre-existing regular file named `locales` to force a mid-extraction failure after
        // entry #0 (`singularity.exe`) has already overwritten an existing file and entry #1
        // (`new_file.bin`) has been newly created.
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("singularity.exe", opts).unwrap();
            zw.write_all(b"NEW-V2-EXE").unwrap();
            zw.start_file("new_file.bin", opts).unwrap();
            zw.write_all(b"NEW-FILE-CONTENT").unwrap();
            zw.start_file("locales/fr.pak", opts).unwrap();
            zw.write_all(b"PAK-fr").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_buf.into_inner();

        let out_dir = std::env::temp_dir().join(format!(
            "singularity_rollback_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&out_dir);
        std::fs::create_dir_all(&out_dir).unwrap();
        // Existing v1 binary that must be restored on failure
        std::fs::write(out_dir.join("singularity.exe"), b"OLD-V1-EXE").unwrap();
        // Blocking regular file at `locales` so creating directory `locales/` fails mid-extraction
        std::fs::write(out_dir.join("locales"), b"not-a-dir").unwrap();

        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
        let res = extract_zip_archive_to_dir(&mut archive, &out_dir, &prog, &|| {});
        assert!(res.is_err(), "mid-extraction failure must return Err");

        // Rollback must restore OLD-V1-EXE, delete newly created new_file.bin, and leave no .tmp files
        assert_eq!(
            std::fs::read(out_dir.join("singularity.exe")).unwrap(),
            b"OLD-V1-EXE",
            "existing singularity.exe must be restored after rollback"
        );
        assert!(
            !out_dir.join("new_file.bin").exists(),
            "partially extracted new_file.bin must be removed after rollback"
        );
        let leftover_tmps: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "rollback must leave zero staging/backup .tmp files behind"
        );
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn test_windows_extended_unc_and_device_paths_and_checked_cli_dir_args() {
        // Extended \\?\UNC\ share root and Win32 device namespace paths must be rejected
        assert!(validate_windows_install_dir_str(r"\\?\UNC\server\share", &[]).is_err());
        assert!(validate_windows_install_dir_str(r"\\?\UNC\server\share\Singularity\..", &[]).is_err());
        assert!(validate_windows_install_dir_str(r"\\?\UNC\server\share\Singularity", &[]).is_ok());
        assert!(validate_windows_install_dir_str(r"\\.\PhysicalDrive0", &[]).is_err());
        assert!(validate_windows_install_dir_str("C:\\Apps\\Singularity\0evil", &[]).is_err());

        // Checked CLI --dir parsing rejects missing or empty arguments
        let missing_val = vec!["setup".into(), "--dir".into()];
        assert!(parse_custom_dir_arg_checked(&missing_val).is_err());
        let empty_eq = vec!["setup".into(), "--dir=   ".into()];
        assert!(parse_custom_dir_arg_checked(&empty_eq).is_err());
        let valid_dir = vec!["setup".into(), "--dir".into(), "/opt/singularity".into()];
        assert_eq!(
            parse_custom_dir_arg_checked(&valid_dir).unwrap().as_deref(),
            Some("/opt/singularity")
        );
    }
}
