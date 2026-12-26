use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
#[cfg(not(target_os = "windows"))]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "windows")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[cfg(not(target_os = "windows"))]
use super::{atomic_write, UnixSealedMasterKey, UNIX_SEALED_KEY_MAGIC};
use super::{
    atomic_write_create_new, EncryptedTokensEnvelope, InterProcessFileLock,
    PersistedSyncChainRecord, SYNC_CHAIN_ENVELOPE_MAGIC,
};

pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_ref());
    inner.update(data);
    let inner_arr: [u8; 32] = inner.finalize().into();
    let inner_hash = Zeroizing::new(inner_arr);

    let mut outer = Sha256::new();
    outer.update(opad.as_ref());
    outer.update(inner_hash.as_ref());
    let out: [u8; 32] = outer.finalize().into();
    Zeroizing::new(out)
}

/// RFC 5869 HKDF-SHA256 (Extract + 32-byte Expand).
pub(super) fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(salt, ikm);
    let mut expand_in = Zeroizing::new(Vec::with_capacity(info.len() + 1));
    expand_in.extend_from_slice(info);
    expand_in.push(1u8);
    hmac_sha256(prk.as_ref(), &expand_in)
}

#[cfg(not(target_os = "windows"))]
fn inspect_and_tighten_secret_file(path: &Path, label: &str) -> Result<std::fs::Metadata, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular {} at {}", label, path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms)
                .map_err(|e| format!("Failed tightening permissions on {}: {}", path.display(), e))?;
        }
    }
    Ok(meta)
}

#[cfg(not(target_os = "windows"))]
pub(super) fn read_unix_kek_seed_file(seed_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let meta = inspect_and_tighten_secret_file(seed_path, "kek.seed")?;
    if meta.len() != 32 {
        return Err("Corrupted kek.seed length (expected 32 bytes)".to_string());
    }
    let file = std::fs::File::open(seed_path)
        .map_err(|e| format!("Failed reading {}: {}", seed_path.display(), e))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {}", seed_path.display(), e))?;
    if !fmeta.is_file() || fmeta.len() != 32 {
        return Err("Corrupted kek.seed length (expected 32 bytes)".to_string());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    file.take(33)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed reading {}: {}", seed_path.display(), e))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Corrupted kek.seed length (expected 32 bytes)".to_string())?;
    Ok(Zeroizing::new(arr))
}

/// Loads (or atomically creates with `0o600` permissions when `create_if_missing` is `true`) the
/// random 256-bit local KEK seed persisted at `<root_dir>/kek.seed`.
#[cfg(not(target_os = "windows"))]
pub(super) fn load_or_create_unix_kek_seed(
    root_dir: &Path,
    create_if_missing: bool,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let seed_path = root_dir.join("kek.seed");
    if seed_path.exists() || std::fs::symlink_metadata(&seed_path).is_ok() {
        return read_unix_kek_seed_file(&seed_path);
    }
    if !create_if_missing {
        return Err("Missing kek.seed required to unseal Unix master.key".into());
    }

    let mut fresh = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(fresh.as_mut());
    if !atomic_write_create_new(&seed_path, fresh.as_ref())? {
        return read_unix_kek_seed_file(&seed_path);
    }
    Ok(fresh)
}

/// Derives the Unix master-key wrapping KEK from the random `0o600` `kek.seed` secret combined
/// with per-envelope 256-bit `salt` and domain-separated `root_dir` via HKDF-SHA256 + Argon2id.
/// Never derives KEKs solely from world-readable machine/environment metadata.
#[cfg(not(target_os = "windows"))]
pub(super) fn derive_unix_sealed_kek(
    salt: &[u8; 32],
    root_dir: &Path,
    create_seed: bool,
    memory_kib: u32,
    iterations: u32,
) -> Result<singularity_vault::DerivedVaultKey, String> {
    let seed = load_or_create_unix_kek_seed(root_dir, create_seed)?;
    let mut info = Vec::with_capacity(64 + root_dir.as_os_str().len());
    info.extend_from_slice(b"Singularity-Unix-MasterKey-KEK-v3:");
    info.extend_from_slice(root_dir.to_string_lossy().as_bytes());
    let hkdf_ikm = hkdf_sha256(salt, seed.as_ref(), &info);
    let kdf_cfg = singularity_vault::Argon2idConfig {
        memory_kib,
        iterations,
        parallelism: 1,
    };
    singularity_vault::DerivedVaultKey::derive_argon2id(hkdf_ikm.as_ref(), salt, kdf_cfg)
        .map_err(|e| format!("Failed deriving Unix master KEK via Argon2id: {}", e))
}

#[cfg(not(target_os = "windows"))]
const LEGACY_UNIX_KEK_MEMORY_KIB: u32 = 4_096;
#[cfg(not(target_os = "windows"))]
const LEGACY_UNIX_KEK_ITERATIONS: u32 = 2;
#[cfg(not(target_os = "windows"))]
const NEW_UNIX_KEK_MEMORY_KIB: u32 = 19_456;
#[cfg(not(target_os = "windows"))]
const NEW_UNIX_KEK_ITERATIONS: u32 = 2;

#[cfg(not(target_os = "windows"))]
pub(super) fn unix_keyring_account_id(root_dir: &Path) -> String {
    let mut h = Sha256::new();
    h.update(root_dir.to_string_lossy().as_bytes());
    let digest = hex::encode(h.finalize());
    format!("roaming-master-{}", &digest[..16])
}

#[cfg(target_os = "macos")]
pub(super) fn resolve_macos_security_bin() -> Option<&'static Path> {
    let p = Path::new("/usr/bin/security");
    p.is_file().then_some(p)
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
pub(super) fn resolve_unix_secret_tool_bin() -> Option<&'static Path> {
    const CANDIDATES: &[&str] = &["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"];
    CANDIDATES.iter().map(Path::new).find(|p| p.is_file())
}

#[cfg(not(target_os = "windows"))]
pub(super) fn try_load_unix_keyring_key(root_dir: &Path) -> Option<Zeroizing<[u8; 32]>> {
    let account = unix_keyring_account_id(root_dir);
    #[cfg(target_os = "macos")]
    let out = {
        let bin = resolve_macos_security_bin()?;
        std::process::Command::new(bin)
            .args([
                "find-generic-password",
                "-s",
                "singularity-browser",
                "-a",
                &account,
                "-w",
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?
    };
    #[cfg(not(target_os = "macos"))]
    let out = {
        let bin = resolve_unix_secret_tool_bin()?;
        std::process::Command::new(bin)
            .args([
                "lookup",
                "service",
                "singularity-browser",
                "account",
                &account,
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?
    };

    let mut stdout = Zeroizing::new(out.stdout);
    if !out.status.success() {
        return None;
    }
    let raw = match String::from_utf8(std::mem::take(&mut *stdout)) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let _ = Zeroizing::new(e.into_bytes());
            return None;
        }
    };
    let decoded = Zeroizing::new(BASE64.decode(raw.trim()).ok()?);
    if decoded.len() != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    Some(key)
}

#[cfg(not(target_os = "windows"))]
pub(super) fn try_store_unix_keyring_key(root_dir: &Path, master_key: &[u8; 32]) -> bool {
    let account = unix_keyring_account_id(root_dir);
    let encoded = Zeroizing::new(BASE64.encode(master_key));
    #[cfg(target_os = "macos")]
    {
        let Some(bin) = resolve_macos_security_bin() else {
            return false;
        };
        // Pass the secret exclusively via interactive stdin (`security -i`) so the master key
        // NEVER appears in argv / `ps` process listings.
        let Ok(mut child) = std::process::Command::new(bin)
            .arg("-i")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            return false;
        };
        let cmd_line = Zeroizing::new(format!(
            "add-generic-password -U -s singularity-browser -a {} -w {}\n",
            account,
            encoded.as_str()
        ));
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(cmd_line.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
        let Ok(out) = child.wait_with_output() else {
            return false;
        };
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        out.status.success() && !stderr_text.contains("security:")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let Some(bin) = resolve_unix_secret_tool_bin() else {
            return false;
        };
        let Ok(mut child) = std::process::Command::new(bin)
            .args([
                "store",
                "--label=Singularity Browser Roaming Master Key",
                "service",
                "singularity-browser",
                "account",
                &account,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(encoded.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
        child.wait().is_ok_and(|s| s.success())
    }
}

pub(super) static MASTER_KEY_INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "windows")]
pub(super) fn read_dpapi_master_key(dpapi_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    const MAX_DPAPI_KEY_BYTES: u64 = 64 * 1024;
    // Fail closed if existing master.dpapi cannot be read or unprotected — NEVER silently overwrite!
    let meta = std::fs::symlink_metadata(dpapi_path)
        .map_err(|e| format!("Failed inspecting {}: {}", dpapi_path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular master.dpapi at {}",
            dpapi_path.display()
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_DPAPI_KEY_BYTES {
        return Err("Corrupted master.dpapi size".to_string());
    }
    let file = std::fs::File::open(dpapi_path)
        .map_err(|e| format!("Failed reading {}: {}", dpapi_path.display(), e))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {}", dpapi_path.display(), e))?;
    if !fmeta.is_file() || fmeta.len() == 0 || fmeta.len() > MAX_DPAPI_KEY_BYTES {
        return Err("Corrupted master.dpapi size".to_string());
    }
    let mut sealed = Vec::with_capacity((fmeta.len() as usize).min(MAX_DPAPI_KEY_BYTES as usize));
    file.take(MAX_DPAPI_KEY_BYTES + 1)
        .read_to_end(&mut sealed)
        .map_err(|e| format!("Failed reading {}: {}", dpapi_path.display(), e))?;
    if sealed.is_empty() || sealed.len() as u64 > MAX_DPAPI_KEY_BYTES {
        return Err("Corrupted master.dpapi size".to_string());
    }
    let unsealed = Zeroizing::new(dpapi_unprotect(&sealed)?);
    if unsealed.len() != 32 {
        return Err("Corrupted master.dpapi key length".to_string());
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&unsealed);
    Ok(arr)
}

#[cfg(not(target_os = "windows"))]
pub(super) fn read_unix_master_key(
    key_path: &Path,
    root_dir: &Path,
) -> Result<Zeroizing<[u8; 32]>, String> {
    const MAX_MASTER_KEY_BYTES: u64 = 64 * 1024;
    // Fail closed on existing key file — NEVER silently regenerate and destroy tokens.enc
    let meta = inspect_and_tighten_secret_file(key_path, "master.key")?;
    if meta.len() > MAX_MASTER_KEY_BYTES {
        return Err("Corrupted master.key exceeds maximum allowed size".to_string());
    }
    let file = std::fs::File::open(key_path)
        .map_err(|e| format!("Failed reading {}: {}", key_path.display(), e))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {}", key_path.display(), e))?;
    if !fmeta.is_file() || fmeta.len() > MAX_MASTER_KEY_BYTES {
        return Err("Corrupted master.key exceeds maximum allowed size".to_string());
    }
    let mut raw_bytes = Zeroizing::new(Vec::with_capacity(
        (fmeta.len() as usize).min(MAX_MASTER_KEY_BYTES as usize),
    ));
    file.take(MAX_MASTER_KEY_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("Failed reading {}: {}", key_path.display(), e))?;
    if raw_bytes.len() as u64 > MAX_MASTER_KEY_BYTES {
        return Err("Corrupted master.key exceeds maximum allowed size".to_string());
    }
    let raw = match String::from_utf8(std::mem::take(&mut *raw_bytes)) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let _ = Zeroizing::new(e.into_bytes());
            return Err("Corrupted master.key UTF-8 encoding".to_string());
        }
    };
    if let Ok(sealed) = serde_json::from_str::<UnixSealedMasterKey>(raw.trim()) {
        if sealed.magic != UNIX_SEALED_KEY_MAGIC {
            return Err("Unsupported Unix master.key magic header".into());
        }
        let memory_kib = sealed.kdf_memory_kib.unwrap_or(LEGACY_UNIX_KEK_MEMORY_KIB);
        let iterations = sealed.kdf_iterations.unwrap_or(LEGACY_UNIX_KEK_ITERATIONS);
        if !(4_096..=262_144).contains(&memory_kib) || !(1..=16).contains(&iterations) {
            return Err("Invalid master.key Argon2id parameters".into());
        }
        let salt_vec = BASE64
            .decode(&sealed.salt_b64)
            .map_err(|_| "Invalid master.key salt".to_string())?;
        let nonce_vec = BASE64
            .decode(&sealed.xnonce_b64)
            .map_err(|_| "Invalid master.key nonce".to_string())?;
        let ct = BASE64
            .decode(&sealed.ciphertext_b64)
            .map_err(|_| "Invalid master.key ciphertext".to_string())?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| "Invalid master.key salt length".to_string())?;
        let xnonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| "Invalid master.key nonce length".to_string())?;
        let kek = derive_unix_sealed_kek(&salt, root_dir, false, memory_kib, iterations)?;
        let pt = Zeroizing::new(
            kek.decrypt_xchacha20_poly1305(&ct, &xnonce, UNIX_SEALED_KEY_MAGIC.as_bytes())
                .map_err(|_| "Failed to unseal Unix master.key".to_string())?,
        );
        if pt.len() != 32 {
            return Err("Invalid unsealed master.key length".to_string());
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&pt);
        return Ok(arr);
    }

    // Legacy Base64 plaintext migration path (auto-re-seals to authenticated v3 Argon2id/HKDF envelope)
    let decoded = Zeroizing::new(
        BASE64
            .decode(raw.trim())
            .map_err(|_| "Corrupted master.key file".to_string())?,
    );
    if decoded.len() != 32 {
        return Err("Invalid legacy master.key length".to_string());
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    save_unix_sealed_master_key(key_path, root_dir, &arr)
        .map_err(|e| format!("Failed migrating legacy plaintext master.key to sealed v3 envelope: {}", e))?;
    Ok(arr)
}

#[cfg(target_os = "windows")]
pub(super) fn collect_windows_dynamic_entropy(out: &mut Vec<u8>) {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
    }

    let mut qpc: i64 = 0;
    if unsafe { QueryPerformanceCounter(&mut qpc) } != 0 {
        out.extend_from_slice(&qpc.to_le_bytes());
    }
    qpc.zeroize();

    let mut mem = MemoryStatusEx {
        dw_length: core::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
        out.extend_from_slice(&mem.dw_memory_load.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_phys.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_phys.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_page_file.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_page_file.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_virtual.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_virtual.to_le_bytes());
    }
    mem.dw_memory_load.zeroize();
    mem.ull_total_phys.zeroize();
    mem.ull_avail_phys.zeroize();
    mem.ull_total_page_file.zeroize();
    mem.ull_avail_page_file.zeroize();
    mem.ull_total_virtual.zeroize();
    mem.ull_avail_virtual.zeroize();
    mem.ull_avail_extended_virtual.zeroize();
}

pub(super) fn sample_dir_entropy_bounded(
    dir: &Path,
    hasher: &mut Sha256,
    max_entries: usize,
    deadline: Instant,
) -> u32 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count: u32 = 0;
    for ent in entries.take(max_entries) {
        if Instant::now() >= deadline {
            break;
        }
        if let Ok(entry) = ent {
            count = count.saturating_add(1);
            let name = entry.file_name();
            let lossy = name.to_string_lossy();
            hasher.update((lossy.len() as u32).to_le_bytes());
            hasher.update(lossy.as_bytes());
        }
    }
    count
}

/// Derives a fresh 256-bit roaming master key using a hybrid RFC 5869 `HKDF-SHA256` construction
/// combining:
/// - **256 bits of `OsRng`** (`BCryptGenRandom` on Windows / OS hardware CSPRNG) as IKM, and
/// - A dynamic installation-time entropy salt containing a fresh 128-bit `OsRng` nonce, exact
///   nanosecond `SystemTime::now()`, high-precision `Instant::now()` elapsed nanoseconds + atomic
///   sequence counter, Windows `QueryPerformanceCounter` & `GlobalMemoryStatusEx` (free/total
///   physical RAM and pagefile), `std::process::id()`, stack ASLR address, and fast bounded
///   directory entry sampling of `%LOCALAPPDATA%` / `%TEMP%`.
///
/// Never replaces `OsRng` with weak metrics alone; every intermediate buffer is zeroized on drop.
pub fn derive_hybrid_dynamic_master_key() -> Zeroizing<[u8; 32]> {
    static START_INSTANT: OnceLock<Instant> = OnceLock::new();
    static KEY_DERIVE_COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut os_ikm = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(os_ikm.as_mut());

    let mut os_salt_nonce = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(os_salt_nonce.as_mut());

    let mut dynamic_entropy = Zeroizing::new(Vec::with_capacity(256));
    dynamic_entropy.extend_from_slice(os_salt_nonce.as_ref());

    let wall_nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dynamic_entropy.extend_from_slice(&wall_nanos.to_le_bytes());

    let mono_nanos: u128 = START_INSTANT.get_or_init(Instant::now).elapsed().as_nanos();
    dynamic_entropy.extend_from_slice(&mono_nanos.to_le_bytes());

    let seq: u64 = KEY_DERIVE_COUNTER.fetch_add(1, Ordering::Relaxed);
    dynamic_entropy.extend_from_slice(&seq.to_le_bytes());

    dynamic_entropy.extend_from_slice(&std::process::id().to_le_bytes());

    let stack_probe: u8 = 0;
    let stack_addr: u64 = (&stack_probe as *const u8 as usize) as u64;
    dynamic_entropy.extend_from_slice(&stack_addr.to_le_bytes());

    #[cfg(target_os = "windows")]
    collect_windows_dynamic_entropy(&mut dynamic_entropy);

    // Bounded non-blocking directory sampling (max 128 entries/dir, 10ms total budget).
    let deadline = Instant::now() + Duration::from_millis(10);
    let mut dir_hasher = Sha256::new();
    #[cfg(target_os = "windows")]
    let sample_dirs: [Option<PathBuf>; 2] = [
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        std::env::var_os("TEMP")
            .or_else(|| std::env::var_os("TMP"))
            .map(PathBuf::from)
            .or_else(|| Some(std::env::temp_dir())),
    ];
    #[cfg(not(target_os = "windows"))]
    let sample_dirs: [Option<PathBuf>; 2] = [
        std::env::var_os("XDG_DATA_HOME")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from),
        Some(std::env::temp_dir()),
    ];
    for maybe_dir in sample_dirs.into_iter().flatten() {
        let count = sample_dir_entropy_bounded(&maybe_dir, &mut dir_hasher, 128, deadline);
        dynamic_entropy.extend_from_slice(&count.to_le_bytes());
    }
    let dir_digest_arr: [u8; 32] = dir_hasher.finalize().into();
    let dir_digest = Zeroizing::new(dir_digest_arr);
    dynamic_entropy.extend_from_slice(dir_digest.as_ref());

    const HYBRID_KEY_INFO: &[u8] = b"Singularity-Roaming-Hybrid-MasterKey-v4";
    let mut derived = Zeroizing::new([0u8; 32]);
    if singularity_vault::hkdf_sha256(
        dynamic_entropy.as_ref(),
        os_ikm.as_ref(),
        HYBRID_KEY_INFO,
        derived.as_mut(),
    )
    .is_err()
    {
        derived = hkdf_sha256(dynamic_entropy.as_ref(), os_ikm.as_ref(), HYBRID_KEY_INFO);
    }
    derived
}

pub(super) fn load_or_create_master_key(root_dir: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    // Lock-free fast path on Windows: once `master.dpapi` is atomically committed on disk, it is
    // immutable; unseal via DPAPI outside `MASTER_KEY_INIT_LOCK` and `.keyring.lock`.
    // Any read/unseal failure falls through to the serialized fail-closed path below.
    #[cfg(target_os = "windows")]
    {
        let dpapi_path = root_dir.join("master.dpapi");
        if dpapi_path.is_file() {
            if let Ok(key) = read_dpapi_master_key(&dpapi_path) {
                return Ok(key);
            }
        }
    }

    let _guard = MASTER_KEY_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _file_lock = InterProcessFileLock::acquire(&root_dir.join(".keyring.lock"))?;
    let tokens_exist = root_dir.join("tokens.enc").exists()
        || root_dir.join("tokens.enc.bak").exists()
        || root_dir.join("tokens.pre-update.enc").exists()
        || root_dir.join("sync_chain.enc").exists();

    #[cfg(target_os = "windows")]
    {
        let dpapi_path = root_dir.join("master.dpapi");
        if dpapi_path.exists() {
            return read_dpapi_master_key(&dpapi_path);
        }
        if tokens_exist {
            return Err(
                "Refusing to regenerate master.dpapi while encrypted tokens.enc already exists."
                    .into(),
            );
        }

        let fresh_key = derive_hybrid_dynamic_master_key();
        let sealed = dpapi_protect(fresh_key.as_ref())?;
        if !atomic_write_create_new(&dpapi_path, &sealed)? {
            return read_dpapi_master_key(&dpapi_path);
        }
        Ok(fresh_key)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let key_path = root_dir.join("master.key");
        let key_entry_present =
            key_path.exists() || std::fs::symlink_metadata(&key_path).is_ok();
        if !key_entry_present {
            if let Some(keyring_key) = try_load_unix_keyring_key(root_dir) {
                return Ok(keyring_key);
            }
            if tokens_exist {
                return Err(
                    "OS keyring unavailable or locked while encrypted tokens.enc already exists; refusing to generate a replacement master key."
                        .into(),
                );
            }
        }
        if key_entry_present {
            return read_unix_master_key(&key_path, root_dir);
        }

        let fresh_key = derive_hybrid_dynamic_master_key();
        // Prefer OS keyring (GNOME Keyring / KWallet via verified absolute secret-tool path or
        // macOS Keychain via /usr/bin/security -i stdin); fail closed without keyring unless
        // explicitly opted in for headless environments.
        if try_store_unix_keyring_key(root_dir, &fresh_key) {
            return Ok(fresh_key);
        }
        if std::env::var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK").as_deref() != Ok("1")
            && !cfg!(test)
        {
            return Err(
                "OS keyring unavailable; refusing insecure co-located kek.seed/master.key fallback (set SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK=1 only for headless environments)."
                    .into(),
            );
        }
        let encoded = encode_unix_sealed_master_key(root_dir, &fresh_key)?;
        if !atomic_write_create_new(&key_path, &encoded)? {
            return read_unix_master_key(&key_path, root_dir);
        }
        Ok(fresh_key)
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn encode_unix_sealed_master_key(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 32];
    let mut xnonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut xnonce);
    let kek = derive_unix_sealed_kek(
        &salt,
        root_dir,
        true,
        NEW_UNIX_KEK_MEMORY_KIB,
        NEW_UNIX_KEK_ITERATIONS,
    )?;
    let ct = kek
        .encrypt_xchacha20_poly1305(
            master_key.as_ref(),
            &xnonce,
            UNIX_SEALED_KEY_MAGIC.as_bytes(),
        )
        .map_err(|_| "Failed to seal Unix master.key".to_string())?;
    let env = UnixSealedMasterKey {
        magic: UNIX_SEALED_KEY_MAGIC.to_string(),
        salt_b64: BASE64.encode(salt),
        xnonce_b64: BASE64.encode(xnonce),
        ciphertext_b64: BASE64.encode(ct),
        kdf_memory_kib: Some(NEW_UNIX_KEK_MEMORY_KIB),
        kdf_iterations: Some(NEW_UNIX_KEK_ITERATIONS),
    };
    serde_json::to_vec_pretty(&env).map_err(|e| format!("Failed serializing master.key: {}", e))
}

#[cfg(not(target_os = "windows"))]
pub(super) fn save_unix_sealed_master_key(
    key_path: &Path,
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<(), String> {
    let encoded = encode_unix_sealed_master_key(root_dir, master_key)?;
    atomic_write(key_path, &encoded)
}

#[cfg(target_os = "windows")]
const DPAPI_ENTROPY: &[u8] = b"Singularity-Roaming-DPAPI-Entropy-v3";

#[cfg(target_os = "windows")]
#[repr(C)]
struct CryptoApiBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(target_os = "windows")]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const CryptoApiBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const CryptoApiBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

#[cfg(target_os = "windows")]
pub(super) fn dpapi_protect(secret: &[u8]) -> Result<Vec<u8>, String> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let cb_data = u32::try_from(secret.len())
        .map_err(|_| "Secret exceeds Windows DPAPI maximum length".to_string())?;
    // `CryptProtectData` treats `pDataIn` and `pOptionalEntropy` strictly as read-only inputs;
    // passing pointers directly avoids extra heap copies of secret key material.
    let data_in = CryptoApiBlob {
        cb_data,
        pb_data: secret.as_ptr() as *mut u8,
    };
    let entropy = CryptoApiBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CryptoApiBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            core::ptr::null(),
            &entropy,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    if ok == 0 || data_out.pb_data.is_null() {
        return Err("Windows DPAPI CryptProtectData failed".into());
    }

    let out_slice =
        unsafe { core::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize) };
    let result = out_slice.to_vec();
    unsafe {
        LocalFree(data_out.pb_data as *mut core::ffi::c_void);
    }
    Ok(result)
}

#[cfg(target_os = "windows")]
pub(super) fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    if sealed.is_empty() {
        return Err("Sealed DPAPI payload is empty".into());
    }
    let cb_data = u32::try_from(sealed.len())
        .map_err(|_| "Sealed payload exceeds Windows DPAPI maximum length".to_string())?;
    let data_in = CryptoApiBlob {
        cb_data,
        pb_data: sealed.as_ptr() as *mut u8,
    };
    let entropy = CryptoApiBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CryptoApiBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            core::ptr::null_mut(),
            &entropy,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    if ok == 0 || data_out.pb_data.is_null() {
        return Err("Windows DPAPI CryptUnprotectData failed".into());
    }

    let out_slice =
        unsafe { core::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize) };
    let result = out_slice.to_vec();
    // Volatile zeroize prevents compiler dead-store elimination before LocalFree
    out_slice.zeroize();
    unsafe {
        LocalFree(data_out.pb_data as *mut core::ffi::c_void);
    }
    Ok(result)
}

const MAX_SYNC_CHAIN_ENVELOPE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct EncryptedTokensEnvelopeRef<'a> {
    magic: &'a str,
    xnonce_base64: &'a str,
    ciphertext_base64: &'a str,
}

pub(super) fn encode_aead_envelope<T: Serialize>(
    value: &T,
    magic: &str,
    master_key: &[u8; 32],
    plaintext_cap: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key));
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let xnonce = XNonce::from_slice(&nonce_bytes);

    let mut plaintext = Zeroizing::new(Vec::with_capacity(plaintext_cap));
    serde_json::to_writer(&mut *plaintext, value)
        .map_err(|e| format!("{} serialization error: {}", label, e))?;

    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: magic.as_bytes(),
            },
        )
        .map_err(|_| format!("XChaCha20-Poly1305 {} encryption failed", label))?;
    drop(plaintext);

    let xnonce_b64 = BASE64.encode(nonce_bytes);
    let ciphertext_b64 = BASE64.encode(&ciphertext);
    let env = EncryptedTokensEnvelopeRef {
        magic,
        xnonce_base64: &xnonce_b64,
        ciphertext_base64: &ciphertext_b64,
    };
    let mut encoded = Vec::with_capacity(
        176usize.saturating_add(ciphertext.len().saturating_mul(4) / 3),
    );
    serde_json::to_writer(&mut encoded, &env)
        .map_err(|e| format!("{} envelope serialization error: {}", label, e))?;
    Ok(encoded)
}

pub(super) fn load_aead_envelope_from_path<T: DeserializeOwned>(
    path: &Path,
    master_key: &[u8; 32],
    expected_magic: &str,
    max_bytes: u64,
    label: &str,
) -> Result<T, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular {} at {}", label, path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("{} exceeds maximum allowed size", label));
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {}", path.display(), e))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(format!("{} exceeds maximum allowed size", label));
    }
    let mut raw = Vec::with_capacity((fmeta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > max_bytes {
        return Err(format!("{} exceeds maximum allowed size", label));
    }
    let env: EncryptedTokensEnvelope =
        serde_json::from_slice(&raw).map_err(|_| format!("Invalid {} envelope", label))?;
    if env.magic != expected_magic {
        return Err(format!("Unsupported {} magic header", label));
    }

    let mut nonce_buf = [0u8; 36];
    let nonce_len = if env.xnonce_base64.len() <= 44 {
        BASE64
            .decode_slice(&env.xnonce_base64, &mut nonce_buf)
            .map_err(|_| format!("Invalid {} nonce base64", label))?
    } else {
        return Err(format!("Invalid {} XNonce length", label));
    };
    if nonce_len != 24 {
        return Err(format!("Invalid {} XNonce length", label));
    }
    let nonce_arr: [u8; 24] = nonce_buf[..24]
        .try_into()
        .map_err(|_| format!("Invalid {} XNonce length", label))?;
    let ciphertext = BASE64
        .decode(&env.ciphertext_base64)
        .map_err(|_| format!("Invalid {} ciphertext base64", label))?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: env.magic.as_bytes(),
                },
            )
            .map_err(|_| format!("AEAD authentication failed for {}", label))?,
    );

    serde_json::from_slice::<T>(&plaintext)
        .map_err(|_| format!("Malformed decrypted {} payload", label))
}

pub(super) fn encode_sync_chain_envelope(
    record: &PersistedSyncChainRecord,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    encode_aead_envelope(record, SYNC_CHAIN_ENVELOPE_MAGIC, master_key, 512, "sync_chain.enc")
}

pub(super) fn load_encrypted_sync_chain_from_path(
    path: &Path,
    master_key: &[u8; 32],
) -> Result<PersistedSyncChainRecord, String> {
    load_aead_envelope_from_path(
        path,
        master_key,
        SYNC_CHAIN_ENVELOPE_MAGIC,
        MAX_SYNC_CHAIN_ENVELOPE_BYTES,
        "sync_chain.enc",
    )
}

