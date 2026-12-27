//! Real Mullvad VPN desktop CLI controller (`mullvad.exe` / `mullvad`), Chromium CEF live proxy
//! configuration builder, and lightweight split-tunneled loopback direct-bypass proxy helper so
//! users can:
//! 1. Connect, disconnect, check live status, and change locations of their local Mullvad VPN
//!    directly from Singularity.
//! 2. Exclude specific websites (`netflix.com`, banking sites, etc.) from Mullvad VPN via a
//!    dedicated split-tunneled helper process (`mullvad-direct-proxy.exe`) + live Chromium CEF
//!    PAC routing, without breaking native WireGuard speed for all other tabs.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use subtle::ConstantTimeEq;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Live Chromium CEF `"proxy"` preference specification applied to `RequestContext` without restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CefProxySpec {
    /// Use Windows/OS default network routing (direct through native Mullvad WireGuard if active).
    System,
    /// Fixed proxy server (e.g. `socks5://10.64.0.1:1080`) with semicolon-delimited bypass list.
    FixedServers { server: String, bypass_list: String },
    /// Dynamic PAC script (`data:application/x-ns-proxy-autoconfig;charset=utf-8,...`) routing
    /// excluded domains to the split-tunneled direct-bypass loopback proxy and all other sites
    /// through Mullvad.
    PacScript { pac_url: String },
}

pub type CefProxyHook = Arc<dyn Fn(CefProxySpec) + Send + Sync>;

static CEF_PROXY_HOOK: OnceLock<Mutex<Option<CefProxyHook>>> = OnceLock::new();
static LAST_DISPATCHED_PROXY_SPEC: OnceLock<Mutex<Option<CefProxySpec>>> = OnceLock::new();

pub fn register_cef_proxy_hook(hook: CefProxyHook) {
    let lock = CEF_PROXY_HOOK.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(hook);
    }
}

pub fn dispatch_cef_proxy_spec(spec: CefProxySpec) {
    let last_lock = LAST_DISPATCHED_PROXY_SPEC.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = last_lock.lock() {
        *g = Some(spec.clone());
    }
    let hook = CEF_PROXY_HOOK
        .get()
        .and_then(|m| m.lock().ok().and_then(|g| g.clone()));
    if let Some(cb) = hook {
        cb(spec);
    }
}

pub fn last_dispatched_proxy_spec() -> Option<CefProxySpec> {
    LAST_DISPATCHED_PROXY_SPEC
        .get()
        .and_then(|m| m.lock().ok().and_then(|g| g.clone()))
}

/// Parsed live state returned by the local Mullvad VPN CLI (`mullvad status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MullvadCliStatus {
    pub cli_found: bool,
    pub cli_path: Option<String>,
    /// One of: `"connected"`, `"connecting"`, `"disconnected"`, `"blocked"`, `"unavailable"`.
    pub state: String,
    pub connected: bool,
    pub relay: Option<String>,
    pub location: Option<String>,
    pub ipv4: Option<String>,
    pub raw_status: String,
}

impl MullvadCliStatus {
    pub fn unavailable(cli_found: bool, cli_path: Option<String>, reason: &str) -> Self {
        Self {
            cli_found,
            cli_path,
            state: "unavailable".to_string(),
            connected: false,
            relay: None,
            location: None,
            ipv4: None,
            raw_status: reason.to_string(),
        }
    }
}

/// Live status of Singularity's split-tunnel bypass runtime & CEF proxy routing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MullvadBypassRuntimeReport {
    pub direct_proxy_active: bool,
    pub direct_proxy_port: Option<u16>,
    pub split_tunnel_registered: bool,
    pub bypass_domains_count: usize,
    pub cef_proxy_mode: String,
    pub warning: Option<String>,
}

/// Locates the official Mullvad VPN CLI executable (`mullvad.exe` on Windows, `mullvad` on Unix).
pub fn find_mullvad_cli_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut bases: Vec<PathBuf> = Vec::with_capacity(4);
        if let Ok(pf) = std::env::var("ProgramFiles") {
            if !pf.trim().is_empty() {
                bases.push(PathBuf::from(pf));
            }
        }
        if bases.is_empty() {
            bases.push(PathBuf::from(r"C:\Program Files"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            if !pf86.trim().is_empty() {
                bases.push(PathBuf::from(pf86));
            }
        }
        for base in bases {
            let cli = base
                .join("Mullvad VPN")
                .join("resources")
                .join("mullvad.exe");
            if cli.is_file() {
                return Some(cli);
            }
            let alt = base.join("Mullvad VPN").join("mullvad.exe");
            if alt.is_file() {
                return Some(alt);
            }
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let candidate = dir.join("mullvad.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        for p in [
            "/usr/bin/mullvad",
            "/usr/local/bin/mullvad",
            "/Applications/Mullvad VPN.app/Contents/Resources/mullvad",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let candidate = dir.join("mullvad");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

/// Validates a Mullvad CLI location token (`fr`, `ch`, `se-got`, `fr-par-wg-001`, etc.)
/// strictly to prevent flag injection or malformed CLI arguments.
pub fn sanitize_mullvad_cli_location(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "auto" || trimmed == "any" {
        return Some(Vec::new());
    }
    let parts: Vec<String> = trimmed
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    for part in &parts {
        if part.len() < 2
            || part.len() > 48
            || part.starts_with('-')
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(parts)
}

/// Parses both legacy single-line (`Connected to fr-par-wg-001 in Paris, France`) and modern
/// multi-line (`Connected\n  Relay: fr-par-wg-001\n  Visible location: France, Paris. IPv4: ...`)
/// `mullvad status` CLI output into a structured [`MullvadCliStatus`].
pub fn parse_mullvad_status_output(raw: &str, cli_path: Option<String>) -> MullvadCliStatus {
    let cleaned_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let first = cleaned_lines.first().copied().unwrap_or("");
    let lower_first = first.to_ascii_lowercase();

    let mut relay: Option<String> = None;
    let mut location: Option<String> = None;
    let mut ipv4: Option<String> = None;

    let (state, connected) = if lower_first.starts_with("connected") {
        // Legacy format: "Connected to fr-par-wg-001 in Paris, France"
        if let Some(rest) = first
            .strip_prefix("Connected to ")
            .or_else(|| first.strip_prefix("connected to "))
        {
            if let Some((r, loc)) = rest.split_once(" in ") {
                let r_trim = r.trim();
                let loc_trim = loc.trim();
                if !r_trim.is_empty() {
                    relay = Some(r_trim.to_string());
                }
                if !loc_trim.is_empty() {
                    location = Some(loc_trim.to_string());
                }
            } else if !rest.trim().is_empty() {
                relay = Some(rest.trim().to_string());
            }
        }
        ("connected".to_string(), true)
    } else if lower_first.starts_with("connecting") || lower_first.starts_with("reconnecting") {
        ("connecting".to_string(), false)
    } else if lower_first.starts_with("disconnected") {
        ("disconnected".to_string(), false)
    } else if lower_first.starts_with("blocked") {
        ("blocked".to_string(), false)
    } else {
        ("unavailable".to_string(), false)
    };

    for line in cleaned_lines.iter().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if kl == "relay" && relay.is_none() {
                relay = Some(val.to_string());
            } else if kl == "visible location" {
                // Format: "France, Paris. IPv4: 185.213.154.68"
                if let Some((loc_part, ip_part)) = val.split_once("IPv4:") {
                    let loc_clean = loc_part.trim().trim_end_matches('.').trim();
                    if !loc_clean.is_empty() {
                        location = Some(loc_clean.to_string());
                    }
                    let ip_clean = ip_part
                        .trim()
                        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !ip_clean.is_empty() {
                        ipv4 = Some(ip_clean.to_string());
                    }
                } else {
                    location = Some(val.trim_end_matches('.').trim().to_string());
                }
            } else if kl == "ipv4" && ipv4.is_none() {
                ipv4 = Some(val.to_string());
            }
        }
    }

    let raw_status = cleaned_lines
        .iter()
        .take(3)
        .copied()
        .collect::<Vec<_>>()
        .join(" · ");

    MullvadCliStatus {
        cli_found: true,
        cli_path,
        state,
        connected,
        relay,
        location,
        ipv4,
        raw_status,
    }
}

fn run_mullvad_cli_command(cli_path: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut cmd = Command::new(cli_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch Mullvad CLI: {e}"))?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out_buf = Vec::new();
                let mut err_buf = Vec::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_end(&mut out_buf);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_end(&mut err_buf);
                }
                let stdout_str = String::from_utf8_lossy(&out_buf).trim().to_string();
                let stderr_str = String::from_utf8_lossy(&err_buf).trim().to_string();
                if status.success() {
                    return Ok(if stdout_str.is_empty() {
                        stderr_str
                    } else {
                        stdout_str
                    });
                }
                let detail = if !stderr_str.is_empty() {
                    stderr_str
                } else if !stdout_str.is_empty() {
                    stdout_str
                } else {
                    format!("exit code {:?}", status.code())
                };
                return Err(detail);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Mullvad CLI timed out (is Mullvad VPN service running?)".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed waiting for Mullvad CLI: {e}"));
            }
        }
    }
}

/// Queries live Mullvad VPN daemon status via `mullvad status`.
pub fn query_mullvad_cli_status() -> MullvadCliStatus {
    let Some(cli) = find_mullvad_cli_path() else {
        return MullvadCliStatus::unavailable(false, None, "Mullvad VPN CLI not installed");
    };
    let cli_str = cli.to_string_lossy().into_owned();
    match run_mullvad_cli_command(&cli, &["status"], Duration::from_secs(3)) {
        Ok(out) => parse_mullvad_status_output(&out, Some(cli_str)),
        Err(err) => MullvadCliStatus::unavailable(true, Some(cli_str), &err),
    }
}

/// Connects the local Mullvad VPN daemon via `mullvad connect` (and optionally switches location first).
pub fn connect_mullvad_cli(location: Option<&str>) -> Result<MullvadCliStatus, String> {
    let cli = find_mullvad_cli_path()
        .ok_or_else(|| "Mullvad VPN CLI not found on this PC. Install Mullvad VPN desktop app first.".to_string())?;
    let cli_str = cli.to_string_lossy().into_owned();

    if let Some(raw_loc) = location {
        let parts = sanitize_mullvad_cli_location(raw_loc)
            .ok_or_else(|| "Invalid Mullvad location code (expected e.g. fr, ch, de, us).".to_string())?;
        if !parts.is_empty() {
            let mut relay_args: Vec<&str> = vec!["relay", "set", "location"];
            for p in &parts {
                relay_args.push(p.as_str());
            }
            run_mullvad_cli_command(&cli, &relay_args, Duration::from_secs(4))
                .map_err(|e| format!("Failed to set Mullvad location: {e}"))?;
        }
    }

    run_mullvad_cli_command(&cli, &["connect"], Duration::from_secs(5))
        .map_err(|e| format!("Failed to connect Mullvad VPN: {e}"))?;

    // Briefly poll `mullvad status` so the UI immediately sees Connected/Connecting.
    let mut latest = MullvadCliStatus::unavailable(true, Some(cli_str.clone()), "Connecting...");
    for attempt in 0..8 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(180));
        }
        if let Ok(out) = run_mullvad_cli_command(&cli, &["status"], Duration::from_secs(2)) {
            latest = parse_mullvad_status_output(&out, Some(cli_str.clone()));
            if latest.connected {
                break;
            }
        }
    }
    Ok(latest)
}

/// Disconnects the local Mullvad VPN daemon via `mullvad disconnect`.
pub fn disconnect_mullvad_cli() -> Result<MullvadCliStatus, String> {
    let cli = find_mullvad_cli_path()
        .ok_or_else(|| "Mullvad VPN CLI not found on this PC.".to_string())?;
    let cli_str = cli.to_string_lossy().into_owned();

    run_mullvad_cli_command(&cli, &["disconnect"], Duration::from_secs(5))
        .map_err(|e| format!("Failed to disconnect Mullvad VPN: {e}"))?;

    let mut latest = MullvadCliStatus::unavailable(true, Some(cli_str.clone()), "Disconnected");
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        if let Ok(out) = run_mullvad_cli_command(&cli, &["status"], Duration::from_secs(2)) {
            latest = parse_mullvad_status_output(&out, Some(cli_str.clone()));
            if latest.state == "disconnected" {
                break;
            }
        }
    }
    Ok(latest)
}

/// Registers the dedicated direct-bypass proxy executable (Windows) or PID (Linux) with Mullvad's
/// native split-tunnel driver so connections opened by the helper exit through the real ISP NIC.
pub fn ensure_mullvad_split_tunnel_app(helper_exe: &Path, helper_pid: Option<u32>) -> Result<bool, String> {
    let Some(cli) = find_mullvad_cli_path() else {
        return Ok(false);
    };
    #[cfg(target_os = "windows")]
    {
        let _ = helper_pid;
        let _ = run_mullvad_cli_command(&cli, &["split-tunnel", "set", "on"], Duration::from_secs(3));
        let path_str = helper_exe.to_string_lossy().into_owned();
        match run_mullvad_cli_command(
            &cli,
            &["split-tunnel", "app", "add", path_str.as_str()],
            Duration::from_secs(4),
        ) {
            Ok(_) => Ok(true),
            Err(err) => {
                // Mullvad CLI may return a benign "already added" message on repeat invocations.
                if err.to_ascii_lowercase().contains("already") {
                    Ok(true)
                } else {
                    Err(err)
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = helper_exe;
        if let Some(pid) = helper_pid {
            let pid_s = pid.to_string();
            match run_mullvad_cli_command(
                &cli,
                &["split-tunnel", "add", pid_s.as_str()],
                Duration::from_secs(3),
            ) {
                Ok(_) => Ok(true),
                Err(err) => Err(err),
            }
        } else {
            Ok(false)
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (cli, helper_exe, helper_pid);
        Ok(false)
    }
}

/// Normalizes a domain rule for split-tunnel bypass matching (strips scheme, path, port, leading `*.`).
pub fn normalize_bypass_domain_rule(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once('?') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once('#') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    while let Some(stripped) = s.strip_prefix("*.") {
        s = stripped.to_string();
    }
    let clean = s.trim_matches('.').to_string();
    if clean.len() < 3
        || clean.len() > 253
        || !clean.contains('.')
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(clean)
}

/// Returns `true` if `host` exactly matches or is a subdomain of any normalized bypass domain.
pub fn host_matches_bypass_allowlist(host: &str, domains: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    for raw in domains {
        let Some(d) = normalize_bypass_domain_rule(raw) else {
            continue;
        };
        if h == d {
            return true;
        }
        if h.len() > d.len()
            && h.ends_with(&d)
            && h.as_bytes()[h.len() - d.len() - 1] == b'.'
        {
            return true;
        }
    }
    false
}

fn percent_encode_pac_js(js: &str) -> String {
    let mut out = String::with_capacity(js.len() + 64);
    for b in js.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{:02X}", b);
            }
        }
    }
    out
}

/// Builds a deterministic Chromium CEF [`CefProxySpec`] for the active Mullvad link & exclusion list.
///
/// - When `bypass_domains` is non-empty AND `direct_proxy_port` is active: generates a `pac_script`
///   data URL that routes excluded domains (and their subdomains) through `PROXY 127.0.0.1:<port>`
///   (the split-tunneled helper exiting via the real ISP NIC), loopback directly, and all other
///   traffic through Mullvad (`SOCKS5 10.64.0.1:1080` fail-closed if `mullvad_linked`, else `DIRECT`
///   through Mullvad's native OS WireGuard tunnel).
/// - When `mullvad_linked` is true without a direct proxy port: uses `fixed_servers`
///   `socks5://10.64.0.1:1080` with `bypass_list` containing loopback + excluded domains.
/// - Otherwise returns [`CefProxySpec::System`].
pub fn build_mullvad_cef_proxy_spec(
    mullvad_linked: bool,
    bypass_domains: &[String],
    direct_proxy_port: Option<u16>,
) -> CefProxySpec {
    let clean_domains: Vec<String> = bypass_domains
        .iter()
        .filter_map(|d| normalize_bypass_domain_rule(d))
        .collect();

    if !clean_domains.is_empty() {
        if let Some(port) = direct_proxy_port {
            let domains_json =
                serde_json::to_string(&clean_domains).unwrap_or_else(|_| "[]".to_string());
            let default_route = if mullvad_linked {
                "SOCKS5 10.64.0.1:1080"
            } else {
                "DIRECT"
            };
            let pac_js = format!(
                "function FindProxyForURL(url,host){{var h=String(host||'').toLowerCase().replace(/\\.$/,'');if(!h||h==='localhost'||h==='127.0.0.1'||h==='::1'||h==='[::1]'||isPlainHostName(h))return 'DIRECT';var exc={};for(var i=0;i<exc.length;i++){{var d=exc[i];if(h===d||(h.length>d.length&&h.slice(-(d.length+1))==='.'+d))return 'PROXY 127.0.0.1:{}; DIRECT';}}return '{}';}}",
                domains_json, port, default_route
            );
            return CefProxySpec::PacScript {
                pac_url: format!(
                    "data:application/x-ns-proxy-autoconfig;charset=utf-8,{}",
                    percent_encode_pac_js(&pac_js)
                ),
            };
        }
    }

    if mullvad_linked {
        let mut bypass_entries = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "[::1]".to_string(),
            "<local>".to_string(),
        ];
        for d in &clean_domains {
            bypass_entries.push(d.clone());
            bypass_entries.push(format!("*.{d}"));
        }
        return CefProxySpec::FixedServers {
            server: "socks5://10.64.0.1:1080".to_string(),
            bypass_list: bypass_entries.join(";"),
        };
    }

    CefProxySpec::System
}

struct DirectProxyHandle {
    child: Child,
    port: u16,
    auth_token: String,
    split_tunnel_registered: bool,
    helper_exe: PathBuf,
}

static DIRECT_PROXY_MANAGER: OnceLock<Mutex<Option<DirectProxyHandle>>> = OnceLock::new();

fn unique_sibling_tmp_path(target: &Path) -> PathBuf {
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mullvad");
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(
        ".{}.{}.{}.tmp",
        base,
        std::process::id(),
        hex::encode(rnd)
    ))
}

fn allowlist_file_path(root_dir: &Path) -> PathBuf {
    root_dir.join("mullvad_bypass_allowlist.json")
}

fn write_allowlist_file(root_dir: &Path, domains: &[String]) -> Result<PathBuf, String> {
    let clean: Vec<String> = domains
        .iter()
        .filter_map(|d| normalize_bypass_domain_rule(d))
        .collect();
    let path = allowlist_file_path(root_dir);
    let json = serde_json::to_string(&clean).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root_dir).map_err(|e| format!("create_dir_all failed: {e}"))?;
    let tmp = unique_sibling_tmp_path(&path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("Failed creating allowlist temp file: {e}"))?;
    if let Err(e) = f.write_all(json.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed writing allowlist temp file: {e}"));
    }
    drop(f);
    if let Err(e) = crate::common::rename_with_windows_retry(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed committing allowlist file: {e}"));
    }
    Ok(path)
}

/// Atomically copies `src` over `dst` unless `dst` already is an up-to-date copy.
#[cfg(target_os = "windows")]
fn copy_helper_file_if_changed(src: &Path, dst: &Path) -> Result<(), String> {
    if let (Ok(src_m), Ok(dst_m)) = (std::fs::metadata(src), std::fs::metadata(dst)) {
        if src_m.len() == dst_m.len()
            && src_m.modified().is_ok()
            && src_m.modified().ok() == dst_m.modified().ok()
        {
            return Ok(());
        }
    }
    let tmp = unique_sibling_tmp_path(dst);
    let copy = || -> std::io::Result<()> {
        let mut src_file = std::fs::File::open(src)?;
        let mut tmp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        std::io::copy(&mut src_file, &mut tmp_file)?;
        // Preserved so the next launch recognizes an unchanged helper.
        tmp_file.set_modified(src_file.metadata()?.modified()?)?;
        tmp_file.sync_all()
    };
    copy()
        .and_then(|()| crate::common::rename_with_windows_retry(&tmp, dst))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("Failed to stage helper file {}: {e}", dst.display())
        })
}

#[cfg(target_os = "windows")]
fn ensure_distinct_helper_exe(root_dir: &Path) -> Result<PathBuf, String> {
    let cur = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let dst_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join(singularity_channel::INSTALL_DIR_NAME))
        .unwrap_or_else(|| root_dir.to_path_buf());
    std::fs::create_dir_all(&dst_dir)
        .map_err(|e| format!("Failed creating helper directory: {e}"))?;
    let dst = dst_dir.join("mullvad-direct-proxy.exe");
    // In packaged builds `cur` is CEF's bootstrap, which imports chrome_elf.dll and loads the DLL
    // named after itself; a standalone debug binary has neither companion.
    let app_dll = cur.with_extension("dll");
    if app_dll.is_file() {
        copy_helper_file_if_changed(&app_dll, &dst.with_extension("dll"))?;
        copy_helper_file_if_changed(
            &cur.with_file_name("chrome_elf.dll"),
            &dst_dir.join("chrome_elf.dll"),
        )?;
    }
    copy_helper_file_if_changed(&cur, &dst)?;
    Ok(dst)
}

#[cfg(not(target_os = "windows"))]
fn ensure_distinct_helper_exe(_root_dir: &Path) -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))
}

fn spawn_direct_proxy_child(helper_exe: &Path, allowlist_path: &Path) -> Result<(Child, u16, String), String> {
    let mut secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    let auth_token = hex::encode(secret_bytes);

    let parent_pid = std::process::id().to_string();
    let mut cmd = Command::new(helper_exe);
    cmd.arg("--mullvad-direct-proxy")
        .arg("--allowlist")
        .arg(allowlist_path)
        .arg("--parent-pid")
        .arg(&parent_pid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn direct-bypass helper: {e}"))?;
    // Deliver per-launch CSPRNG secret over the private stdin pipe (never via CLI args).
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin
            .write_all(format!("{auth_token}\n").as_bytes())
            .and_then(|_| stdin.flush())
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Failed delivering auth secret to helper: {e}"));
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Direct-bypass helper stdin unavailable".to_string());
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Direct-bypass helper stdout unavailable".to_string())?;

    let (tx, rx) = std::sync::mpsc::channel::<Result<u16, String>>();
    std::thread::Builder::new()
        .name("sg-mullvad-helper-ready".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(n) if n > 0 => {
                    if let Some(port_str) = line.trim().strip_prefix("READY ") {
                        if let Ok(port) = port_str.trim().parse::<u16>() {
                            let _ = tx.send(Ok(port));
                            return;
                        }
                    }
                    let _ = tx.send(Err(format!("Unexpected helper banner: {}", line.trim())));
                }
                Ok(_) => {
                    let _ = tx.send(Err("Direct-bypass helper exited before READY".to_string()));
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("Failed reading helper READY banner: {e}")));
                }
            }
        })
        .map_err(|e| e.to_string())?;

    match rx.recv_timeout(Duration::from_secs(4)) {
        Ok(Ok(port)) => Ok((child, port, auth_token)),
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err("Direct-bypass helper timed out waiting for READY".to_string())
        }
    }
}

/// Synchronizes the allowlist file, split-tunneled direct-bypass helper process, and live Chromium
/// CEF proxy preference. Safe to call from API routes or startup.
pub fn sync_mullvad_bypass_runtime(
    root_dir: &Path,
    mullvad_linked: bool,
    bypass_domains: &[String],
) -> MullvadBypassRuntimeReport {
    let clean_domains: Vec<String> = bypass_domains
        .iter()
        .filter_map(|d| normalize_bypass_domain_rule(d))
        .collect();
    let allowlist_path = match write_allowlist_file(root_dir, &clean_domains) {
        Ok(p) => p,
        Err(e) => {
            let spec = build_mullvad_cef_proxy_spec(mullvad_linked, &clean_domains, None);
            let mode = cef_proxy_mode_label(&spec);
            dispatch_cef_proxy_spec(spec);
            return MullvadBypassRuntimeReport {
                direct_proxy_active: false,
                direct_proxy_port: None,
                split_tunnel_registered: false,
                bypass_domains_count: clean_domains.len(),
                cef_proxy_mode: mode,
                warning: Some(e),
            };
        }
    };

    // During unit tests, never copy executables or spawn external helper processes.
    if cfg!(test) {
        let spec = build_mullvad_cef_proxy_spec(mullvad_linked, &clean_domains, None);
        let mode = cef_proxy_mode_label(&spec);
        dispatch_cef_proxy_spec(spec);
        return MullvadBypassRuntimeReport {
            direct_proxy_active: false,
            direct_proxy_port: None,
            split_tunnel_registered: false,
            bypass_domains_count: clean_domains.len(),
            cef_proxy_mode: mode,
            warning: None,
        };
    }

    let mgr = DIRECT_PROXY_MANAGER.get_or_init(|| Mutex::new(None));
    let mut guard = mgr.lock().unwrap_or_else(|e| e.into_inner());

    if clean_domains.is_empty() {
        if let Some(mut h) = guard.take() {
            let _ = h.child.kill();
            let _ = h.child.wait();
        }
        let spec = build_mullvad_cef_proxy_spec(mullvad_linked, &[], None);
        let mode = cef_proxy_mode_label(&spec);
        dispatch_cef_proxy_spec(spec);
        return MullvadBypassRuntimeReport {
            direct_proxy_active: false,
            direct_proxy_port: None,
            split_tunnel_registered: false,
            bypass_domains_count: 0,
            cef_proxy_mode: mode,
            warning: None,
        };
    }

    // Check if existing helper is still alive.
    let alive = guard
        .as_mut()
        .and_then(|h| h.child.try_wait().ok().map(|st| st.is_none()))
        .unwrap_or(false);
    if !alive {
        if let Some(mut old) = guard.take() {
            let _ = old.child.kill();
            let _ = old.child.wait();
        }
    }

    let mut warning: Option<String> = None;
    if guard.is_none() {
        match ensure_distinct_helper_exe(root_dir) {
            Ok(helper_exe) => {
                // Register with Mullvad split-tunnel BEFORE spawning on Windows so the kernel
                // driver tags the new process on creation!
                let mut reg_ok = false;
                #[cfg(target_os = "windows")]
                {
                    match ensure_mullvad_split_tunnel_app(&helper_exe, None) {
                        Ok(ok) => reg_ok = ok,
                        Err(e) => warning = Some(e),
                    }
                }
                match spawn_direct_proxy_child(&helper_exe, &allowlist_path) {
                    Ok((child, port, auth_token)) => {
                        #[cfg(target_os = "linux")]
                        {
                            match ensure_mullvad_split_tunnel_app(&helper_exe, Some(child.id())) {
                                Ok(ok) => reg_ok = ok,
                                Err(e) => warning = Some(e),
                            }
                        }
                        *guard = Some(DirectProxyHandle {
                            child,
                            port,
                            auth_token,
                            split_tunnel_registered: reg_ok,
                            helper_exe,
                        });
                    }
                    Err(e) => {
                        warning = Some(e);
                    }
                }
            }
            Err(e) => warning = Some(e),
        }
    } else if let Some(ref mut h) = *guard {
        if !h.split_tunnel_registered {
            if let Ok(true) = ensure_mullvad_split_tunnel_app(&h.helper_exe, Some(h.child.id())) {
                h.split_tunnel_registered = true;
            }
        }
    }

    let (port_opt, reg_ok) = guard
        .as_ref()
        .map(|h| (Some(h.port), h.split_tunnel_registered))
        .unwrap_or((None, false));
    drop(guard);

    let spec = build_mullvad_cef_proxy_spec(mullvad_linked, &clean_domains, port_opt);
    let mode = cef_proxy_mode_label(&spec);
    dispatch_cef_proxy_spec(spec);

    MullvadBypassRuntimeReport {
        direct_proxy_active: port_opt.is_some(),
        direct_proxy_port: port_opt,
        split_tunnel_registered: reg_ok,
        bypass_domains_count: clean_domains.len(),
        cef_proxy_mode: mode,
        warning,
    }
}

fn cef_proxy_mode_label(spec: &CefProxySpec) -> String {
    match spec {
        CefProxySpec::System => "system".to_string(),
        CefProxySpec::FixedServers { .. } => "fixed_servers".to_string(),
        CefProxySpec::PacScript { .. } => "pac_script".to_string(),
    }
}

/// Terminates the direct-bypass helper cleanly on browser exit.
pub fn shutdown_direct_proxy_helper() {
    if let Some(mgr) = DIRECT_PROXY_MANAGER.get() {
        if let Ok(mut guard) = mgr.lock() {
            if let Some(mut h) = guard.take() {
                let _ = h.child.kill();
                let _ = h.child.wait();
            }
        }
    }
}

/// Returns current active loopback direct-bypass proxy `(port, auth_token)` for internal
/// proxy authentication handlers (`Proxy-Authorization: Basic base64("sg:<token>")`).
pub fn current_direct_proxy_credentials() -> Option<(u16, String)> {
    let mgr = DIRECT_PROXY_MANAGER.get()?;
    let mut guard = mgr.lock().ok()?;
    if let Some(ref mut h) = *guard {
        if h.child.try_wait().ok().is_some_and(|st| st.is_none()) {
            return Some((h.port, h.auth_token.clone()));
        }
    }
    None
}

/// Returns current cached runtime info without mutating state (for `/api/mullvad/detect_local`).
pub fn current_direct_proxy_status() -> (bool, Option<u16>, bool) {
    let Some(mgr) = DIRECT_PROXY_MANAGER.get() else {
        return (false, None, false);
    };
    let Ok(mut guard) = mgr.lock() else {
        return (false, None, false);
    };
    if let Some(ref mut h) = *guard {
        if h.child.try_wait().ok().is_some_and(|st| st.is_none()) {
            return (true, Some(h.port), h.split_tunnel_registered);
        }
    }
    (false, None, false)
}

// ============================================================================
// LIGHTWEIGHT LOOPBACK DIRECT-BYPASS HTTP CONNECT PROXY (`--mullvad-direct-proxy`)
// ============================================================================

fn is_forbidden_proxy_target_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_proxy_target_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_forbidden_proxy_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = h.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return is_forbidden_proxy_target_ip(ip);
    }
    false
}

struct CachedAllowlist {
    path: PathBuf,
    last_mtime: Option<SystemTime>,
    domains: Vec<String>,
}

impl CachedAllowlist {
    fn new(path: PathBuf) -> Self {
        let mut s = Self {
            path,
            last_mtime: None,
            domains: Vec::new(),
        };
        s.reload_if_changed();
        s
    }

    fn reload_if_changed(&mut self) {
        let mtime = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if mtime.is_some() && mtime == self.last_mtime {
            return;
        }
        if let Ok(raw) = std::fs::read_to_string(&self.path) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
                self.domains = list;
                self.last_mtime = mtime;
            }
        }
    }

    fn is_allowed(&mut self, host: &str) -> bool {
        self.reload_if_changed();
        !is_forbidden_proxy_hostname(host) && host_matches_bypass_allowlist(host, &self.domains)
    }
}

fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.starts_with('[') {
        let (h, rest) = trimmed.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((h.trim_start_matches('[').to_string(), port));
    }
    let (h, p) = trimmed.rsplit_once(':')?;
    let port = p.parse::<u16>().ok()?;
    if h.is_empty() || port == 0 {
        return None;
    }
    Some((h.to_string(), port))
}

fn parse_http_proxy_url(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (authority.to_string(), 80u16),
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port, path.to_string()))
}

fn connect_public_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;
    let mut last_err = "No public IP address resolved".to_string();
    for addr in addrs {
        if is_forbidden_proxy_target_ip(addr.ip()) {
            return Err("Blocked private/loopback target IP".to_string());
        }
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

fn format_basic_proxy_auth_header(token: &str) -> Vec<u8> {
    format!("Basic {}", BASE64.encode(format!("sg:{token}").as_bytes())).into_bytes()
}

fn verify_proxy_auth_header(lines: &[&str], expected_auth_header: &[u8]) -> bool {
    let mut matched = false;
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return false;
        };
        if name.trim().eq_ignore_ascii_case("proxy-authorization") {
            count += 1;
            if count > 1 {
                return false;
            }
            matched = bool::from(val.trim().as_bytes().ct_eq(expected_auth_header));
        }
    }
    matched
}

fn is_hop_by_hop_header(name_lower: &str, connection_tokens: &[String]) -> bool {
    matches!(
        name_lower,
        "proxy-authorization"
            | "proxy-authenticate"
            | "proxy-connection"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "transfer-encoding"
    ) || connection_tokens.iter().any(|tok| tok == name_lower)
}

/// Forwardable headers, declared `Content-Length`, and whether the body is chunked.
type SanitizedProxyHeaders = (Vec<(String, String)>, Option<u64>, bool);

fn sanitize_http_proxy_headers(
    header_lines: &[&str],
) -> Result<SanitizedProxyHeaders, &'static str> {
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut raw_headers: Vec<(String, String, String)> = Vec::with_capacity(header_lines.len());

    for &hline in header_lines {
        if hline.is_empty() {
            continue;
        }
        if hline.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err("invalid header bytes");
        }
        let Some((k, v)) = hline.split_once(':') else {
            return Err("malformed header");
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || key.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("invalid header name");
        }
        let key_lower = key.to_ascii_lowercase();
        if key_lower == "connection" {
            for tok in val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.push(t);
                }
            }
        } else if key_lower == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid content-length");
            }
            let parsed = val.parse::<u64>().map_err(|_| "invalid content-length")?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting content-length");
                }
            } else {
                content_length = Some(parsed);
            }
        } else if key_lower == "transfer-encoding" {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err("unsupported transfer-encoding");
            }
            is_chunked = true;
        }
        raw_headers.push((key_lower, key.to_string(), val.to_string()));
    }

    if is_chunked && content_length.is_some() {
        return Err("conflicting transfer-encoding and content-length");
    }

    let mut out = Vec::with_capacity(raw_headers.len() + 2);
    for (key_lower, key, val) in raw_headers {
        if !is_hop_by_hop_header(&key_lower, &connection_tokens) {
            out.push((key, val));
        }
    }
    Ok((out, content_length, is_chunked))
}

/// Zero-extra-thread non-blocking bidirectional TCP relay with half-close handling and
/// optional client->upstream byte cap (`max_c2u`) for fixed-length HTTP POST/PUT bodies.
fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut max_c2u: Option<u64>,
    idle_timeout: Duration,
) {
    let _ = client.set_nonblocking(true);
    let _ = upstream.set_nonblocking(true);

    let mut c2u_buf = [0u8; 8192];
    let mut c2u_pos = 0usize;
    let mut c2u_len = 0usize;
    let mut u2c_buf = [0u8; 8192];
    let mut u2c_pos = 0usize;
    let mut u2c_len = 0usize;

    let mut c_eof = max_c2u == Some(0);
    let mut u_eof = false;
    let mut c2u_shutdown = false;
    let mut u2c_shutdown = false;
    let mut last_activity = Instant::now();
    let mut idle_sleep_ms = 1u64;

    loop {
        let mut progressed = false;

        if !c_eof && c2u_pos == c2u_len {
            let max_want = max_c2u
                .map(|rem| rem.min(c2u_buf.len() as u64) as usize)
                .unwrap_or(c2u_buf.len());
            if max_want == 0 {
                c_eof = true;
            } else {
                match client.read(&mut c2u_buf[..max_want]) {
                    Ok(0) => {
                        c_eof = true;
                        progressed = true;
                    }
                    Ok(n) => {
                        c2u_pos = 0;
                        c2u_len = n;
                        if let Some(ref mut rem) = max_c2u {
                            *rem = rem.saturating_sub(n as u64);
                            if *rem == 0 {
                                c_eof = true;
                            }
                        }
                        progressed = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        progressed = true;
                    }
                    Err(_) => {
                        c_eof = true;
                        u_eof = true;
                    }
                }
            }
        }

        if c2u_pos < c2u_len {
            match upstream.write(&c2u_buf[c2u_pos..c2u_len]) {
                Ok(0) => {
                    c2u_pos = c2u_len;
                    c_eof = true;
                }
                Ok(n) => {
                    c2u_pos += n;
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    progressed = true;
                }
                Err(_) => {
                    c2u_pos = c2u_len;
                    c_eof = true;
                    u_eof = true;
                }
            }
        }

        if c_eof && c2u_pos == c2u_len && !c2u_shutdown {
            let _ = upstream.shutdown(Shutdown::Write);
            c2u_shutdown = true;
            progressed = true;
        }

        if !u_eof && u2c_pos == u2c_len {
            match upstream.read(&mut u2c_buf) {
                Ok(0) => {
                    u_eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    u2c_pos = 0;
                    u2c_len = n;
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    progressed = true;
                }
                Err(_) => {
                    u_eof = true;
                    c_eof = true;
                }
            }
        }

        if u2c_pos < u2c_len {
            match client.write(&u2c_buf[u2c_pos..u2c_len]) {
                Ok(0) => {
                    u2c_pos = u2c_len;
                    u_eof = true;
                }
                Ok(n) => {
                    u2c_pos += n;
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    progressed = true;
                }
                Err(_) => {
                    u2c_pos = u2c_len;
                    u_eof = true;
                    c_eof = true;
                }
            }
        }

        if u_eof && u2c_pos == u2c_len && !u2c_shutdown {
            let _ = client.shutdown(Shutdown::Write);
            u2c_shutdown = true;
            progressed = true;
        }

        if c2u_shutdown && u2c_shutdown {
            break;
        }

        if progressed {
            last_activity = Instant::now();
            idle_sleep_ms = 1;
        } else {
            if last_activity.elapsed() >= idle_timeout {
                break;
            }
            std::thread::sleep(Duration::from_millis(idle_sleep_ms));
            idle_sleep_ms = (idle_sleep_ms * 2).min(8);
        }
    }
}

fn handle_proxy_client(
    mut client: TcpStream,
    allowlist: Arc<Mutex<CachedAllowlist>>,
    expected_auth_header: Arc<Vec<u8>>,
) {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));

    let mut header_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        match client.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                header_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if header_buf.len() > 16_384 {
                    let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let head_str = String::from_utf8_lossy(&header_buf[..header_end]);
    let mut lines = head_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let header_lines: Vec<&str> = lines.collect();
    if !verify_proxy_auth_header(&header_lines, expected_auth_header.as_slice()) {
        let _ = client.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Singularity Direct Proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_connect_authority(target) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        let allowed = allowlist
            .lock()
            .map(|mut al| al.is_allowed(&host))
            .unwrap_or(false);
        if !allowed {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let Ok(mut upstream) = connect_public_tcp(&host, port) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        if header_end < header_buf.len() && upstream.write_all(&header_buf[header_end..]).is_err() {
            return;
        }
        relay_bidirectional(client, upstream, None, Duration::from_secs(120));
    } else if let Some((host, port, path)) = parse_http_proxy_url(target) {
        if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        let (clean_headers, content_length, is_chunked) = match sanitize_http_proxy_headers(&header_lines) {
            Ok(res) => res,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        };
        let allowed = allowlist
            .lock()
            .map(|mut al| al.is_allowed(&host))
            .unwrap_or(false);
        if !allowed {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let Ok(mut upstream) = connect_public_tcp(&host, port) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let mut rebuilt = format!("{method} {path} {version}\r\n");
        for (k, v) in clean_headers {
            rebuilt.push_str(&k);
            rebuilt.push_str(": ");
            rebuilt.push_str(&v);
            rebuilt.push_str("\r\n");
        }
        if let Some(cl) = content_length {
            rebuilt.push_str(&format!("Content-Length: {cl}\r\n"));
        } else if is_chunked {
            rebuilt.push_str("Transfer-Encoding: chunked\r\n");
        }
        rebuilt.push_str("Connection: close\r\n\r\n");
        if upstream.write_all(rebuilt.as_bytes()).is_err() {
            return;
        }
        let already = &header_buf[header_end..];
        let max_c2u = if let Some(cl) = content_length {
            let write_now = (already.len() as u64).min(cl) as usize;
            if write_now > 0 && upstream.write_all(&already[..write_now]).is_err() {
                return;
            }
            Some(cl.saturating_sub(write_now as u64))
        } else if is_chunked {
            if !already.is_empty() && upstream.write_all(already).is_err() {
                return;
            }
            None
        } else {
            Some(0)
        };
        relay_bidirectional(client, upstream, max_c2u, Duration::from_secs(60));
    } else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
    }
}

#[cfg(target_os = "windows")]
fn spawn_parent_watchdog(parent_pid: u32) {
    if parent_pid == 0 {
        return;
    }
    std::thread::spawn(move || {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut core::ffi::c_void;
            fn WaitForSingleObject(h_handle: *mut core::ffi::c_void, dw_milliseconds: u32) -> u32;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const INFINITE: u32 = 0xFFFF_FFFF;
        unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, parent_pid);
            if !h.is_null() {
                let _ = WaitForSingleObject(h, INFINITE);
                let _ = CloseHandle(h);
            }
        }
        std::process::exit(0);
    });
}

#[cfg(not(target_os = "windows"))]
fn spawn_parent_watchdog(parent_pid: u32) {
    if parent_pid == 0 {
        return;
    }
    std::thread::spawn(move || {
        let proc_dir = PathBuf::from(format!("/proc/{parent_pid}"));
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if !proc_dir.exists() {
                std::process::exit(0);
            }
        }
    });
}

/// Entry point invoked by `singularity.exe --mullvad-direct-proxy --allowlist <path> --parent-pid <pid>`.
/// Runs BEFORE delay-loaded `libcef.dll` is ever touched (~1.5 MB RAM, 0% idle CPU).
/// Reads the per-launch CSPRNG bearer token from stdin (never CLI arguments) and fails closed if absent.
pub fn run_mullvad_direct_proxy_helper(allowlist_path: PathBuf, parent_pid: u32) -> ! {
    let mut token_buf = Vec::with_capacity(128);
    if std::io::stdin()
        .take(256)
        .read_to_end(&mut token_buf)
        .is_err()
    {
        eprintln!("mullvad-direct-proxy failed reading auth token from stdin");
        std::process::exit(1);
    }
    let token = String::from_utf8_lossy(&token_buf)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if token.len() < 32 {
        eprintln!("mullvad-direct-proxy missing or weak auth token on stdin");
        std::process::exit(1);
    }
    let expected_auth_header = Arc::new(format_basic_proxy_auth_header(&token));

    spawn_parent_watchdog(parent_pid);
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("mullvad-direct-proxy bind failed: {e}");
            std::process::exit(1);
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    println!("READY {port}");
    let _ = std::io::stdout().flush();

    const MAX_DIRECT_PROXY_CONNS: usize = 256;
    struct ProxyConnGuard(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ProxyConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    let allowlist = Arc::new(Mutex::new(CachedAllowlist::new(allowlist_path)));
    let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let prev = active_conns.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if prev >= MAX_DIRECT_PROXY_CONNS {
            active_conns.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            let _ = stream.set_nonblocking(true);
            let _ = stream.write(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.shutdown(std::net::Shutdown::Both);
            continue;
        }
        let al = Arc::clone(&allowlist);
        let auth = Arc::clone(&expected_auth_header);
        let guard = ProxyConnGuard(Arc::clone(&active_conns));
        let _ = std::thread::Builder::new()
            .name("sg-mv-conn".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let _conn_guard = guard;
                handle_proxy_client(stream, al, auth);
            });
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mullvad_status_legacy_and_modern_formats() {
        let modern = "Connected\n    Relay:                  fr-par-wg-001\n    Visible location:       France, Paris. IPv4: 185.213.154.68\n";
        let st = parse_mullvad_status_output(modern, Some("mullvad.exe".into()));
        assert!(st.cli_found);
        assert!(st.connected);
        assert_eq!(st.state, "connected");
        assert_eq!(st.relay.as_deref(), Some("fr-par-wg-001"));
        assert_eq!(st.location.as_deref(), Some("France, Paris"));
        assert_eq!(st.ipv4.as_deref(), Some("185.213.154.68"));

        let legacy = "Connected to ch-zrh-wg-201 in Zurich, Switzerland";
        let st2 = parse_mullvad_status_output(legacy, Some("mullvad.exe".into()));
        assert!(st2.connected);
        assert_eq!(st2.relay.as_deref(), Some("ch-zrh-wg-201"));
        assert_eq!(st2.location.as_deref(), Some("Zurich, Switzerland"));

        let disc = "Disconnected\n    Visible location:       France, Lyon. IPv4: 82.1.2.3\n";
        let st3 = parse_mullvad_status_output(disc, Some("mullvad.exe".into()));
        assert!(!st3.connected);
        assert_eq!(st3.state, "disconnected");

        let conn = "Connecting to se-got-wg-001...";
        let st4 = parse_mullvad_status_output(conn, Some("mullvad.exe".into()));
        assert!(!st4.connected);
        assert_eq!(st4.state, "connecting");
    }

    #[test]
    fn test_sanitize_mullvad_cli_location_rejects_injection() {
        assert_eq!(sanitize_mullvad_cli_location("fr"), Some(vec!["fr".into()]));
        assert_eq!(
            sanitize_mullvad_cli_location("FR-PAR-WG-001"),
            Some(vec!["fr-par-wg-001".into()])
        );
        assert_eq!(sanitize_mullvad_cli_location("auto"), Some(vec![]));
        assert!(sanitize_mullvad_cli_location("--help").is_none());
        assert!(sanitize_mullvad_cli_location("fr; calc.exe").is_none());
        assert!(sanitize_mullvad_cli_location("fr && whoami").is_none());
    }

    #[test]
    fn test_bypass_allowlist_matching_and_ssrf_guards() {
        let domains = vec!["netflix.com".to_string(), "*.banque.fr".to_string()];
        assert!(host_matches_bypass_allowlist("netflix.com", &domains));
        assert!(host_matches_bypass_allowlist("www.netflix.com", &domains));
        assert!(host_matches_bypass_allowlist("api.eu.netflix.com", &domains));
        assert!(host_matches_bypass_allowlist("banque.fr", &domains));
        assert!(host_matches_bypass_allowlist("client.banque.fr", &domains));
        assert!(!host_matches_bypass_allowlist("evilnetflix.com", &domains));
        assert!(!host_matches_bypass_allowlist("example.com", &domains));

        assert!(is_forbidden_proxy_hostname("localhost"));
        assert!(is_forbidden_proxy_hostname("127.0.0.1"));
        assert!(is_forbidden_proxy_hostname("10.64.0.1"));
        assert!(is_forbidden_proxy_hostname("192.168.1.1"));
        assert!(!is_forbidden_proxy_hostname("netflix.com"));
    }

    #[test]
    fn test_build_mullvad_cef_proxy_spec_all_modes() {
        assert_eq!(
            build_mullvad_cef_proxy_spec(false, &[], None),
            CefProxySpec::System
        );

        let fixed = build_mullvad_cef_proxy_spec(true, &["netflix.com".into()], None);
        match fixed {
            CefProxySpec::FixedServers { server, bypass_list } => {
                assert_eq!(server, "socks5://10.64.0.1:1080");
                assert!(bypass_list.contains("netflix.com"));
                assert!(bypass_list.contains("*.netflix.com"));
                assert!(bypass_list.contains("127.0.0.1"));
            }
            other => panic!("expected FixedServers, got {other:?}"),
        }

        let pac = build_mullvad_cef_proxy_spec(false, &["netflix.com".into()], Some(51234));
        match pac {
            CefProxySpec::PacScript { pac_url } => {
                assert!(pac_url.starts_with("data:application/x-ns-proxy-autoconfig;charset=utf-8,"));
                assert!(pac_url.contains("51234"));
                assert!(pac_url.contains("netflix.com"));
            }
            other => panic!("expected PacScript, got {other:?}"),
        }

        // Fail-closed: linked Mullvad PAC must NOT include `; DIRECT` fallback after SOCKS5.
        let linked_pac = build_mullvad_cef_proxy_spec(true, &["netflix.com".into()], Some(51234));
        match linked_pac {
            CefProxySpec::PacScript { pac_url } => {
                assert!(pac_url.contains("SOCKS5%2010.64.0.1%3A1080"));
                assert!(!pac_url.contains("SOCKS5%2010.64.0.1%3A1080%3B%20DIRECT"));
            }
            other => panic!("expected PacScript, got {other:?}"),
        }
    }

    #[test]
    fn test_proxy_auth_and_header_sanitization() {
        let auth = format_basic_proxy_auth_header("0123456789abcdef0123456789abcdef");
        let auth_s = String::from_utf8(auth.clone()).unwrap();
        assert!(verify_proxy_auth_header(
            &[&format!("Proxy-Authorization: {auth_s}")],
            &auth
        ));
        assert!(!verify_proxy_auth_header(&[], &auth));
        assert!(!verify_proxy_auth_header(
            &["Proxy-Authorization: Basic wrong"],
            &auth
        ));

        let (headers, cl, chunked) = sanitize_http_proxy_headers(&[
            "Host: example.com",
            "Proxy-Authorization: Basic secret",
            "Connection: keep-alive, X-Hop-Custom",
            "X-Hop-Custom: drop-me",
            "Content-Length: 42",
        ])
        .unwrap();
        assert_eq!(cl, Some(42));
        assert!(!chunked);
        assert_eq!(headers, vec![("Host".to_string(), "example.com".to_string())]);

        assert!(sanitize_http_proxy_headers(&[
            "Content-Length: 10",
            "Transfer-Encoding: chunked",
        ])
        .is_err());
        assert!(sanitize_http_proxy_headers(&[
            "Content-Length: 10",
            "Content-Length: 20",
        ])
        .is_err());
    }
}
