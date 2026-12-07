//! Red-Team Round 1 Proof Tests for `singularity-net-mullvad` (RT12).
//!
//! Covers:
//! - `REDTEAM-12-01` (CRITICAL) & `REDTEAM-12-05` (HIGH): Kill-switch must block IDNA dots,
//!   fullwidth ASCII, zero-width characters, and leading-zero decimal IPv4 octets containing 8/9.
//! - `REDTEAM-12-02` (CRITICAL): Tor `.onion` isolation must block IDNA dot variants.
//! - `REDTEAM-12-06` (HIGH): Loopback HTTP CONNECT parser must reject smuggling framing
//!   (`Content-Length`, `Transfer-Encoding`) and malformed headers (missing colon, space before
//!   colon, bare LF, obs-fold).
//! - `REDTEAM-12-08`: PAC URL and manual proxy host validation must reject unbracketed IPv6 in
//!   PAC URLs and empty DNS labels.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use singularity_net_mullvad::killswitch::is_rfc1918_or_local;
use singularity_net_mullvad::{
    AtomicSocketKillSwitch, KillSwitchBlockReason, LoopbackProxyBridge, MullvadVpnController,
    ProxyProfileConfig, ProxyScheme, RouteDecision, SplitTunnelPolicy, SplitTunnelRule,
    TorOnionProxyConfig,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn rt_b_r1_killswitch_blocks_idna_fullwidth_zwsp_and_leading_zero_decimal_ipv4() {
    let ks = AtomicSocketKillSwitch::new(true, true);
    ks.set_tunnel_established(true);

    // 1. REDTEAM-12-01: IDNA dot variants, fullwidth ASCII, and zero-width / format chars
    let unicode_bypass_targets = [
        // IDNA label separator dots (U+3002, U+FF0E, U+FF61)
        "sub\u{3002}localhost",
        "sub\u{FF0E}localhost",
        "sub\u{FF61}localhost",
        "localhost\u{3002}",
        "printer\u{3002}local",
        "127\u{3002}0\u{3002}0\u{3002}1",
        "169\u{FF0E}254\u{FF0E}169\u{FF0E}254",
        // Fullwidth ASCII letters & digits (UTS #46 maps these to localhost / 127.0.0.1)
        "\u{FF4C}\u{FF4F}\u{FF43}\u{FF41}\u{FF4C}\u{FF48}\u{FF4F}\u{FF53}\u{FF54}",
        "\u{FF11}\u{FF12}\u{FF17}\u{FF0E}\u{FF10}\u{FF0E}\u{FF10}\u{FF0E}\u{FF11}",
        // Zero-width space / ignorable format chars (UTS #46 strips these)
        "local\u{200B}host",
        "127.0.0.\u{200B}1",
        "sub.local\u{FEFF}host",
        "169.254.169.\u{200D}254",
        "local\u{00AD}host",
    ];

    for target in unicode_bypass_targets {
        assert!(
            is_rfc1918_or_local(target),
            "is_rfc1918_or_local must reject IDNA/fullwidth/ZWSP bypass target {:?}",
            target
        );
        assert_eq!(
            ks.authorize_outbound_packet(target),
            Err(KillSwitchBlockReason::LanAccessBlocked),
            "KillSwitch must block IDNA/fullwidth/ZWSP target {:?}",
            target
        );
    }

    // 2. REDTEAM-12-05: Leading-zero decimal IPv4 octets containing digits '8' or '9'
    //    (parse_posix_u32 rejected non-octal '0169'/'0192'/'08' as None, causing the host
    //     to fall through as an allowed "regular hostname"!)
    let leading_zero_decimal_ipv4_targets = [
        "0169.254.169.254",
        "0192.168.1.1",
        "192.168.008.1",
        "127.0.0.08",
        "10.0.0.09",
        "0010.0.0.08",
        "0172.16.0.08",
        "02130706433",
    ];

    for target in leading_zero_decimal_ipv4_targets {
        assert!(
            is_rfc1918_or_local(target),
            "is_rfc1918_or_local must reject leading-zero decimal IPv4 {:?}",
            target
        );
        assert_eq!(
            ks.authorize_outbound_packet(target),
            Err(KillSwitchBlockReason::LanAccessBlocked),
            "KillSwitch must block leading-zero decimal IPv4 {:?}",
            target
        );
    }

    // Sanity check: ordinary public ASCII hostnames & public IPv4 remain permitted.
    assert!(!is_rfc1918_or_local("mullvad.net"));
    assert!(ks.authorize_outbound_packet("mullvad.net").is_ok());
    assert!(ks.authorize_outbound_packet("1.1.1.1").is_ok());
}

#[test]
fn rt_b_r1_tor_onion_isolation_blocks_idna_dot_variants() {
    // Policy with Tor disabled (fail-closed default) and a default Mullvad relay configured.
    let disabled_tor_policy = SplitTunnelPolicy {
        default_relay_hostname: Some("ch-zrh-wg-001".to_string()),
        tor_onion_config: Some(TorOnionProxyConfig::default()),
        ..Default::default()
    };

    // Policy with Tor enabled.
    let enabled_tor_policy = SplitTunnelPolicy {
        default_relay_hostname: Some("ch-zrh-wg-001".to_string()),
        tor_onion_config: Some(TorOnionProxyConfig::enabled_local(9050)),
        ..Default::default()
    };

    // Controller with default Tor config (disabled, block_onion_when_disabled = true).
    let controller = MullvadVpnController::new();

    let idna_onion_variants = [
        "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad\u{3002}onion",
        "example\u{FF0E}onion",
        "example\u{FF61}onion",
        "example.onion\u{3002}",
        "example.onion\u{FF0E}",
        "example\u{3002}onion\u{3002}",
        "sub\u{3002}hidden\u{FF0E}onion",
    ];

    for variant in idna_onion_variants {
        // When Tor is disabled, IDNA dot variants MUST fail-closed as Blocked (never routed to Mullvad/direct).
        let decision_disabled =
            disabled_tor_policy.resolve_route_for_request(Some(1), Some("work"), variant);
        assert!(
            matches!(decision_disabled, RouteDecision::Blocked { .. }),
            "SplitTunnelPolicy (Tor disabled) must block IDNA .onion variant {:?}, got {:?}",
            variant,
            decision_disabled
        );

        let controller_decision =
            controller.resolve_effective_route(Some(1), Some("work"), variant);
        assert!(
            matches!(controller_decision, RouteDecision::Blocked { .. }),
            "MullvadVpnController (Tor disabled) must block IDNA .onion variant {:?}, got {:?}",
            variant,
            controller_decision
        );

        // Even when Tor is enabled, IDNA dot variants MUST NEVER leak to clearnet/Mullvad/direct/ProxyProfile;
        // they must either be Blocked fail-closed or strictly isolated to TorOnionSocks5h.
        let decision_enabled =
            enabled_tor_policy.resolve_route_for_request(Some(1), Some("work"), variant);
        assert!(
            matches!(
                decision_enabled,
                RouteDecision::Blocked { .. } | RouteDecision::TorOnionSocks5h { .. }
            ),
            "SplitTunnelPolicy (Tor enabled) leaked IDNA .onion variant {:?} to {:?}",
            variant,
            decision_enabled
        );
    }
}

#[test]
fn rt_b_r1_http_connect_rejects_smuggling_framing_and_malformed_headers() {
    // Spawn a minimal loopback echo server that answers up to 16 connections.
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo server");
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let echo_stop_bg = Arc::clone(&echo_stop);
    let echo_handle = thread::spawn(move || {
        let _ = echo_listener.set_nonblocking(true);
        while !echo_stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf) {
                        if n > 0 {
                            let _ = stream.write_all(&buf[..n]);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Configure LoopbackProxyBridge with tunnel active and LAN allowed so valid CONNECT to 127.0.0.1 succeeds.
    let ks = Arc::new(AtomicSocketKillSwitch::new(true, false));
    ks.set_tunnel_established(true);
    let policy = SplitTunnelPolicy {
        domain_rules: vec![SplitTunnelRule::bypass_direct("127.0.0.1")],
        ..Default::default()
    };
    let mut bridge = LoopbackProxyBridge::new(ks, policy, HashMap::new());
    let bridge_port = bridge.start().expect("start loopback proxy bridge");

    let basic_auth = BASE64.encode(format!(
        "{}:{}",
        bridge.session_username(),
        bridge.session_token()
    ));

    let send_raw_connect = |raw_req: &str| -> String {
        let mut client =
            TcpStream::connect((Ipv4Addr::LOCALHOST, bridge_port)).expect("connect bridge");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(raw_req.as_bytes()).expect("write request");
        client.flush().unwrap();
        let mut buf = [0u8; 1024];
        let n = client.read(&mut buf).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).to_string()
    };

    // Baseline: well-formed authenticated HTTP CONNECT must succeed with 200 Connection Established.
    let valid_req = format!(
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
         Host: 127.0.0.1:{echo_port}\r\n\
         Proxy-Authorization: Basic {basic_auth}\r\n\r\n"
    );
    let valid_resp = send_raw_connect(&valid_req);
    assert!(
        valid_resp.starts_with("HTTP/1.1 200"),
        "baseline valid HTTP CONNECT must return 200, got: {:?}",
        valid_resp
    );

    // Every smuggling / malformed framing case below MUST be rejected with HTTP 400 (never 200).
    let malformed_cases: Vec<(&str, String)> = vec![
        (
            "Transfer-Encoding smuggling header on CONNECT",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            ),
        ),
        (
            "Content-Length smuggling header on CONNECT",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\
                 Content-Length: 16\r\n\r\n"
            ),
        ),
        (
            "Header line missing colon separator",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 MalformedHeaderWithoutColon\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\r\n"
            ),
        ),
        (
            "Whitespace before colon in header name (RFC 9112 §5.1)",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host : 127.0.0.1:{echo_port}\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\r\n"
            ),
        ),
        (
            "Whitespace before colon in Proxy-Authorization header name",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 Proxy-Authorization : Basic {basic_auth}\r\n\r\n"
            ),
        ),
        (
            "Bare LF injection inside header line",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 X-Test: benign\nTransfer-Encoding: chunked\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\r\n"
            ),
        ),
        (
            "Obs-fold leading-space continuation line",
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 X-Fold: a\r\n \
                 continued\r\n\
                 Proxy-Authorization: Basic {basic_auth}\r\n\r\n"
            ),
        ),
    ];

    for (label, req) in malformed_cases {
        let resp = send_raw_connect(&req);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "HTTP CONNECT must reject {label} with 400 Bad Request, got: {:?}",
            resp
        );
    }

    bridge.stop();
    echo_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = echo_handle.join();
}

#[test]
fn rt_b_r1_pac_url_and_proxy_host_reject_unbracketed_ipv6_and_empty_labels() {
    // 1. PAC URLs MUST reject unbracketed IPv6 literals (RFC 3986 §3.2.2)
    for bad_pac_url in [
        "https://::1/wpad.dat",
        "https://2001:4860:4860::8888/proxy.pac",
        "https://fe80::1/wpad.dat",
    ] {
        let cfg = ProxyProfileConfig::pac(bad_pac_url, None);
        assert!(
            cfg.validate().is_err(),
            "PAC URL must reject unbracketed IPv6 literal '{}'",
            bad_pac_url
        );
        assert!(
            cfg.try_to_cef_proxy_pref_json().is_err(),
            "try_to_cef_proxy_pref_json must fail for unbracketed IPv6 PAC URL '{}'",
            bad_pac_url
        );
    }

    // Properly bracketed IPv6 PAC URL remains valid.
    assert!(
        ProxyProfileConfig::pac("https://[::1]:8443/wpad.dat", None)
            .validate()
            .is_ok(),
        "bracketed IPv6 PAC URL must remain valid"
    );

    // 2. PAC URLs MUST reject empty DNS labels (leading dot, consecutive dots, dots-only)
    for empty_label_pac in [
        "https://./wpad.dat",
        "https://../wpad.dat",
        "https://.../wpad.dat",
        "https://.example.com/wpad.dat",
        "https://proxy..example.com/wpad.dat",
    ] {
        let cfg = ProxyProfileConfig::pac(empty_label_pac, None);
        assert!(
            cfg.validate().is_err(),
            "PAC URL must reject empty DNS label host in '{}'",
            empty_label_pac
        );
    }

    // 3. Manual proxy hosts MUST reject empty DNS labels (leading dot, consecutive dots, dots-only)
    for bad_proxy_host in [".", "..", "...", ".example.com", "proxy..example.com", "a..b"] {
        let cfg = ProxyProfileConfig::manual(
            ProxyScheme::Socks5h,
            bad_proxy_host,
            1080,
            true,
            None,
            None,
            Vec::new(),
        );
        assert!(
            cfg.validate().is_err(),
            "Manual proxy host must reject empty DNS label '{}'",
            bad_proxy_host
        );
        assert!(
            cfg.try_to_cef_proxy_pref_json().is_err(),
            "try_to_cef_proxy_pref_json must fail for malformed proxy host '{}'",
            bad_proxy_host
        );
    }

    // Valid manual proxy host remains accepted.
    assert!(ProxyProfileConfig::manual(
        ProxyScheme::Socks5h,
        "proxy.example.com",
        1080,
        true,
        None,
        None,
        Vec::new(),
    )
    .validate()
    .is_ok());
}
