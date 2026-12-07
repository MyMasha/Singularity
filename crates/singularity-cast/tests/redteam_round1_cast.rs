use singularity_cast::{CastError, CastPlaybackCommand, OptInCastController};
use std::net::{IpAddr, Ipv4Addr};

fn connected_lan_controller() -> OptInCastController {
    let mut ctrl = OptInCastController::new();
    ctrl.begin_user_discovery_session(1_000)
        .expect("begin discovery");
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let ssdp = b"HTTP/1.1 200 OK\r\n\
LOCATION: http://192.168.1.50:8008/ssdp/device-desc.xml\r\n\
ST: urn:dial-multiscreen-org:service:dial:1\r\n\
USN: uuid:cast-rt14-01::urn:dial-multiscreen-org:service:dial:1\r\n\
SERVER: Linux/3.8 UPnP/1.0 Chromecast/1.0\r\n\
\r\n";
    let device = ctrl
        .ingest_ssdp_packet(ssdp, lan_ip, 1_100)
        .expect("ingest valid LAN SSDP device");
    ctrl.connect_device(&device.id)
        .expect("connect to LAN cast receiver");
    ctrl
}

#[test]
fn rt14_01_send_command_rejects_idna_fullwidth_zwsp_local_and_metadata_goog() {
    let mut ctrl = connected_lan_controller();

    let forbidden_urls = [
        // Fullwidth digits + fullwidth dots -> IDNA maps to 127.0.0.1
        "http://\u{FF11}\u{FF12}\u{FF17}\u{FF0E}\u{FF10}\u{FF0E}\u{FF10}\u{FF0E}\u{FF11}/stream.mp4",
        // ASCII digits with fullwidth/ideographic dots -> IDNA maps to 127.0.0.1
        "http://127\u{FF0E}0\u{FF0E}0\u{FF0E}1/stream.mp4",
        "http://127\u{3002}0\u{3002}0\u{3002}1/stream.mp4",
        // Zero-width space / invisible format chars bypassing string equality
        "http://loc\u{200B}alhost/stream.mp4",
        "http://127.0.0.1\u{200B}/stream.mp4",
        // mDNS `.local` internal LAN hostnames
        "http://nas.local/video.mp4",
        "https://printer.local./video.m3u8",
        // GCP metadata service short alias
        "http://metadata.goog/computeMetadata/v1/",
        "http://metadata.goog./computeMetadata/v1/",
    ];

    for url in forbidden_urls {
        let res = ctrl.send_command(CastPlaybackCommand::LoadMedia {
            url: url.to_string(),
            title: "RT14-01 Probe".into(),
            content_type: "video/mp4".into(),
            start_position_sec: 0.0,
        });
        assert!(
            matches!(res, Err(CastError::InvalidMediaUrl(_))),
            "RT14-01: send_command/validate_media_url must reject unsafe SSRF/IDNA/local URL {url:?}, got {res:?}"
        );
    }
}
