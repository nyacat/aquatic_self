use std::net::Ipv4Addr;

use super::*;

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const UA: &[u8] = b"qBittorrent/5.0.4";
const SCRAPE: &str = "/scrape?info_hash=aaaaaaaaaaaaaaaaaaaa";

fn announce(id: &str) -> String {
    format!("/announce?info_hash=aaaaaaaaaaaaaaaaaaaa&peer_id={id:x<20}&port=5555&uploaded=0&downloaded=1&left=2")
}

fn allowed(policy: &Admission, ip: IpAddr) -> bool {
    policy.admit(ip, &announce("-qB5040-"), Some(UA)).is_ok()
}

#[test]
fn mapped_ipv4_cidrs_match_only_the_corresponding_ipv4_network() {
    let nets = Networks::parse(["::ffff:192.0.2.0/120", "2001:db8::/32"].into_iter()).unwrap();
    assert!(nets.contains("192.0.2.1".parse().unwrap()));
    assert!(!nets.contains("192.0.3.1".parse().unwrap()));
    assert!(nets.contains("2001:db8::1".parse().unwrap()));
    assert!(!nets.contains("2001:db9::1".parse().unwrap()));
}

#[test]
fn default_pairs_and_explicit_extension() {
    let mut config = Config::default();
    config.clients.extra_clients.push("-XY=NewClient".into());
    let policy = Admission::new(&config).unwrap();
    for (prefix, ua) in [
        ("-qB5040-", "qBittorrent/5.0.4"),
        ("-qB5100-", "qBittorrent/5.1.0"),
        ("-TR4050-", "Transmission/4.0.5"),
        ("-DE211s-", "Deluge/2.1.1 libtorrent/2.0.7"),
        ("-UT355S-", "uTorrent/3550(12345)"),
        ("-UT36000", "uTorrent/3600"),
        ("-BT7500-", "BitTorrent/7.5"),
        ("-BI4201-", "BiglyBT 4.2.0.1"),
        ("-lt0D70-", "rtorrent/0.9.7"),
        ("-lt0D80-", "rtorrent/0.9.8/0.13.8"),
        ("A2-1-37-0-", "aria2/1.37.0"),
        ("-LT2000-", "libtorrent/2.0.0"),
        ("-LT20B0-", "libtorrent/2.0.11.0"),
        ("FD6", "Free Download Manager/6.0"),
        ("TIX0310", "Tixati/3.10"),
        ("-WW0102-", "WebTorrent/1.2"),
        ("-XY", "NewClient/1.0"),
    ] {
        policy
            .admit(IP, &announce(prefix), Some(ua.as_bytes()))
            .unwrap_or_else(|e| panic!("{prefix} {ua} {e:?}"));
    }
    assert!(policy.admit(IP, SCRAPE, Some(UA)).is_ok());
    assert!(policy.admit(IP, SCRAPE, None).is_err());
    assert!(policy.admit(IP, SCRAPE, Some(b"unknown")).is_err());
}

#[test]
fn rejects_mismatch_missing_headers_spoofed_products_and_explicit_denies() {
    let mut cfg = Config::default();
    cfg.clients.blocked_peer_prefixes.push("-qB499".into());
    let policy = Admission::new(&cfg).unwrap();
    for (peer, ua) in [
        ("-qB5040-", None),
        ("-qB5040-", Some("Transmission/4.1")),
        ("-qB5100-", Some("curl/7.81.0")),
        ("-qB5040-", Some("qBittorrentFake/5")),
        ("-qB5040-", Some("test qBittorrent/5")),
        ("-qB5040-", Some("qBittorrent/5 MarkScan.in")),
        ("-qB5040-", Some("qBittorrent/5 maSKscan")),
        ("-qB4990-", Some("qBittorrent/4.9.9")),
        ("-XY1234-", Some("qBittorrent/5")),
        ("-qB????-", Some("qBittorrent/5")),
    ] {
        assert!(policy
            .admit(IP, &announce(peer), ua.map(str::as_bytes))
            .is_err());
        assert!(allowed(&policy, IP));
    }
}
