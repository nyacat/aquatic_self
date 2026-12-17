use std::{net::Ipv4Addr, time::Duration};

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

#[cfg(feature = "metrics")]
#[test]
fn cloudflare_example_trusts_only_configured_sources() {
    let mut cfg: Config =
        aquatic_toml_config::toml::from_str(include_str!("../../production-cloudflare.toml"))
            .unwrap();
    cfg.validate().unwrap();
    assert!(cfg.network.runs_behind_reverse_proxy);
    assert_eq!(cfg.network.reverse_proxy_ip_header_name, "CF-Connecting-IP");
    assert!(!cfg.protocol.enable_scrape);
    assert!(cfg.clients.require_whitelist);
    assert!(cfg.metrics.prometheus_endpoint_address.ip().is_loopback());
    cfg.clients.blocklist_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&cfg.clients.blocklist_path);
    let policy = Admission::new(&cfg).unwrap();
    for ip in ["104.16.1.2", "::ffff:104.16.1.2", "2606:4700::1234"] {
        assert!(policy.trusts(ip.parse().unwrap()));
    }
    for ip in ["104.28.0.1", "127.0.0.1", "::1", "2001:db8::1"] {
        assert!(!policy.trusts(ip.parse().unwrap()));
    }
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

#[test]
fn consecutive_violations_reset_on_success_and_share_across_threads() {
    let policy = Arc::new(Admission::new(&Config::default()).unwrap());
    for _ in 0..4 {
        assert!(policy.admit(IP, "/announce", None).is_err());
    }
    assert!(allowed(&policy, IP));
    std::thread::scope(|scope| {
        for _ in 0..5 {
            let policy = policy.clone();
            scope.spawn(move || assert!(policy.admit(IP, &announce("-qB5040-"), None).is_err()));
        }
    });
    assert!(!allowed(&policy, IP));
    assert!(!allowed(&policy, "::ffff:127.0.0.1".parse().unwrap()));
    assert!(allowed(&policy, "::1".parse().unwrap()));
    assert!(allowed(&policy, "127.0.0.2".parse().unwrap()));
}

#[test]
fn sliding_strikes_expire_and_bans_do_not_extend() {
    let mut shard = Shard::default();
    let cfg = ClientConfig::default();
    let start = Instant::now();
    let at = |n| start + Duration::from_secs(n);
    for n in [0, 20, 30, 40, 61] {
        shard.violation(IP, at(n), &cfg);
    }
    assert!(!shard.banned(IP, at(61), &cfg));
    shard.violation(IP, at(62), &cfg);
    assert!(shard.banned(IP, at(62), &cfg));
    assert!(shard.banned(IP, at(3661), &cfg));
    assert!(!shard.banned(IP, at(3662), &cfg));
}

#[test]
fn rate_and_distinct_hash_limits_cover_scrape_and_can_observe() {
    let mut cfg = Config::default();
    cfg.clients.max_requests_per_window = 2;
    cfg.clients.max_torrents_per_window = 1;
    let policy = Admission::new(&cfg).unwrap();
    assert!(allowed(&policy, IP));
    assert!(policy.admit(IP, SCRAPE, Some(UA)).is_ok());
    assert!(!allowed(&policy, IP));
    let other = "192.0.2.1".parse().unwrap();
    let two = format!("{SCRAPE}&info_hash=bbbbbbbbbbbbbbbbbbbb");
    assert!(policy.admit(other, &two, Some(UA)).is_err());
    cfg.clients.rate_observe_only = true;
    let policy = Admission::new(&cfg).unwrap();
    for _ in 0..8 {
        assert!(policy.admit(IP, &two, Some(UA)).is_ok());
    }
    assert!(allowed(&policy, IP));
}

#[test]
fn rate_window_expires_and_full_tables_preserve_existing_bans() {
    let cfg = ClientConfig {
        max_tracked_ips: SHARDS,
        max_requests_per_window: 1,
        ban_threshold: 1,
        ..Default::default()
    };
    let request = Request::parse_http_get_path(SCRAPE).unwrap();
    let other = "192.0.2.1".parse().unwrap();
    let mut shard = Shard::default();
    let now = Instant::now();
    let later = now + Duration::from_secs(cfg.rate_window_secs.into());
    let hash = RandomState::new();
    assert_eq!(shard.check_rate(IP, now, &cfg, &request, &hash), None);
    assert_eq!(
        shard.check_rate(IP, now, &cfg, &request, &hash),
        Some("request_rate")
    );
    assert_eq!(shard.check_rate(other, now, &cfg, &request, &hash), None);
    assert_eq!(shard.check_rate(IP, later, &cfg, &request, &hash), None);
    shard.violation(IP, later, &cfg);
    shard.violation(other, later, &cfg);
    assert!(shard.banned(IP, later, &cfg));
    assert!(!shard.banned(other, later, &cfg));
    shard.clean(later + Duration::from_secs(cfg.ban_secs.into()), &cfg, None);
    let after = later + Duration::from_secs(cfg.ban_secs.into());
    shard.violation(other, after, &cfg);
    assert!(shard.banned(other, after, &cfg));
}

#[test]
fn invalid_reload_keeps_previous_networks_and_unban_is_one_shot() {
    let dir = std::env::temp_dir().join(format!("aquatic-http-rules-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.clients.blocklist_path = dir.join("permanent");
    cfg.clients.unban_path = dir.join("unban");
    let blocklist = &cfg.clients.blocklist_path;
    std::fs::write(blocklist, "192.0.2.0/24 # v4\n192.0.2.1\n2001:db8::/32\n").unwrap();
    let policy = Admission::new(&cfg).unwrap();
    let v4 = "192.0.2.255".parse().unwrap();
    assert!(!allowed(&policy, v4));
    assert!(!allowed(&policy, "2001:db8::1".parse().unwrap()));
    assert!(allowed(&policy, "2001:db9::1".parse().unwrap()));
    std::fs::write(blocklist, "bad").unwrap();
    assert!(policy.reload().is_err());
    assert!(!allowed(&policy, v4));
    std::fs::write(blocklist, "").unwrap();
    let ban = || {
        for _ in 0..5 {
            assert!(policy.admit(IP, "/announce", None).is_err());
        }
    };
    ban();
    assert!(!allowed(&policy, IP));
    std::fs::write(&cfg.clients.unban_path, "127.0.0.0/24").unwrap();
    policy.reload().unwrap();
    assert!(allowed(&policy, IP));
    assert!(allowed(&policy, v4));
    ban();
    policy.reload().unwrap();
    assert!(!allowed(&policy, IP));
    std::fs::remove_dir_all(dir).unwrap();
}
