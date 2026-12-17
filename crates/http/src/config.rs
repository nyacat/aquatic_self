use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    path::PathBuf,
};

use anyhow::ensure;
use aquatic_common::{access_list::AccessListConfig, privileges::PrivilegeConfig};
use aquatic_toml_config::TomlConfig;
use serde::{Deserialize, Serialize};
#[cfg(feature = "metrics")]
use std::net::SocketAddr;

use aquatic_common::cli::LogLevel;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, TomlConfig, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReverseProxyPeerIpHeaderFormat {
    #[default]
    LastAddress,
}

/// aquatic_http configuration
#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Number of socket workers. Leave CPU capacity for swarm workers.
    ///
    /// Socket workers receive requests from the socket, parse them and send
    /// them on to the swarm workers. They then receive responses from the
    /// swarm workers, encode them and send them back over the socket.
    pub socket_workers: usize,
    /// Number of swarm workers (1 to 256). Start with one and measure.
    ///
    /// Swarm workers receive a number of requests from socket workers,
    /// generate responses and send them back to the socket workers.
    pub swarm_workers: usize,
    pub log_level: LogLevel,
    pub network: NetworkConfig,
    pub protocol: ProtocolConfig,
    pub cleaning: CleaningConfig,
    pub privileges: PrivilegeConfig,
    /// HTTP tracker admission rules. These do not apply to the home page.
    pub clients: ClientConfig,
    /// Optional home page, reloaded on SIGUSR1.
    pub static_index: StaticIndexConfig,
    /// Access list configuration
    ///
    /// The file is read on start and when the program receives `SIGUSR1`. If
    /// initial parsing fails, the program exits. Later failures result in in
    /// emitting of an error-level log message, while successful updates of the
    /// access list result in emitting of an info-level log message.
    pub access_list: AccessListConfig,
    #[cfg(feature = "metrics")]
    pub metrics: MetricsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket_workers: 1,
            swarm_workers: 1,
            log_level: LogLevel::default(),
            network: NetworkConfig::default(),
            protocol: ProtocolConfig::default(),
            cleaning: CleaningConfig::default(),
            privileges: PrivilegeConfig::default(),
            static_index: StaticIndexConfig::default(),
            clients: ClientConfig::default(),
            access_list: AccessListConfig::default(),
            #[cfg(feature = "metrics")]
            metrics: Default::default(),
        }
    }
}

impl Config {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        let network = &self.network;
        ensure!(network.use_ipv4 || network.use_ipv6, "Enable IPv4 or IPv6");
        ensure!(
            self.socket_workers > 0 && (1..=256).contains(&self.swarm_workers),
            "socket_workers must be positive and swarm_workers must be 1..=256"
        );
        ensure!(network.tcp_backlog > 0, "tcp_backlog must be positive");
        ensure!(
            network.request_read_timeout_ms > 0
                && network.keep_alive_idle_timeout_ms > 0
                && network.internal_response_timeout_ms > 0,
            "Network timeouts must be positive"
        );
        ensure!(
            self.cleaning.torrent_cleaning_interval > 0
                && self.cleaning.connection_cleaning_interval > 0
                && self.cleaning.max_connection_idle > 0
                && self.cleaning.max_peer_age > 0,
            "Cleaning intervals and lifetimes must be positive"
        );
        ensure!(
            self.protocol.peer_announce_interval > 0,
            "peer_announce_interval must be positive"
        );
        ensure!(
            !self.protocol.enable_scrape || self.protocol.max_scrape_torrents > 0,
            "max_scrape_torrents must be positive when scrape is enabled"
        );
        #[cfg(feature = "metrics")]
        ensure!(
            self.metrics.torrent_count_update_interval > 0,
            "torrent_count_update_interval must be positive"
        );
        if network.runs_behind_reverse_proxy {
            ensure!(
                !network.trusted_proxies.is_empty(),
                "Specify trusted_proxies in reverse proxy mode"
            );
            for name in network
                .reverse_proxy_ip_header_name
                .split(',')
                .map(str::trim)
            {
                ensure!(
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "Invalid reverse_proxy_ip_header_name"
                );
            }
        }
        let clients = &self.clients;
        ensure!(
            clients.ban_threshold > 0
                && clients.violation_window_secs > 0
                && clients.ban_secs > 0
                && clients.rate_window_secs > 0,
            "Client windows, ban threshold and duration must be positive"
        );
        ensure!(
            clients.max_tracked_ips >= 256,
            "max_tracked_ips must be at least 256"
        );
        ensure!(
            clients.blocklist_path.as_os_str().is_empty()
                || clients.blocklist_path != clients.unban_path,
            "blocklist_path and unban_path must differ"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientConfig {
    /// Require a matching peer ID and User-Agent for announce, and a recognized User-Agent for scrape.
    pub require_whitelist: bool,
    /// Additional peer prefix and User-Agent product pairs such as "-XY=MyClient".
    pub extra_clients: Vec<String>,
    /// Case-sensitive peer ID prefixes that override the allowlist.
    pub blocked_peer_prefixes: Vec<String>,
    /// Case-insensitive substrings that override the allowlist.
    pub blocked_user_agents: Vec<String>,
    /// Optional file with one IP or CIDR per line, reloaded on SIGUSR1.
    pub blocklist_path: PathBuf,
    /// On SIGUSR1 read a newly written list of IPs or CIDRs to clear temporary bans and counters.
    pub unban_path: PathBuf,
    /// Consecutive policy violations within the sliding window that trigger a temporary ban.
    pub ban_threshold: u8,
    pub violation_window_secs: u32,
    pub ban_secs: u32,
    /// Per-IP traffic counters use a fixed window starting on first use.
    pub rate_window_secs: u32,
    /// Set either limit to zero to disable it.
    pub max_requests_per_window: u32,
    pub max_torrents_per_window: u32,
    /// Count rate violations without rejecting them. Explicit identity rules still apply.
    pub rate_observe_only: bool,
    /// Total per-table capacity shared across socket workers and split across 256 shards.
    pub max_tracked_ips: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            require_whitelist: true,
            extra_clients: Vec::new(),
            blocked_peer_prefixes: Vec::new(),
            blocked_user_agents: [
                "markscan",
                "maskscan",
                "crawler",
                "spider",
                "googlebot",
                "bingbot",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            blocklist_path: PathBuf::new(),
            unban_path: "./unban-ips.txt".into(),
            ban_threshold: 5,
            violation_window_secs: 60,
            ban_secs: 3600,
            rate_window_secs: 60,
            max_requests_per_window: 2400,
            max_torrents_per_window: 1200,
            rate_observe_only: false,
            max_tracked_ips: 1_048_576,
        }
    }
}

impl aquatic_common::cli::Config for Config {
    fn get_log_level(&self) -> Option<LogLevel> {
        Some(self.log_level)
    }
}

#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StaticIndexConfig {
    /// With an empty path use ./index.html if present, otherwise a built-in page.
    /// An explicit path must be readable at startup. Failed reloads retain the old page.
    ///
    /// If using chroot mode, path must be relative to new root.
    pub path: PathBuf,
}

impl Default for StaticIndexConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Use IPv4
    pub use_ipv4: bool,
    /// Use IPv6
    pub use_ipv6: bool,
    /// IPv4 address and port
    ///
    /// Examples:
    /// - Use 0.0.0.0:3000 to bind to all interfaces on port 3000
    /// - Use 127.0.0.1:3000 to bind to the loopback interface (localhost) on
    ///   port 3000
    pub address_ipv4: SocketAddrV4,
    /// IPv6 address and port
    ///
    /// Examples:
    /// - Use [::]:3000 to bind to all interfaces on port 3000
    /// - Use [::1]:3000 to bind to the loopback interface (localhost) on
    ///   port 3000
    pub address_ipv6: SocketAddrV6,
    /// Maximum number of pending TCP connections
    pub tcp_backlog: i32,
    /// Enable TLS
    ///
    /// The TLS files are read on start and when the program receives `SIGUSR1`.
    /// If initial parsing fails, the program exits. Later failures result in
    /// in emitting of an error-level log message, while successful updates
    /// result in emitting of an info-level log message. Updates only affect
    /// new connections.
    pub enable_tls: bool,
    /// Path to TLS certificate (PEM-encoded X.509 certificate chain)
    pub tls_certificate_path: PathBuf,
    /// Path to TLS private key (unencrypted PKCS#8 PEM)
    pub tls_private_key_path: PathBuf,
    /// Keep connections alive after sending a response
    pub keep_alive: bool,
    /// Maximum milliseconds of silence between requests on a reused connection.
    pub keep_alive_idle_timeout_ms: u64,
    /// Maximum milliseconds to finish TLS negotiation or one HTTP request header
    pub request_read_timeout_ms: u64,
    /// Deadline in milliseconds for all swarm sends and responses for a request
    pub internal_response_timeout_ms: u64,
    /// Does tracker run behind reverse proxy?
    ///
    /// MUST be set to false if not running behind reverse proxy.
    ///
    /// If set to true, make sure that reverse_proxy_ip_header_name and
    /// reverse_proxy_ip_header_format are set to match your reverse proxy
    /// setup.
    ///
    /// More info on what can go wrong when running behind reverse proxies:
    /// https://adam-p.ca/blog/2022/03/x-forwarded-for/
    pub runs_behind_reverse_proxy: bool,
    /// IPs or CIDRs allowed to supply client IP headers in proxy mode.
    /// Include every trusted origin proxy. All other TCP sources are rejected.
    pub trusted_proxies: Vec<String>,
    /// Name of header set by reverse proxy to indicate peer ip.
    ///
    /// Cloudflare origins should use only CF-Connecting-IP and include the
    /// Cloudflare IP ranges in trusted_proxies. This header must be a single IP.
    /// A comma-separated list may be used when several trusted proxies set
    /// different headers. Earlier names have higher precedence.
    pub reverse_proxy_ip_header_name: String,
    /// How to extract peer IP from header field
    ///
    /// Options:
    /// - last_address: use the last address in the last instance of the
    ///   header. Works with typical multi-IP setups (e.g., "X-Forwarded-For")
    ///   as well as for single-IP setups (e.g., nginx "X-Real-IP")
    pub reverse_proxy_ip_header_format: ReverseProxyPeerIpHeaderFormat,
    /// Set flag on IPv6 socket to only accept IPv6 traffic.
    ///
    /// This should typically be set to true unless your OS does not support
    /// double-stack sockets (that is, sockets that receive both IPv4 and IPv6
    /// packets).
    pub set_only_ipv6: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            use_ipv4: true,
            use_ipv6: true,
            address_ipv4: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3000),
            address_ipv6: SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3000, 0, 0),
            enable_tls: false,
            tls_certificate_path: "".into(),
            tls_private_key_path: "".into(),
            tcp_backlog: 1024,
            keep_alive: true,
            keep_alive_idle_timeout_ms: 10_000,
            request_read_timeout_ms: 10_000,
            internal_response_timeout_ms: 10_000,
            runs_behind_reverse_proxy: false,
            trusted_proxies: vec!["127.0.0.1".into(), "::1".into()],
            reverse_proxy_ip_header_name: "X-Forwarded-For".into(),
            reverse_proxy_ip_header_format: Default::default(),
            set_only_ipv6: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtocolConfig {
    /// Register /scrape. Disabled requests return 404 without entering the tracker.
    pub enable_scrape: bool,
    /// Maximum number of torrents per whole scrape request before partitioning
    pub max_scrape_torrents: usize,
    /// Maximum number of requested peers to accept in announce request
    pub max_peers: usize,
    /// Ask peers to announce this often (seconds)
    pub peer_announce_interval: usize,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            enable_scrape: false,
            max_scrape_torrents: 100,
            max_peers: 50,
            peer_announce_interval: 120,
        }
    }
}

#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CleaningConfig {
    /// Clean peers this often (seconds)
    pub torrent_cleaning_interval: u64,
    /// Clean connections this often (seconds)
    pub connection_cleaning_interval: u64,
    /// Remove peers that have not announced for this long (seconds)
    pub max_peer_age: u32,
    /// Remove connections that haven't seen valid requests for this long (seconds)
    pub max_connection_idle: u32,
}

impl Default for CleaningConfig {
    fn default() -> Self {
        Self {
            torrent_cleaning_interval: 30,
            connection_cleaning_interval: 60,
            max_peer_age: 1800,
            max_connection_idle: 180,
        }
    }
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, PartialEq, TomlConfig, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Run a prometheus endpoint
    pub run_prometheus_endpoint: bool,
    /// Address to run prometheus endpoint on
    pub prometheus_endpoint_address: SocketAddr,
    /// Update metrics for torrent count this often (seconds)
    pub torrent_count_update_interval: u64,
}

#[cfg(feature = "metrics")]
impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            run_prometheus_endpoint: false,
            prometheus_endpoint_address: SocketAddr::from(([0, 0, 0, 0], 9000)),
            torrent_count_update_interval: 10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    ::aquatic_toml_config::gen_serialize_deserialize_test!(Config);

    #[test]
    fn reject_invalid_configuration_before_starting_workers() {
        for mutate in [
            |cfg: &mut Config| cfg.socket_workers = 0,
            |cfg: &mut Config| cfg.swarm_workers = 0,
            |cfg: &mut Config| cfg.swarm_workers = 257,
            |cfg: &mut Config| cfg.network.request_read_timeout_ms = 0,
            |cfg: &mut Config| cfg.network.keep_alive_idle_timeout_ms = 0,
            |cfg: &mut Config| cfg.network.internal_response_timeout_ms = 0,
            |cfg: &mut Config| cfg.cleaning.torrent_cleaning_interval = 0,
            |cfg: &mut Config| cfg.cleaning.connection_cleaning_interval = 0,
            |cfg: &mut Config| cfg.clients.ban_threshold = 0,
            |cfg: &mut Config| cfg.clients.max_tracked_ips = 0,
            |cfg: &mut Config| {
                cfg.protocol.enable_scrape = true;
                cfg.protocol.max_scrape_torrents = 0;
            },
            |cfg: &mut Config| {
                cfg.network.runs_behind_reverse_proxy = true;
                cfg.network.reverse_proxy_ip_header_name = " , ".into();
            },
        ] {
            let mut cfg = Config::default();
            mutate(&mut cfg);
            assert!(cfg.validate().is_err());
        }
    }
}
