use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    time::Instant,
};

use aquatic_http_protocol::{common::InfoHash, request::Request};

use super::{count, networks::Networks};
use crate::config::ClientConfig;

pub(super) const SHARDS: usize = 256;

enum Offense {
    Recent(VecDeque<Instant>),
    Banned(Instant),
}

impl Offense {
    fn active(&self, now: Instant, cfg: &ClientConfig) -> bool {
        match self {
            Self::Banned(start) => now.duration_since(*start).as_secs() < cfg.ban_secs.into(),
            Self::Recent(times) => times.back().is_some_and(|t| {
                now.duration_since(*t).as_secs() < cfg.violation_window_secs.into()
            }),
        }
    }
}

struct Window {
    start: Instant,
    requests: u32,
    // No secondary allocation for IPs that request a single torrent.
    first: Option<u64>,
    // Keep the per-IP table compact when most addresses only use one hash.
    #[allow(clippy::box_collection)]
    others: Option<Box<HashSet<u64>>>,
}

impl Window {
    fn new(start: Instant) -> Self {
        Self {
            start,
            requests: 0,
            first: None,
            others: None,
        }
    }

    fn extra_count(&self) -> usize {
        self.others.as_ref().map_or(0, |s| s.len())
    }

    fn active(&self, now: Instant, cfg: &ClientConfig) -> bool {
        now.duration_since(self.start).as_secs() < cfg.rate_window_secs.into()
    }

    fn check(
        &mut self,
        cfg: &ClientConfig,
        request: &Request,
        hasher: &RandomState,
        extra_hashes: &mut usize,
    ) -> Option<&'static str> {
        self.requests = self.requests.saturating_add(1);
        if cfg.max_requests_per_window > 0 && self.requests > cfg.max_requests_per_window {
            return Some("request_rate");
        }
        let limit = cfg.max_torrents_per_window as usize;
        if limit == 0 {
            return None;
        }
        let hashes = match request {
            Request::Announce(a) => std::slice::from_ref(&a.info_hash),
            Request::Scrape(s) => s.info_hashes.as_slice(),
        };
        for InfoHash(hash) in hashes {
            let key = hasher.hash_one(hash);
            if self.first.is_none() {
                self.first = Some(key);
                continue;
            }
            if self.first == Some(key)
                || self
                    .others
                    .as_ref()
                    .is_some_and(|others| others.contains(&key))
            {
                continue;
            }
            if self.extra_count() + 1 >= limit {
                return Some("torrent_rate");
            }
            // Limit the aggregate hash budget as well as the number of IPs.
            // Degrade to request counting once full, without punishing unrelated users.
            if *extra_hashes >= (cfg.max_tracked_ips / SHARDS).saturating_mul(4) {
                count("hash_capacity");
                return None;
            }
            self.others.get_or_insert_with(Default::default).insert(key);
            *extra_hashes += 1;
        }
        None
    }
}

#[derive(Default)]
pub(super) struct Shard {
    offenses: HashMap<IpAddr, Offense>,
    windows: HashMap<IpAddr, Window>,
    extra_hashes: usize,
}

impl Shard {
    pub(super) fn banned(&mut self, ip: IpAddr, now: Instant, cfg: &ClientConfig) -> bool {
        if let Some(offense) = self.offenses.get(&ip) {
            if !offense.active(now, cfg) {
                self.offenses.remove(&ip);
            } else if matches!(offense, Offense::Banned(_)) {
                return true;
            }
        }
        false
    }

    pub(super) fn violation(&mut self, ip: IpAddr, now: Instant, cfg: &ClientConfig) {
        if self.offenses.len() >= cfg.max_tracked_ips / SHARDS && !self.offenses.contains_key(&ip) {
            count("ban_capacity");
            return;
        }
        let offense = self
            .offenses
            .entry(ip)
            .or_insert_with(|| Offense::Recent(VecDeque::new()));
        if let Offense::Recent(times) = offense {
            while times.front().is_some_and(|t| {
                now.duration_since(*t).as_secs() >= cfg.violation_window_secs.into()
            }) {
                times.pop_front();
            }
            times.push_back(now);
            if times.len() >= usize::from(cfg.ban_threshold) {
                *offense = Offense::Banned(now);
                if let Some(window) = self.windows.remove(&ip) {
                    self.extra_hashes -= window.extra_count();
                }
                count("new_ban");
                log::debug!("Temporarily blocked tracker client {ip}");
            }
        }
    }

    pub(super) fn check_rate(
        &mut self,
        ip: IpAddr,
        now: Instant,
        cfg: &ClientConfig,
        request: &Request,
        hasher: &RandomState,
    ) -> Option<&'static str> {
        if cfg.max_requests_per_window == 0 && cfg.max_torrents_per_window == 0 {
            return None;
        }
        if self.windows.len() >= cfg.max_tracked_ips / SHARDS && !self.windows.contains_key(&ip) {
            count("rate_capacity");
            return None;
        }
        let window = self.windows.entry(ip).or_insert_with(|| Window::new(now));
        if !window.active(now, cfg) {
            self.extra_hashes -= window.extra_count();
            *window = Window::new(now);
        }
        window.check(cfg, request, hasher, &mut self.extra_hashes)
    }

    pub(super) fn success(&mut self, ip: IpAddr) {
        self.offenses.remove(&ip);
    }

    pub(super) fn clean(&mut self, now: Instant, cfg: &ClientConfig, unban: Option<&Networks>) {
        self.offenses.retain(|ip, state| {
            state.active(now, cfg) && !unban.is_some_and(|nets| nets.contains(*ip))
        });
        self.windows.retain(|ip, window| {
            let keep = window.active(now, cfg) && !unban.is_some_and(|nets| nets.contains(*ip));
            if !keep {
                self.extra_hashes -= window.extra_count();
            }
            keep
        });
    }
}
