//! Shared HTTP tracker policy. No file I/O or locks across await points.
mod identity;
mod limits;
mod networks;

use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime},
};

use anyhow::ensure;
use aquatic_http_protocol::{
    request::Request,
    response::{FailureResponse, Response},
};
use arc_swap::ArcSwap;

use crate::config::{ClientConfig, Config};
use identity::Identity;
use limits::{Shard, SHARDS};
use networks::{unban_timestamp, Networks};

pub(crate) struct Admission {
    config: ClientConfig,
    identity: Identity,
    proxies: Networks,
    blocked: ArcSwap<Networks>,
    last_unban: Mutex<Option<SystemTime>>,
    shards: Vec<Mutex<Shard>>,
    next_shard: AtomicUsize,
    hash: RandomState,
}

impl Admission {
    pub(crate) fn new(config: &Config) -> anyhow::Result<Self> {
        let cfg = &config.clients;
        let proxies = Networks::parse(config.network.trusted_proxies.iter().map(String::as_str))?;
        ensure!(
            !config.network.runs_behind_reverse_proxy || !proxies.is_empty(),
            "Empty trusted proxy list"
        );
        Ok(Self {
            identity: Identity::new(cfg)?,
            proxies,
            blocked: ArcSwap::from_pointee(Networks::load(&cfg.blocklist_path)?),
            last_unban: Mutex::new(unban_timestamp(&cfg.unban_path)?),
            config: cfg.clone(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            next_shard: AtomicUsize::new(0),
            hash: RandomState::new(),
        })
    }

    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        self.proxies.contains(ip.to_canonical())
    }

    pub(crate) fn admit(
        &self,
        ip: IpAddr,
        path: &str,
        user_agent: Option<&[u8]>,
    ) -> Result<Request, Response> {
        let ip = ip.to_canonical();
        if self.blocked.load().contains(ip) {
            return Err(reject("blocked_ip", "Access denied"));
        }
        let cfg = &self.config;
        let shard = &self.shards[self.hash.hash_one(ip) as usize % SHARDS];
        // Do query parsing and User-Agent matching outside the shared lock.
        let request = Request::parse_http_get_path(path);
        let violation = match &request {
            Ok(req) => self
                .identity
                .violation(cfg, req, user_agent.unwrap_or_default()),
            Err(_) => Some("invalid_request"),
        };

        let mut shard = shard.lock().unwrap();
        let now = Instant::now();
        if shard.banned(ip, now, cfg) {
            return Err(reject("banned", "Temporarily banned"));
        }
        if let Some(reason) = violation {
            shard.violation(ip, now, cfg);
            drop(shard);
            return match request {
                Err(err) => {
                    count(reason);
                    Err(request_parse_error_response(err))
                }
                Ok(_) => Err(reject(reason, "Client not allowed")),
            };
        }
        let request = request.map_err(request_parse_error_response)?;
        if let Some(reason) = shard.check_rate(ip, now, cfg, &request, &self.hash) {
            count(reason);
            if !cfg.rate_observe_only {
                shard.violation(ip, now, cfg);
                return Err(failure("Tracker request limit exceeded"));
            }
        }
        shard.success(ip);
        Ok(request)
    }

    pub(crate) fn reload(&self) -> anyhow::Result<()> {
        let cfg = &self.config;
        let blocked = Networks::load(&cfg.blocklist_path)?;
        let mut previous = self.last_unban.lock().unwrap();
        let updated = unban_timestamp(&cfg.unban_path)?;
        let unban = if updated.is_some() && updated != *previous {
            Some(Networks::load(&cfg.unban_path)?)
        } else {
            None
        };

        // Parse the complete batch before publishing any change.
        self.blocked.store(Arc::new(blocked));
        if let Some(unban) = unban.filter(|list| !list.is_empty()) {
            for shard in &self.shards {
                shard
                    .lock()
                    .unwrap()
                    .clean(Instant::now(), cfg, Some(&unban));
            }
        }
        *previous = updated;
        log::info!("Reloaded HTTP client IP rules");
        Ok(())
    }

    pub(crate) fn clean_next_shards(&self) {
        // Sweep 16 shards per second. Per-request expiry is independent of the sweep.
        let start = self.next_shard.fetch_add(16, Ordering::Relaxed) % SHARDS;
        for shard in &self.shards[start..start + 16] {
            shard
                .lock()
                .unwrap()
                .clean(Instant::now(), &self.config, None);
        }
    }
}

fn count(_reason: &'static str) {
    #[cfg(feature = "metrics")]
    ::metrics::counter!("aquatic_http_policy_events_total", "reason" => _reason).increment(1);
}

fn failure(reason: &'static str) -> Response {
    Response::Failure(FailureResponse::new(reason))
}

fn reject(reason: &'static str, message: &'static str) -> Response {
    count(reason);
    failure(message)
}

pub(crate) fn request_parse_error_response(err: anyhow::Error) -> Response {
    Response::Failure(FailureResponse::new(format!("Invalid request: {err:#}")))
}

#[cfg(test)]
mod tests;
