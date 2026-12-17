//! Shared HTTP tracker policy. No file I/O or locks across await points.
mod identity;
mod networks;

use std::net::IpAddr;

use anyhow::ensure;
use aquatic_http_protocol::{
    request::Request,
    response::{FailureResponse, Response},
};

use crate::config::{ClientConfig, Config};
use identity::Identity;
use networks::Networks;

pub(crate) struct Admission {
    config: ClientConfig,
    identity: Identity,
    proxies: Networks,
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
            config: cfg.clone(),
        })
    }

    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        self.proxies.contains(ip.to_canonical())
    }

    pub(crate) fn admit(
        &self,
        _ip: IpAddr,
        path: &str,
        user_agent: Option<&[u8]>,
    ) -> Result<Request, Response> {
        let cfg = &self.config;
        let request = Request::parse_http_get_path(path);
        let violation = match &request {
            Ok(req) => self
                .identity
                .violation(cfg, req, user_agent.unwrap_or_default()),
            Err(_) => Some("invalid_request"),
        };

        if let Some(reason) = violation {
            return match request {
                Err(err) => {
                    count(reason);
                    Err(request_parse_error_response(err))
                }
                Ok(_) => Err(reject(reason, "Client not allowed")),
            };
        }
        request.map_err(request_parse_error_response)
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
