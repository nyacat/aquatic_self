//! Shared HTTP tracker policy. No file I/O or locks across await points.
mod identity;

use std::net::IpAddr;

use aquatic_http_protocol::{
    request::Request,
    response::{FailureResponse, Response},
};

use crate::config::{ClientConfig, Config};
use identity::Identity;

pub(crate) struct Admission {
    config: ClientConfig,
    identity: Identity,
}

impl Admission {
    pub(crate) fn new(config: &Config) -> anyhow::Result<Self> {
        let cfg = &config.clients;
        Ok(Self {
            identity: Identity::new(cfg)?,
            config: cfg.clone(),
        })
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
