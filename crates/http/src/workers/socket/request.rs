use std::net::IpAddr;

use anyhow::Context;

use crate::config::{Config, ReverseProxyPeerIpHeaderFormat};

#[derive(Debug, thiserror::Error)]
pub enum RequestParseError {
    #[error("required peer ip header missing or invalid")]
    RequiredPeerIpHeaderMissing(anyhow::Error),
    #[error("invalid request")]
    InvalidRequest(anyhow::Error),
    #[error("method not allowed")]
    MethodNotAllowed,
    #[error("only GET is supported on tracker routes")]
    TrackerMethodNotAllowed,
    #[error("no such route")]
    NotFound,
    #[error("unsupported or ambiguous request body")]
    BadFraming,
    #[error("too many headers")]
    TooManyHeaders,
    #[error("more data needed")]
    MoreDataNeeded,
}

/// The request methods this tracker serves. HTTP methods are case-sensitive
/// (RFC 7231 §4.1) and only these two carry meaning for a tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpRequest<'a> {
    Tracker(&'a str),
    StaticIndex,
}

/// Outcome of parsing a single request from the front of `buffer`.
pub struct ParsedRequest<'a> {
    pub request: HttpRequest<'a>,
    pub user_agent: Option<&'a [u8]>,
    pub keep_alive: bool,
    pub method: HttpMethod,
    /// Number of bytes consumed from `buffer`. Any bytes after this belong to
    /// a subsequent (pipelined) request and must be retained by the caller.
    pub consumed: usize,
    pub opt_peer_ip: Option<IpAddr>,
}

pub fn parse_request<'a>(
    config: &Config,
    buffer: &'a [u8],
) -> Result<ParsedRequest<'a>, RequestParseError> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut http = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(consumed) = http.parse(buffer).map_err(|err| match err {
        httparse::Error::TooManyHeaders => RequestParseError::TooManyHeaders,
        other => RequestParseError::InvalidRequest(other.into()),
    })?
    else {
        return Err(RequestParseError::MoreDataNeeded);
    };
    let path = http
        .path
        .context("no http path")
        .map_err(RequestParseError::InvalidRequest)?;
    let location = path.split_once('?').map_or(path, |(location, _)| location);
    let request = match location {
        "/" | "/index.html" => HttpRequest::StaticIndex,
        "/announce" => HttpRequest::Tracker(path),
        "/scrape" if config.protocol.enable_scrape => HttpRequest::Tracker(path),
        _ => return Err(RequestParseError::NotFound),
    };
    let tracker = matches!(request, HttpRequest::Tracker(_));
    let method = match http.method {
        Some("GET") => HttpMethod::Get,
        _ if tracker => return Err(RequestParseError::TrackerMethodNotAllowed),
        Some("HEAD") => HttpMethod::Head,
        _ => return Err(RequestParseError::MethodNotAllowed),
    };

    // httparse's consumed count ends at the blank line. Only a bodyless request
    // can safely hand the remaining bytes to the next iteration.
    let mut length_seen = false;
    let mut keep_alive = config.network.keep_alive && http.version == Some(1);
    let mut user_agent = None;
    for header in http.headers.iter() {
        if header.name.eq_ignore_ascii_case("Content-Length") {
            let value = header.value.trim_ascii();
            if length_seen || value.is_empty() || !value.iter().all(|&b| b == b'0') {
                return Err(RequestParseError::BadFraming);
            }
            length_seen = true;
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err(RequestParseError::BadFraming);
        } else if header.name.eq_ignore_ascii_case("Connection") {
            if header
                .value
                .split(|&b| b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"))
            {
                keep_alive = false;
            }
        } else if header.name.eq_ignore_ascii_case("User-Agent") {
            // Treat ambiguous duplicate user agents as a missing identity.
            user_agent = Some(if user_agent.is_some() {
                &b""[..]
            } else {
                header.value.trim_ascii()
            });
        }
    }
    let opt_peer_ip = if config.network.runs_behind_reverse_proxy && tracker {
        Some(
            parse_forwarded_header(
                &config.network.reverse_proxy_ip_header_name,
                config.network.reverse_proxy_ip_header_format,
                http.headers,
            )
            .map_err(RequestParseError::RequiredPeerIpHeaderMissing)?,
        )
    } else {
        None
    };
    Ok(ParsedRequest {
        request,
        method,
        user_agent,
        consumed,
        opt_peer_ip,
        keep_alive,
    })
}

fn parse_forwarded_header(
    header_names: &str,
    header_format: ReverseProxyPeerIpHeaderFormat,
    headers: &[httparse::Header<'_>],
) -> anyhow::Result<IpAddr> {
    if let Some(header_name) = configured_single_header_name(header_names) {
        return parse_named_forwarded_header(header_name, header_format, headers)?
            .context("header not present");
    }

    let mut saw_configured_header_name = false;

    for header_name in configured_header_names(header_names) {
        saw_configured_header_name = true;

        if let Some(peer_ip) = parse_named_forwarded_header(header_name, header_format, headers)? {
            return Ok(peer_ip);
        }
    }

    if saw_configured_header_name {
        Err(anyhow::anyhow!("header not present"))
    } else {
        Err(anyhow::anyhow!("no header name configured"))
    }
}

fn parse_named_forwarded_header(
    header_name: &str,
    header_format: ReverseProxyPeerIpHeaderFormat,
    headers: &[httparse::Header<'_>],
) -> anyhow::Result<Option<IpAddr>> {
    if header_name.eq_ignore_ascii_case("CF-Connecting-IP") {
        let mut matches = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(header_name));
        if let Some(first) = matches.next() {
            anyhow::ensure!(matches.next().is_none(), "ambiguous CF-Connecting-IP");
            return Ok(Some(std::str::from_utf8(first.value)?.trim().parse()?));
        }
        return Ok(None);
    }
    for header in headers.iter().rev() {
        if header.name.eq_ignore_ascii_case(header_name) {
            return parse_forwarded_header_value(header_name, header_format, header.value)
                .map(Some);
        }
    }

    Ok(None)
}

fn parse_forwarded_header_value(
    header_name: &str,
    header_format: ReverseProxyPeerIpHeaderFormat,
    value: &[u8],
) -> anyhow::Result<IpAddr> {
    match header_format {
        ReverseProxyPeerIpHeaderFormat::LastAddress => ::std::str::from_utf8(value)?
            .rsplit(',')
            .next()
            .context("no header value")?
            .trim()
            .parse::<IpAddr>()
            .with_context(|| format!("parse {} header IP", header_name)),
    }
}

fn configured_single_header_name(header_names: &str) -> Option<&str> {
    let header_name = header_names.trim();

    if header_name.is_empty() || header_name.as_bytes().contains(&b',') {
        None
    } else {
        Some(header_name)
    }
}

fn configured_header_names(header_names: &str) -> impl Iterator<Item = &str> {
    header_names
        .split(',')
        .map(str::trim)
        .filter(|header_name| !header_name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST_START: &str = "GET /announce?info_hash=%04%0bkV%3f%5cr%14%a6%b7%98%adC%c3%c9.%40%24%00%b9&peer_id=-ABC940-5ert69muw5t8&port=12345&uploaded=1&downloaded=2&left=3&numwant=0&key=4ab4b877&compact=1&supportcrypto=1&event=started HTTP/1.1\r\nHost: example.com\r\n";

    #[test]
    fn test_parse_peer_ip_header_multiple() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;
        config.network.reverse_proxy_ip_header_name = "X-Forwarded-For".into();
        config.network.reverse_proxy_ip_header_format = ReverseProxyPeerIpHeaderFormat::LastAddress;

        let mut request = REQUEST_START.to_string();

        request.push_str("X-Forwarded-For: 200.0.0.1\r\n");
        request.push_str("X-Forwarded-For: 1.2.3.4, 5.6.7.8,9.10.11.12\r\n");
        request.push_str("\r\n");

        let expected_ip = IpAddr::from([9, 10, 11, 12]);

        assert_eq!(
            parse_request(&config, request.as_bytes())
                .unwrap()
                .opt_peer_ip
                .unwrap(),
            expected_ip
        )
    }

    #[test]
    fn test_parse_peer_ip_header_single() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;
        config.network.reverse_proxy_ip_header_name = "X-Forwarded-For".into();
        config.network.reverse_proxy_ip_header_format = ReverseProxyPeerIpHeaderFormat::LastAddress;

        let mut request = REQUEST_START.to_string();

        request.push_str("X-Forwarded-For: 1.2.3.4, 5.6.7.8,9.10.11.12\r\n");
        request.push_str("X-Forwarded-For: 200.0.0.1\r\n");
        request.push_str("\r\n");

        let expected_ip = IpAddr::from([200, 0, 0, 1]);

        assert_eq!(
            parse_request(&config, request.as_bytes())
                .unwrap()
                .opt_peer_ip
                .unwrap(),
            expected_ip
        )
    }

    #[test]
    fn test_parse_peer_ip_header_fallback_name() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;
        config.network.reverse_proxy_ip_header_name = "X-Forwarded-For, CF-Connecting-IP".into();
        config.network.reverse_proxy_ip_header_format = ReverseProxyPeerIpHeaderFormat::LastAddress;

        let mut request = REQUEST_START.to_string();

        request.push_str("CF-Connecting-IP: 203.0.113.7\r\n");
        request.push_str("\r\n");

        let expected_ip = IpAddr::from([203, 0, 113, 7]);

        assert_eq!(
            parse_request(&config, request.as_bytes())
                .unwrap()
                .opt_peer_ip
                .unwrap(),
            expected_ip
        )
    }

    #[test]
    fn test_parse_peer_ip_header_does_not_fallback_after_invalid_present_header() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;
        config.network.reverse_proxy_ip_header_name = "X-Forwarded-For, CF-Connecting-IP".into();
        config.network.reverse_proxy_ip_header_format = ReverseProxyPeerIpHeaderFormat::LastAddress;

        let mut request = REQUEST_START.to_string();

        request.push_str("X-Forwarded-For: not-an-ip\r\n");
        request.push_str("CF-Connecting-IP: 203.0.113.7\r\n");
        request.push_str("\r\n");

        let res = parse_request(&config, request.as_bytes());

        assert!(matches!(
            res,
            Err(RequestParseError::RequiredPeerIpHeaderMissing(_))
        ));
    }

    #[test]
    fn test_parse_peer_ip_header_case_insensitive_name() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;
        config.network.reverse_proxy_ip_header_name = "X-Forwarded-For".into();
        config.network.reverse_proxy_ip_header_format = ReverseProxyPeerIpHeaderFormat::LastAddress;

        let mut request = REQUEST_START.to_string();

        request.push_str("x-forwarded-for: 198.51.100.9\r\n");
        request.push_str("\r\n");

        let expected_ip = IpAddr::from([198, 51, 100, 9]);

        assert_eq!(
            parse_request(&config, request.as_bytes())
                .unwrap()
                .opt_peer_ip
                .unwrap(),
            expected_ip
        )
    }

    #[test]
    fn test_parse_peer_ip_header_no_header() {
        let mut config = Config::default();

        config.network.runs_behind_reverse_proxy = true;

        let mut request = REQUEST_START.to_string();

        request.push_str("\r\n");

        let res = parse_request(&config, request.as_bytes());

        assert!(matches!(
            res,
            Err(RequestParseError::RequiredPeerIpHeaderMissing(_))
        ));
    }

    #[test]
    fn test_parse_invalid_complete_request() {
        let config = Config::default();
        let res = parse_request(
            &config,
            b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );

        assert!(matches!(res, Err(RequestParseError::NotFound)));
    }

    #[test]
    fn test_parse_static_index_request() {
        let config = Config::default();

        for path in ["/", "/index.html"] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let parsed = parse_request(&config, request.as_bytes()).unwrap();

            assert_eq!(parsed.request, HttpRequest::StaticIndex);
            assert_eq!(parsed.method, HttpMethod::Get);
            assert!(parsed.opt_peer_ip.is_none());
        }

        let mut request = String::from("GET / HTTP/1.1\r\n");

        for index in 0..32 {
            request.push_str(&format!("X-Test-{index}: value\r\n"));
        }

        request.push_str("\r\n");

        let parsed = parse_request(&config, request.as_bytes()).unwrap();

        assert_eq!(parsed.request, HttpRequest::StaticIndex);
        assert!(parsed.opt_peer_ip.is_none());
    }

    #[test]
    fn test_parse_head_method_is_accepted() {
        let config = Config::default();
        let request = "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n";

        let parsed = parse_request(&config, request.as_bytes()).unwrap();

        assert_eq!(parsed.request, HttpRequest::StaticIndex);
        assert_eq!(parsed.method, HttpMethod::Head);
    }

    #[test]
    fn test_parse_unsupported_method_is_rejected() {
        let config = Config::default();

        for method in ["POST", "PUT", "DELETE", "OPTIONS", "get"] {
            let request = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let res = parse_request(&config, request.as_bytes());

            assert!(
                matches!(res, Err(RequestParseError::MethodNotAllowed)),
                "{method} should be rejected"
            );
        }
    }

    #[test]
    fn test_parse_reports_consumed_length_and_leaves_pipelined_request() {
        let config = Config::default();

        let first = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let second = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let combined = format!("{first}{second}");

        let parsed = parse_request(&config, combined.as_bytes()).unwrap();

        assert_eq!(parsed.request, HttpRequest::StaticIndex);
        // Only the first request must be consumed, leaving the second intact.
        assert_eq!(parsed.consumed, first.len());
        assert_eq!(&combined.as_bytes()[parsed.consumed..], second.as_bytes());
    }

    #[test]
    fn connection_policy_applies_to_each_message() {
        let mut config = Config::default();
        for (version, headers, expected) in [
            ("1.1", "", true),
            ("1.0", "", false),
            ("1.1", "Connection: keep-alive, ClOsE\r\n", false),
            (
                "1.1",
                "Connection: close\r\nConnection: keep-alive\r\n",
                false,
            ),
            ("1.1", "Content-Length: 0\r\n", true),
        ] {
            let request = format!("GET / HTTP/{version}\r\n{headers}\r\n");
            assert_eq!(
                parse_request(&config, request.as_bytes())
                    .unwrap()
                    .keep_alive,
                expected
            );
        }
        config.network.keep_alive = false;
        assert!(
            !parse_request(&config, b"GET / HTTP/1.1\r\n\r\n")
                .unwrap()
                .keep_alive
        );
    }

    #[test]
    fn does_not_reuse_unconsumed_bodies() {
        for header in [
            "Content-Length: 4",
            "Content-Length: -1",
            "Content-Length: 0\r\nContent-Length: 0",
            "Transfer-Encoding: chunked",
            "Content-Length: 0\r\nTransfer-Encoding: identity",
        ] {
            let req = format!("GET / HTTP/1.1\r\n{header}\r\n\r\n");
            assert!(matches!(
                parse_request(&Config::default(), req.as_bytes()),
                Err(RequestParseError::BadFraming)
            ));
        }
    }

    #[test]
    fn scrape_route_opt_in_and_tracker_is_get_only() {
        let mut cfg = Config::default();
        let bytes = b"GET /scrape?bad HTTP/1.1\r\n\r\n";
        assert!(matches!(
            parse_request(&cfg, bytes),
            Err(RequestParseError::NotFound)
        ));
        cfg.protocol.enable_scrape = true;
        assert!(parse_request(&cfg, bytes).is_ok());
        for route in ["announce", "scrape"] {
            let req = format!("HEAD /{route} HTTP/1.1\r\n\r\n");
            assert!(matches!(
                parse_request(&cfg, req.as_bytes()),
                Err(RequestParseError::TrackerMethodNotAllowed)
            ));
        }
    }
}
