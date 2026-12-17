use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use aquatic_common::access_list::{create_access_list_cache, AccessListArcSwap, AccessListCache};
use aquatic_common::rustls_config::RustlsConfig;
use aquatic_common::{CanonicalSocketAddr, ServerStartInstant};
use aquatic_http_protocol::common::InfoHash;
use aquatic_http_protocol::request::{Request, ScrapeRequest};
use aquatic_http_protocol::response::{FailureResponse, Response, ScrapeResponse};
use arc_swap::ArcSwap;
use futures_lite::future::race;
use futures_lite::{AsyncReadExt, AsyncWriteExt};
use futures_rustls::TlsAcceptor;
use glommio::net::TcpStream;
use glommio::timer::Timer;

use crate::common::*;
use crate::config::Config;

#[cfg(feature = "metrics")]
use super::peer_addr_to_ip_version_str;
use super::request::{parse_request, HttpMethod, HttpRequest, RequestParseError};
use super::{PendingResponseGuard, SocketWorkerState};

const REQUEST_BUFFER_SIZE: usize = 16 * 1024;
const INITIAL_REQUEST_SIZE: usize = 1024;
const RESPONSE_BUFFER_SIZE: usize = 512;
const MAX_RETAINED_CAPACITY: usize = 4096;

const RESPONSE_HEADER_A: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: ";
/// Header-block terminator for a persistent (keep-alive) connection.
const RESPONSE_HEADER_TAIL: &[u8] = b"\r\n\r\n";
/// Header-block terminator when the connection will be closed after this
/// response. HTTP/1.1 defaults to persistent connections, so RFC 7230 §6.1
/// requires a server that is about to close to advertise `Connection: close`;
/// otherwise clients/proxies keep the socket pooled and fail on reuse.
const RESPONSE_HEADER_TAIL_CONNECTION_CLOSE: &[u8] = b"\r\nConnection: close\r\n\r\n";
const STATIC_INDEX_HEADER_A: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";
const METHOD_NOT_ALLOWED_RESPONSE: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TRACKER_METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TIMEOUT: &[u8] =
    b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[inline]
fn response_header_tail(keep_alive: bool) -> &'static [u8] {
    if keep_alive {
        RESPONSE_HEADER_TAIL
    } else {
        RESPONSE_HEADER_TAIL_CONNECTION_CLOSE
    }
}

enum Incoming {
    Index(HttpMethod),
    Tracker(CanonicalSocketAddr, Result<Request, Response>),
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("inactive")]
    Inactive,
    #[error("socket peer addr extraction failed")]
    NoSocketPeerAddr(String),
    #[error("request buffer full")]
    RequestBufferFull,
    #[error("request parse error: {0}")]
    RequestParse(anyhow::Error),
    #[error("rejected HTTP request")]
    HttpError(&'static [u8]),
    #[error("response buffer write error: {0}")]
    ResponseBufferWrite(::std::io::Error),
    #[error("peer closed")]
    PeerClosed,
    #[error("response receiver closed")]
    ResponseReceiverClosed,
    #[error("internal response timeout")]
    InternalResponseTimeout,
    #[error("request read timeout")]
    RequestReadTimeout,
    #[error("unexpected internal response")]
    UnexpectedInternalResponse,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_connection(
    config: Rc<Config>,
    access_list: Arc<AccessListArcSwap>,
    socket_worker_state: SocketWorkerState,
    server_start_instant: ServerStartInstant,
    opt_tls_config: Option<Arc<ArcSwap<RustlsConfig>>>,
    valid_until: Rc<RefCell<ValidUntil>>,
    stream: TcpStream,
) -> Result<(), ConnectionError> {
    let access_list_cache = create_access_list_cache(&access_list);
    let static_index_cache = create_static_index_cache(&socket_worker_state.static_index);
    let request_buffer = vec![0u8; INITIAL_REQUEST_SIZE];

    let response_buffer = Vec::new();

    let remote_addr = stream
        .peer_addr()
        .map_err(|err| ConnectionError::NoSocketPeerAddr(err.to_string()))?;

    let peer_addr = CanonicalSocketAddr::new(remote_addr);

    if let Some(tls_config) = opt_tls_config {
        let tls_acceptor: TlsAcceptor = tls_config.load_full().into();
        let stream = request_read_timeout(config.network.request_read_timeout_ms, async {
            Ok(tls_acceptor.accept(stream).await.context("tls accept")?)
        })
        .await?;

        let mut conn = Connection {
            config,
            access_list_cache,
            static_index_cache,
            socket_worker_state,
            valid_until,
            server_start_instant,
            peer_addr,
            request_buffer,
            request_buffer_position: 0,
            response_buffer,
            stream,
        };

        conn.run().await
    } else {
        let mut conn = Connection {
            config,
            access_list_cache,
            static_index_cache,
            socket_worker_state,
            valid_until,
            server_start_instant,
            peer_addr,
            request_buffer,
            request_buffer_position: 0,
            response_buffer,
            stream,
        };

        conn.run().await
    }
}

struct Connection<S> {
    config: Rc<Config>,
    access_list_cache: AccessListCache,
    static_index_cache: StaticIndexCache,
    socket_worker_state: SocketWorkerState,
    valid_until: Rc<RefCell<ValidUntil>>,
    server_start_instant: ServerStartInstant,
    peer_addr: CanonicalSocketAddr,
    request_buffer: Vec<u8>,
    request_buffer_position: usize,
    response_buffer: Vec<u8>,
    stream: S,
}

impl<S> Connection<S>
where
    S: futures::AsyncRead + futures::AsyncWrite + Unpin + 'static,
{
    async fn run(&mut self) -> Result<(), ConnectionError> {
        loop {
            let timeout = self.config.network.request_read_timeout_ms;
            let (incoming, keep_alive) = match request_read_timeout(timeout, self.read_request())
                .await
            {
                Ok(message) => message,
                Err(ConnectionError::RequestReadTimeout) if self.request_buffer_position == 0 => {
                    break
                }
                Err(err) => {
                    // Never send a body on a partially parsed HEAD, or reuse a connection
                    // whose message boundary was not established.
                    let bytes = match err {
                        ConnectionError::HttpError(bytes) => bytes,
                        ConnectionError::RequestReadTimeout => TIMEOUT,
                        ConnectionError::RequestBufferFull => TOO_LARGE,
                        ConnectionError::RequestParse(_) => BAD_REQUEST,
                        other => return Err(other),
                    };
                    write_response_bytes_to_stream(
                        &mut self.stream,
                        bytes,
                        self.config.network.enable_tls,
                    )
                    .await?;
                    break;
                }
            };
            if let Some(expiry) = ValidUntil::new(
                self.server_start_instant,
                self.config.cleaning.max_connection_idle,
            ) {
                *self.valid_until.borrow_mut() = expiry;
            }

            match incoming {
                Incoming::Index(method) => {
                    self.write_static_index_response(keep_alive, method == HttpMethod::Head)
                        .await?
                }
                Incoming::Tracker(peer_addr, request) => {
                    let response = match request {
                        Err(failure) => failure,
                        Ok(request) => {
                            let deadline = self.config.network.internal_response_timeout_ms;
                            match dispatch_timeout(deadline, self.dispatch(request, peer_addr))
                                .await
                            {
                                Ok(response) => response,
                                Err(
                                    ConnectionError::InternalResponseTimeout
                                    | ConnectionError::ResponseReceiverClosed,
                                ) => internal_error_response(),
                                Err(err) => return Err(err),
                            }
                        }
                    };
                    self.write_response(&response, peer_addr, keep_alive)
                        .await?;
                }
            }
            if !keep_alive {
                break;
            }
            if self.request_buffer_position == 0
                && self.request_buffer.len() > MAX_RETAINED_CAPACITY
            {
                self.request_buffer = vec![0; INITIAL_REQUEST_SIZE];
            }
            if self.response_buffer.capacity() > MAX_RETAINED_CAPACITY {
                self.response_buffer = Vec::new();
            }
            // Waiting for the next message is independent of the time allowed
            // to finish its headers. A pipelined message is already in progress.
            if self.request_buffer_position == 0 {
                let idle = self.config.network.keep_alive_idle_timeout_ms;
                match request_read_timeout(idle, self.read_more()).await {
                    Ok(()) => (),
                    Err(ConnectionError::RequestReadTimeout) => break,
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(())
    }

    async fn read_request(&mut self) -> Result<(Incoming, bool), ConnectionError> {
        loop {
            if self.request_buffer_position != 0 {
                match parse_request(
                    &self.config,
                    &self.request_buffer[..self.request_buffer_position],
                ) {
                    Ok(parsed) => {
                        let incoming = match parsed.request {
                            HttpRequest::StaticIndex => Incoming::Index(parsed.method),
                            HttpRequest::Tracker(path) => {
                                let peer = match parsed.opt_peer_ip {
                                    Some(ip) => CanonicalSocketAddr::new(SocketAddr::new(
                                        ip,
                                        self.peer_addr.get().port(),
                                    )),
                                    None => self.peer_addr,
                                };
                                let request = Request::parse_http_get_path(path)
                                    .map_err(request_parse_error_response);
                                Incoming::Tracker(peer, request)
                            }
                        };
                        let consumed = parsed.consumed;
                        let keep_alive = parsed.keep_alive;
                        if keep_alive && consumed < self.request_buffer_position {
                            self.request_buffer
                                .copy_within(consumed..self.request_buffer_position, 0);
                        }
                        self.request_buffer_position -= consumed;
                        return Ok((incoming, keep_alive));
                    }
                    Err(RequestParseError::MoreDataNeeded) => {}
                    Err(RequestParseError::TooManyHeaders) => {
                        return Err(ConnectionError::RequestBufferFull)
                    }
                    Err(RequestParseError::MethodNotAllowed) => {
                        return Err(ConnectionError::HttpError(METHOD_NOT_ALLOWED_RESPONSE))
                    }
                    Err(RequestParseError::TrackerMethodNotAllowed) => {
                        return Err(ConnectionError::HttpError(TRACKER_METHOD_NOT_ALLOWED))
                    }
                    Err(RequestParseError::NotFound) => {
                        return Err(ConnectionError::HttpError(NOT_FOUND))
                    }
                    Err(RequestParseError::BadFraming) => {
                        return Err(ConnectionError::HttpError(BAD_REQUEST))
                    }
                    Err(RequestParseError::RequiredPeerIpHeaderMissing(err)) => {
                        return Err(required_peer_ip_header_missing_error(err))
                    }
                    Err(RequestParseError::InvalidRequest(err)) => {
                        return Err(ConnectionError::RequestParse(err))
                    }
                }
            }
            if self.request_buffer_position == self.request_buffer.len() {
                if self.request_buffer.len() >= REQUEST_BUFFER_SIZE {
                    return Err(ConnectionError::RequestBufferFull);
                }
                self.request_buffer
                    .resize((self.request_buffer.len() * 2).min(REQUEST_BUFFER_SIZE), 0);
            }
            self.read_more().await?;
        }
    }

    async fn read_more(&mut self) -> Result<(), ConnectionError> {
        let bytes_read = self
            .stream
            .read(&mut self.request_buffer[self.request_buffer_position..])
            .await
            .context("read")?;
        if bytes_read == 0 {
            return Err(ConnectionError::PeerClosed);
        }
        self.request_buffer_position += bytes_read;
        Ok(())
    }

    // A single timeout surrounds registration, all sends (including backpressure)
    // and the entire receive loop. Dropping the future unregisters the request.
    async fn dispatch(
        &mut self,
        request: Request,
        peer_addr: CanonicalSocketAddr,
    ) -> Result<Response, ConnectionError> {
        #[cfg(feature = "metrics")]
        ::metrics::counter!("aquatic_requests_total",
            "type" => if matches!(request, Request::Announce(_)) { "announce" } else { "scrape" },
            "ip_version" => peer_addr_to_ip_version_str(&peer_addr),
            "worker_index" => self.socket_worker_state.worker_label.clone(),
        )
        .increment(1);
        let response_consumer_id = self.socket_worker_state.response_consumer_id();
        match request {
            Request::Announce(request) => {
                if !self.info_hash_allowed(&request.info_hash) {
                    return Ok(Response::Failure(FailureResponse::new(
                        "Info hash not allowed",
                    )));
                }
                let worker = calculate_request_consumer_index(&self.config, request.info_hash);
                let pending = self.socket_worker_state.register_pending_response();
                self.socket_worker_state
                    .request_senders()
                    .send_to(
                        worker,
                        ChannelRequest::Announce {
                            request_id: pending.request_id(),
                            response_consumer_id,
                            request,
                            peer_addr,
                        },
                    )
                    .await
                    .map_err(|_| ConnectionError::ResponseReceiverClosed)?;
                match pending.recv().await {
                    ChannelResponse::Announce { response, .. } => Ok(Response::Announce(response)),
                    _ => Err(ConnectionError::UnexpectedInternalResponse),
                }
            }
            Request::Scrape(ScrapeRequest { mut info_hashes }) => {
                info_hashes.truncate(self.config.protocol.max_scrape_torrents);
                info_hashes.retain(|hash| self.info_hash_allowed(hash));
                if info_hashes.is_empty() {
                    return Ok(Response::Failure(FailureResponse::new(
                        "Info hash not allowed",
                    )));
                }
                let pending = self.socket_worker_state.register_pending_response();
                let count = if self.config.swarm_workers == 1 || info_hashes.len() == 1 {
                    let worker = calculate_request_consumer_index(&self.config, info_hashes[0]);
                    self.send_scrape(&pending, worker, info_hashes, peer_addr)
                        .await?;
                    1
                } else {
                    let mut groups = BTreeMap::<usize, Vec<InfoHash>>::new();
                    for hash in info_hashes {
                        groups
                            .entry(calculate_request_consumer_index(&self.config, hash))
                            .or_default()
                            .push(hash);
                    }
                    let count = groups.len();
                    for (worker, group) in groups {
                        self.send_scrape(&pending, worker, group, peer_addr).await?;
                    }
                    count
                };
                let mut files = BTreeMap::new();
                for _ in 0..count {
                    match pending.recv().await {
                        ChannelResponse::Scrape { response, .. } if count == 1 => {
                            return Ok(Response::Scrape(response))
                        }
                        ChannelResponse::Scrape { response, .. } => files.extend(response.files),
                        _ => return Err(ConnectionError::UnexpectedInternalResponse),
                    }
                }
                Ok(Response::Scrape(ScrapeResponse { files }))
            }
        }
    }

    async fn send_scrape(
        &self,
        pending: &PendingResponseGuard,
        worker: usize,
        info_hashes: Vec<InfoHash>,
        peer_addr: CanonicalSocketAddr,
    ) -> Result<(), ConnectionError> {
        self.socket_worker_state
            .request_senders()
            .send_to(
                worker,
                ChannelRequest::Scrape {
                    request_id: pending.request_id(),
                    response_consumer_id: self.socket_worker_state.response_consumer_id(),
                    request: ScrapeRequest { info_hashes },
                    peer_addr,
                },
            )
            .await
            .map_err(|_| ConnectionError::ResponseReceiverClosed)
    }

    #[inline]
    fn info_hash_allowed(&mut self, info_hash: &InfoHash) -> bool {
        let access_list_mode = self.config.access_list.mode;

        if access_list_mode.is_on() {
            self.access_list_cache
                .load()
                .allows(access_list_mode, &info_hash.0)
        } else {
            true
        }
    }

    async fn write_response(
        &mut self,
        response: &Response,
        peer_addr: CanonicalSocketAddr,
        keep_alive: bool,
    ) -> Result<(), ConnectionError> {
        let bytes = write_response_to_buffer(&mut self.response_buffer, response, keep_alive)?;

        write_response_bytes_to_stream(&mut self.stream, bytes, self.config.network.enable_tls)
            .await?;

        #[cfg(feature = "metrics")]
        {
            let response_type = match response {
                Response::Announce(_) => "announce",
                Response::Scrape(_) => "scrape",
                Response::Failure(_) => "error",
            };

            let ip_version_str = peer_addr_to_ip_version_str(&peer_addr);

            ::metrics::counter!(
                "aquatic_responses_total",
                "type" => response_type,
                "ip_version" => ip_version_str,
                "worker_index" => self.socket_worker_state.worker_label.clone(),
            )
            .increment(1);
        }

        #[cfg(not(feature = "metrics"))]
        {
            let _ = peer_addr;
        }

        Ok(())
    }

    async fn write_static_index_response(
        &mut self,
        keep_alive: bool,
        head: bool,
    ) -> Result<(), ConnectionError> {
        let static_index = self.static_index_cache.load();
        write_static_index_response_to_buffer(
            &mut self.response_buffer,
            static_index.body(),
            keep_alive,
            head,
        );
        write_response_bytes_to_stream(
            &mut self.stream,
            &self.response_buffer,
            self.config.network.enable_tls,
        )
        .await
    }
}

async fn request_read_timeout<T, F>(duration_ms: u64, future: F) -> Result<T, ConnectionError>
where
    F: std::future::Future<Output = Result<T, ConnectionError>>,
{
    race(future, async move {
        Timer::new(Duration::from_millis(duration_ms)).await;

        Err(ConnectionError::RequestReadTimeout)
    })
    .await
}

async fn dispatch_timeout<T, F>(duration_ms: u64, future: F) -> Result<T, ConnectionError>
where
    F: std::future::Future<Output = Result<T, ConnectionError>>,
{
    race(future, async move {
        Timer::new(Duration::from_millis(duration_ms)).await;
        Err(ConnectionError::InternalResponseTimeout)
    })
    .await
}

async fn write_response_bytes_to_stream<S>(
    stream: &mut S,
    bytes: &[u8],
    flush_after_write: bool,
) -> Result<(), ConnectionError>
where
    S: futures::AsyncWrite + Unpin,
{
    stream.write_all(bytes).await.with_context(|| "write all")?;

    if flush_after_write {
        stream.flush().await.with_context(|| "flush")?;
    }

    Ok(())
}

fn calculate_request_consumer_index(config: &Config, info_hash: InfoHash) -> usize {
    (info_hash.0[0] as usize) % config.swarm_workers
}

/// Reserve room before the bencode and fill the header backwards. Sending this
/// slice avoids padding the length or shifting a large serialized body.
fn write_response_to_buffer<'a>(
    buffer: &'a mut Vec<u8>,
    response: &Response,
    keep_alive: bool,
) -> Result<&'a [u8], ConnectionError> {
    let tail = response_header_tail(keep_alive);
    let body = RESPONSE_HEADER_A.len() + 20 + tail.len();
    buffer.clear();
    if buffer.capacity() == 0 {
        buffer.reserve(RESPONSE_BUFFER_SIZE);
    }
    buffer.resize(body, 0);
    response
        .write_bytes(buffer)
        .map_err(ConnectionError::ResponseBufferWrite)?;
    let mut digits = itoa::Buffer::new();
    let len = digits.format(buffer.len() - body).as_bytes();
    let start = 20 - len.len();
    let value = start + RESPONSE_HEADER_A.len();
    buffer[start..value].copy_from_slice(RESPONSE_HEADER_A);
    buffer[value..value + len.len()].copy_from_slice(len);
    buffer[value + len.len()..body].copy_from_slice(tail);
    Ok(&buffer[start..])
}

fn write_static_index_response_to_buffer(
    buffer: &mut Vec<u8>,
    body: &[u8],
    keep_alive: bool,
    head: bool,
) {
    buffer.clear();
    buffer.extend_from_slice(STATIC_INDEX_HEADER_A);
    buffer.extend_from_slice(itoa::Buffer::new().format(body.len()).as_bytes());
    buffer.extend_from_slice(response_header_tail(keep_alive));
    if !head {
        buffer.extend_from_slice(body);
    }
}

fn required_peer_ip_header_missing_error(err: anyhow::Error) -> ConnectionError {
    ConnectionError::RequestParse(err.context("required peer ip header missing or invalid"))
}

fn request_parse_error_response(err: anyhow::Error) -> Response {
    Response::Failure(FailureResponse::new(format!("Invalid request: {:#}", err)))
}

fn internal_error_response() -> Response {
    Response::Failure(FailureResponse::new("Tracker temporarily unavailable"))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use aquatic_http_protocol::{
        common::InfoHash,
        request::{Request, ScrapeRequest},
        response::{Response, ScrapeResponse, ScrapeStatistics},
    };

    use super::request_parse_error_response;
    use crate::config::Config;

    use super::{
        dispatch_timeout, internal_error_response, request_read_timeout,
        required_peer_ip_header_missing_error, write_response_bytes_to_stream,
        write_response_to_buffer, write_static_index_response_to_buffer, ConnectionError,
        REQUEST_BUFFER_SIZE, RESPONSE_BUFFER_SIZE, RESPONSE_HEADER_A,
    };

    struct PartialWriteSink {
        max_write_len: usize,
        bytes: Vec<u8>,
    }

    impl PartialWriteSink {
        fn new(max_write_len: usize) -> Self {
            Self {
                max_write_len,
                bytes: Vec::new(),
            }
        }
    }

    impl futures::AsyncWrite for PartialWriteSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let write_len = buf.len().min(self.max_write_len);

            self.bytes.extend_from_slice(&buf[..write_len]);

            Poll::Ready(Ok(write_len))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn default_request_buffer_fits_configured_max_scrape_request() {
        let config = Config::default();
        let request = Request::Scrape(ScrapeRequest {
            info_hashes: vec![InfoHash([0xff; 20]); config.protocol.max_scrape_torrents],
        });
        let mut bytes = Vec::new();

        request.write(&mut bytes, &[]).unwrap();

        assert!(
            bytes.len() <= REQUEST_BUFFER_SIZE,
            "default scrape request can be {} bytes, but request buffer is {} bytes",
            bytes.len(),
            REQUEST_BUFFER_SIZE
        );
    }

    #[test]
    fn test_required_peer_ip_header_missing_is_connection_parse_error() {
        let err = required_peer_ip_header_missing_error(anyhow::anyhow!("header not present"));

        assert!(matches!(err, ConnectionError::RequestParse(_)));
        assert!(format!("{:#}", err).contains("required peer ip header missing or invalid"));
    }

    #[test]
    fn test_request_parse_error_is_written_as_failure_response() {
        const INFO_HASH: &str = "%E0%79%A8%4C%16%05%72%D7%54%8F%63%24%EE%E6%5B%69%5E%87%77%E9";
        const PEER_ID: &str = "-ABC940-5ert69muw5t8";

        for (path, expected_detail) in [
            (
                format!(
                    "/announce?peer_id={PEER_ID}&port=12345&uploaded=1&downloaded=2&left=3"
                ),
                "no info_hash",
            ),
            (format!("/announce?info_hash={INFO_HASH}"), "no peer_id"),
            (
                format!("/announce?info_hash={INFO_HASH}&peer_id={PEER_ID}&uploaded=1&downloaded=2&left=3"),
                "no port",
            ),
            (
                format!("/announce?info_hash={INFO_HASH}&peer_id={PEER_ID}&port=12345&downloaded=2&left=3"),
                "no uploaded",
            ),
            (
                format!("/announce?info_hash={INFO_HASH}&peer_id={PEER_ID}&port=12345&uploaded=1&left=3"),
                "no downloaded",
            ),
            (
                format!("/announce?info_hash={INFO_HASH}&peer_id={PEER_ID}&port=12345&uploaded=1&downloaded=2"),
                "no left",
            ),
            (
                format!("/announce?info_hash={INFO_HASH}&peer_id={PEER_ID}&port=abc&uploaded=1&downloaded=2&left=3"),
                "parse port",
            ),
        ] {
            let err = Request::parse_http_get_path(&path).unwrap_err();
            let response = request_parse_error_response(err);
            let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

            let bytes = write_response_to_buffer(&mut response_buffer, &response, true).unwrap();

            let response = std::str::from_utf8(bytes).unwrap();

            assert!(
                response.starts_with("HTTP/1.1 200 OK\r\nContent-Length: "),
                "{path}"
            );
            assert!(response.contains("d14:failure reason"), "{path}");
            assert!(response.contains("Invalid request"), "{path}");
            assert!(response.contains(expected_detail), "{path}");
        }
    }

    #[test]
    fn dispatch_timeout_covers_a_blocked_send() {
        let result = glommio::LocalExecutorBuilder::default()
            .make()
            .unwrap()
            .run(dispatch_timeout::<(), _>(5, std::future::pending()));
        assert!(matches!(
            result,
            Err(ConnectionError::InternalResponseTimeout)
        ));
    }

    #[test]
    fn test_internal_error_response_is_tracker_failure() {
        match internal_error_response() {
            Response::Failure(response) => {
                assert_eq!(response.failure_reason, "Tracker temporarily unavailable")
            }
            _ => panic!("expected failure response"),
        }
    }

    #[test]
    fn request_read_timeout_returns_inner_result_before_timer() {
        let result = glommio::LocalExecutorBuilder::default()
            .make()
            .unwrap()
            .run(request_read_timeout(10_000, async {
                Ok::<_, ConnectionError>("ok")
            }))
            .unwrap();

        assert_eq!(result, "ok");
    }

    #[test]
    fn dispatch_timeout_returns_inner_result_before_timer() {
        let result = glommio::LocalExecutorBuilder::default()
            .make()
            .unwrap()
            .run(dispatch_timeout(10_000, async { Ok(None::<()>) }))
            .unwrap();

        assert!(result.is_none());
    }

    #[test]
    fn test_write_response_to_buffer_handles_default_max_scrape_response() {
        let config = Config::default();
        let response = Response::Scrape(ScrapeResponse {
            files: (0..config.protocol.max_scrape_torrents)
                .map(|index| {
                    let mut bytes = [0; 20];
                    bytes[16..].copy_from_slice(&(index as u32).to_be_bytes());

                    (
                        InfoHash(bytes),
                        ScrapeStatistics {
                            complete: usize::MAX,
                            downloaded: usize::MAX,
                            incomplete: usize::MAX,
                        },
                    )
                })
                .collect(),
        });
        let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

        let response_buffer =
            write_response_to_buffer(&mut response_buffer, &response, true).unwrap();
        assert!(response_buffer.len() > RESPONSE_BUFFER_SIZE);
        assert!(response_buffer.starts_with(RESPONSE_HEADER_A));
        assert!(response_buffer.ends_with(b"ee"));

        let header_end = response_buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();

        let header = std::str::from_utf8(&response_buffer[..header_end]).unwrap();
        let content_len = header
            .strip_prefix("HTTP/1.1 200 OK\r\nContent-Length: ")
            .unwrap()
            .parse::<usize>()
            .unwrap();

        assert_eq!(content_len, response_buffer.len() - header_end - 4);
    }

    #[test]
    fn test_write_static_index_response_to_buffer() {
        let body = b"<!doctype html><title>aquatic</title>";
        let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

        write_static_index_response_to_buffer(&mut response_buffer, body, true, true);
        let head = response_buffer.clone();
        write_static_index_response_to_buffer(&mut response_buffer, body, true, false);

        let response = std::str::from_utf8(&response_buffer).unwrap();

        let header_end = response.find("\r\n\r\n").unwrap();
        assert_eq!(head, &response_buffer[..header_end + 4]);
        let header = &response[..header_end];
        let content_len = header
            .strip_prefix(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ",
            )
            .unwrap()
            .parse::<usize>()
            .unwrap();

        assert!(header.starts_with(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
        ));
        assert_eq!(content_len, body.len());
        assert!(response.ends_with("<!doctype html><title>aquatic</title>"));

        assert!(response.contains(&format!("Content-Length: {}\r\n\r\n", body.len())));
    }

    #[test]
    fn keep_alive_response_omits_connection_close_header() {
        let response = internal_error_response();
        let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

        let bytes = write_response_to_buffer(&mut response_buffer, &response, true).unwrap();

        let response = std::str::from_utf8(bytes).unwrap();
        let header = &response[..response.find("\r\n\r\n").unwrap()];

        assert!(
            !header.to_ascii_lowercase().contains("connection:"),
            "persistent connection must not advertise a Connection header, got: {header:?}"
        );
    }

    #[test]
    fn non_keep_alive_response_advertises_connection_close() {
        let response = internal_error_response();
        let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

        let bytes = write_response_to_buffer(&mut response_buffer, &response, false).unwrap();

        let response = std::str::from_utf8(bytes).unwrap();
        let header_end = response.find("\r\n\r\n").unwrap();
        let header = &response[..header_end];

        // The Connection: close header must live inside the header block.
        assert!(
            header.contains("\r\nConnection: close"),
            "closing connection must advertise Connection: close, got: {header:?}"
        );

        // Body framing must stay correct: Content-Length still matches the body.
        let content_len = header
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();

        assert_eq!(content_len, response.len() - header_end - 4);
    }

    #[test]
    fn non_keep_alive_static_index_advertises_connection_close() {
        let body = b"<!doctype html><title>aquatic</title>";
        let mut response_buffer = Vec::with_capacity(RESPONSE_BUFFER_SIZE);

        write_static_index_response_to_buffer(&mut response_buffer, body, false, false);

        let response = std::str::from_utf8(&response_buffer).unwrap();
        let header = &response[..response.find("\r\n\r\n").unwrap()];

        assert!(
            header.contains("\r\nConnection: close"),
            "closing connection must advertise Connection: close, got: {header:?}"
        );
        assert!(response.ends_with("<!doctype html><title>aquatic</title>"));
    }

    #[test]
    fn write_response_bytes_to_stream_completes_partial_writes() {
        let mut sink = PartialWriteSink::new(3);
        let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nd4:oke\r\n";

        futures_lite::future::block_on(write_response_bytes_to_stream(&mut sink, bytes, false))
            .unwrap();

        assert_eq!(sink.bytes, bytes);
    }
}
