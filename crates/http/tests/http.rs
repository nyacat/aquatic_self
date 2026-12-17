//! Loopback integration checks. Requires Linux with io_uring, like the tracker.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread::sleep,
    time::Duration,
};

const HASH: &str = "aaaaaaaaaaaaaaaaaaaa";
const UA: &str = "qBittorrent/5.0.4";
const A: &str = "192.0.2.1";
const B: &str = "192.0.2.2";

struct Server {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Server {
    fn start(extra: &str) -> Self {
        // Keep other parallel test launches out of the ephemeral port handoff.
        static STARTING: Mutex<()> = Mutex::new(());
        let _launch = STARTING.lock().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("aquatic-test-{}-{port}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("access-list.txt"), "").unwrap();
        fs::write(dir.join("blocked.txt"), "").unwrap();
        fs::write(
            dir.join("server.toml"),
            format!(
                r#"
socket_workers = 2
swarm_workers = 2
[network]
use_ipv6 = false
address_ipv4 = "127.0.0.1:{port}"
request_read_timeout_ms = 500
keep_alive_idle_timeout_ms = 500
runs_behind_reverse_proxy = true
reverse_proxy_ip_header_name = "CF-Connecting-IP"
[clients]
blocklist_path = "blocked.txt"
{extra}
"#
            ),
        )
        .unwrap();
        drop(listener);
        let child = Command::new(env!("CARGO_BIN_EXE_aquatic_http"))
            .current_dir(&dir)
            .args(["-c", "server.toml"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self { child, dir, port };
        for _ in 0..200 {
            assert!(server.child.try_wait().unwrap().is_none(), "tracker exited");
            // A TCP connect alone can succeed before the worker mesh is ready.
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut status = [0; 12];
                if stream
                    .write_all(b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .is_ok()
                    && stream.read_exact(&mut status).is_ok()
                    && status == *b"HTTP/1.1 200"
                {
                    return server;
                }
            }
            sleep(Duration::from_millis(20));
        }
        panic!("tracker did not start");
    }

    fn connect(&self) -> BufReader<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        BufReader::new(stream)
    }

    fn reload(&self) {
        assert!(Command::new("kill")
            .arg("-USR1")
            .arg(self.child.id().to_string())
            .status()
            .unwrap()
            .success());
    }

    fn wait_for(&self, req: &str, contains: &str) {
        for _ in 0..100 {
            if send(&mut self.connect(), req, 200).contains(contains) {
                return;
            }
            sleep(Duration::from_millis(20));
        }
        panic!("reload did not yield {contains}");
    }
}

fn announce(ip: &str, ua: &str) -> String {
    get(&format!("/announce?info_hash={HASH}&peer_id=-qB5040-123456789012&port=6881&uploaded=0&left=0&downloaded=2"), ip, ua)
}

fn get(path: &str, ip: &str, ua: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nCF-Connecting-IP: {ip}\r\nUser-Agent: {ua}\r\n\r\n")
}

#[track_caller]
fn response(input: &mut BufReader<TcpStream>, status: u16) -> String {
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line:?}");
    let mut length = None;
    loop {
        line.clear();
        assert!(input.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = Some(
                value
                    .strip_suffix("\r\n")
                    .unwrap()
                    .parse::<usize>()
                    .unwrap(),
            );
        }
    }
    let mut body = vec![0; length.unwrap()];
    input.read_exact(&mut body).unwrap();
    assert!(!body.ends_with(b"\r\n"));
    String::from_utf8_lossy(&body).into_owned()
}

#[track_caller]
fn send(input: &mut BufReader<TcpStream>, req: &str, status: u16) -> String {
    input.get_mut().write_all(req.as_bytes()).unwrap();
    response(input, status)
}

fn eof(input: &mut BufReader<TcpStream>) {
    assert_eq!(input.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn framing_idle_partial_timeout_and_default_scrape() {
    let server = Server::start("");
    let mut stream = server.connect();
    assert!(send(&mut stream, "GET / HTTP/1.1\r\n\r\n", 200).contains("aquatic"));
    eof(&mut stream);
    for (req, status) in [
        ("GET / HTTP/1.0\r\n\r\n", 200),
        ("GET / HTTP/1.1\r\nConnection: close\r\n\r\n", 200),
        ("HEAD /announce HTTP/1.1\r\n\r\n", 405),
        ("GET / HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata", 400),
        ("HEAD / HTTP/1.1\r\nContent-Length: 5\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\n", 408),
        (
            "GET /announce HTTP/1.1\r\nCF-Connecting-IP: 1.2.3.4, 5.6.7.8\r\n\r\n",
            400,
        ),
    ] {
        let mut stream = server.connect();
        send(&mut stream, req, status);
        eof(&mut stream);
    }
    let large = format!(
        "GET / HTTP/1.1\r\nX-Test: {}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    send(&mut server.connect(), &large, 431);
    let many = format!("GET / HTTP/1.1\r\n{}\r\n", "X-A: 1\r\n".repeat(33));
    send(&mut server.connect(), &many, 431);
    for _ in 0..6 {
        send(
            &mut server.connect(),
            &get("/scrape?broken", A, "unknown"),
            404,
        );
    }
    assert!(send(&mut server.connect(), &announce(A, UA), 200).contains("8:interval"));
}

#[test]
fn ipv6_rate_limit_is_shared_and_home_page_remains_available() {
    let server = Server::start("max_requests_per_window=1");
    let ip = "2001:db8::23";
    let request = announce(ip, UA);
    assert!(send(&mut server.connect(), &request, 200).contains("8:interval"));
    for _ in 0..5 {
        assert!(send(&mut server.connect(), &request, 200).contains("limit exceeded"));
    }
    let mut stream = server.connect();
    assert!(send(&mut stream, &request, 200).contains("Temporarily banned"));
    assert!(send(&mut stream, &get("/", ip, UA), 200).contains("aquatic"));
    assert!(send(&mut stream, &announce("2001:db8::24", UA), 200).contains("8:interval"));
    fs::write(server.dir.join("unban-ips.txt"), ip).unwrap();
    server.reload();
    server.wait_for(&request, "8:interval");
}

#[test]
fn pipeline_proxy_ban_unban_and_network_reload() {
    let server = Server::start("");
    for _ in 0..5 {
        assert!(send(&mut server.connect(), &announce(A, "Other/1"), 200)
            .contains("Client not allowed"));
    }
    let mut stream = server.connect();
    let requests = format!(
        "{}{}{}",
        announce(A, UA),
        announce(B, UA),
        get("/", A, "crawler")
    );
    stream
        .get_mut()
        .write_all(&requests.as_bytes()[..19])
        .unwrap();
    stream
        .get_mut()
        .write_all(&requests.as_bytes()[19..])
        .unwrap();
    assert!(response(&mut stream, 200).contains("Temporarily banned"));
    assert!(response(&mut stream, 200).contains("8:interval"));
    assert!(response(&mut stream, 200).contains("aquatic"));
    fs::write(server.dir.join("unban-ips.txt"), A).unwrap();
    fs::write(server.dir.join("blocked.txt"), "192.0.2.2/32").unwrap();
    server.reload();
    server.wait_for(&announce(A, UA), "8:interval");
    server.wait_for(&announce(B, UA), "Access denied");
    assert!(send(&mut stream, &announce(A, UA), 200).contains("8:interval"));
}

#[test]
fn scrape_limits_acl_and_read_only_head() {
    let server = Server::start(
        "[protocol]\nenable_scrape=true\nmax_scrape_torrents=2\n[access_list]\nmode='deny'",
    );
    let scrape = get(&format!("/scrape?info_hash={HASH}&info_hash=bbbbbbbbbbbbbbbbbbbb&info_hash=cccccccccccccccccccc&info_hash=dddddddddddddddddddd"), A, UA);
    let mut stream = server.connect();
    send(&mut stream, &announce(A, UA), 200);
    let head = announce(A, UA)
        .replacen("GET", "HEAD", 1)
        .replace("&left", "&event=stopped&left");
    send(&mut server.connect(), &head, 405);
    let body = send(&mut stream, &scrape, 200);
    assert_eq!(body.matches("20:").count(), 2);
    assert!(body.contains("aaaaaaaaaaaaaaaaaaaad8:completei1e"));
    assert!(body.contains("bbbbbbbbbbbbbbbbbbbb"));
    fs::write(server.dir.join("access-list.txt"), "61".repeat(20)).unwrap();
    server.reload();
    server.wait_for(&announce(A, UA), "Info hash not allowed");
    let body = send(&mut stream, &scrape, 200);
    assert!(!body.contains(HASH));
    assert!(body.contains("bbbbbbbbbbbbbbbbbbbb"));
}
