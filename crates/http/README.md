# aquatic_http: high-performance open HTTP BitTorrent tracker

[![CI](https://github.com/greatest-ape/aquatic/actions/workflows/ci.yml/badge.svg)](https://github.com/greatest-ape/aquatic/actions/workflows/ci.yml)

High-performance open HTTP BitTorrent tracker for Linux 5.8 or later.

Features at a glance:

- Multithreaded design for handling large amounts of traffic
- All data is stored in-memory (no database needed)
- IPv4 and IPv6 support
- Supports forbidding/allowing info hashes
- Prometheus metrics
- Automated CI testing of full file transfers

## Performance

![HTTP BitTorrent tracker throughput comparison](../../documents/aquatic-http-load-test-illustration-2023-01-25.png)

More benchmark details are available [here](../../documents/aquatic-http-load-test-2023-01-25.pdf).

## Usage

### Compiling

- Install Rust with [rustup](https://rustup.rs/) (latest stable release is recommended)
- Install build dependencies with your package manager (e.g., `apt-get install cmake build-essential`)
- Clone this git repository and build the application:

```sh
git clone https://github.com/greatest-ape/aquatic.git && cd aquatic

# Recommended: tell Rust to enable support for all SIMD extensions present on
# current CPU except for those relating to AVX-512. (If you run a processor
# that doesn't clock down when using AVX-512, you can enable those instructions
# too.)
. ./scripts/env-native-cpu-without-avx-512

cargo build --release -p aquatic_http
```

### Configuring

Generate the configuration file:

```sh
./target/release/aquatic_http -p > "aquatic-http-config.toml"
```

Make necessary adjustments to the file. You will likely want to adjust
listening addresses under the `network` section.

For TLS, configure a PEM certificate chain and an unencrypted PKCS#8 PEM key.
The home page uses `./index.html` when available. Set `static_index.path` to
require a specific file.

**Before upgrading a reverse-proxied tracker**, set `network.trusted_proxies`
to the IPs or CIDRs of your direct proxies. Proxy mode accepts only loopback
connections by default. For direct Cloudflare origins see the
[production example](production-cloudflare.toml) and
[中文部署与解封说明](PRODUCTION.zh-CN.md).

By default, `GET /announce` requires a recognized pair of peer ID and
User-Agent. Extend the built-in list with `clients.extra_clients` entries
such as `"-XY=MyClient"`. Anonymous clients can be rejected. Five consecutive
violations within 60 seconds block the visitor IP for one hour. The home page
is independent of this policy. Use `GET /` or `HEAD /` for health checks.

Set `clients.blocklist_path` to an existing [IP/CIDR file](blocked-ips.txt).
Send `SIGUSR1` after edits. To clear a temporary ban, write the target
addresses to `clients.unban_path` and send the same signal. Changing TOML
requires a restart.

### Running

Make sure locked memory limits are sufficient:
- If you're using a systemd service file, add `LimitMEMLOCK=65536000` to it
- Otherwise, add the following lines to
`/etc/security/limits.conf`, and then log out and back in:

```
*    hard    memlock    65536
*    soft    memlock    65536
```

Once done, start the application:

```sh
./target/release/aquatic_http -c "aquatic-http-config.toml"
```

If your server is pointed to by domain `example.com` and you configured the
tracker to run on port 3000, people can now use it by adding the URL
`https://example.com:3000/announce` to their torrent files or magnet links.

### Load testing

The load tester uses synthetic IDs and omits the User-Agent. For an isolated
loopback test, set `require_whitelist = false`, `max_requests_per_window = 0`
and `max_torrents_per_window = 0` in the test tracker's `[clients]` section.
Keep these overrides out of the public configuration.

After starting the tracker, run the load tester:

```sh
. ./scripts/env-native-cpu-without-avx-512 # Optional

cargo run --release -p aquatic_http_load_test -- --help
```

## Details

[BEP 003]: https://www.bittorrent.org/beps/bep_0003.html
[BEP 007]: https://www.bittorrent.org/beps/bep_0007.html
[BEP 023]: https://www.bittorrent.org/beps/bep_0023.html
[BEP 048]: https://www.bittorrent.org/beps/bep_0048.html

Implements:
  * [BEP 003]: HTTP BitTorrent protocol ([more details](https://wiki.theory.org/index.php/BitTorrentSpecification#Tracker_HTTP.2FHTTPS_Protocol)). Exceptions:
    * Doesn't track the number of torrent downloads (0 is always sent)
    * Only compact responses are supported
  * [BEP 023]: Compact HTTP responses
  * [BEP 007]: IPv6 support
  * [BEP 048]: HTTP scrape support
    * Disabled by default. Set `protocol.enable_scrape = true` to register `GET /scrape`.
    * Requires a recognized User-Agent when the allowlist is enabled.
    * Doesn't allow full scrapes, i.e. of all registered info hashes

`aquatic_http` has not been tested as much as `aquatic_udp`, but likely works
fine in production.

## Architectural overview

![Architectural overview of aquatic](../../documents/aquatic-architecture-2024.svg)

## Copyright and license

Copyright (c) Joakim Frostegård

Distributed under the terms of the Apache License, Version 2.0. Please refer to
the `LICENSE` file in the repository root directory for details.
