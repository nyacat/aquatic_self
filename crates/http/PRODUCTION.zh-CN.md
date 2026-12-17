# HTTP 公共 tracker 运维说明

## 升级前先配好回源

[Cloudflare 回源示例](production-cloudflare.toml) 按 Cloudflare 直接连接 tracker 编写。把其中的设置合并进当前配置，保留你实际使用的监听地址、端口、证书、权限、首页和种子访问列表。示例里的 443、证书文件名和 4 个 socket 加 2 个 swarm worker 都是起点。

1. 在源站防火墙上只放行 Cloudflare 回源地址。将 `network.runs_behind_reverse_proxy` 设为 `true`，将 `reverse_proxy_ip_header_name` 设为 `"CF-Connecting-IP"`，并填好 `trusted_proxies`。示例采用 [Cloudflare 官方网段](https://www.cloudflare.com/ips/) 的一份快照，部署前和网段变更时核对 [IPv4](https://www.cloudflare.com/ips-v4) 和 [IPv6](https://www.cloudflare.com/ips-v6)。程序不会联网更新。
2. **已开启反代模式的旧配置务必补上网段。** 反代模式默认只信任回环地址，其余 TCP 连接在 TLS 握手前关闭。若误关反代模式，程序会把 Cloudflare 边缘 IP 当作访客，共用节点的用户可能一起被封。若中间还有反代，重新确认直连来源和它设置的访客头。
3. 在 Cloudflare 上对 tracker 路径绕过缓存。检查 [CF-Connecting-IP](https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip) 在到达源站时仍是一个真实访客 IP，尤其在使用 Workers 或 Pseudo IPv4 时。缺失、重复、多值或非法地址会收到 HTTP 400，连接随即关闭，不计入封禁。每次请求都重新读取访客 IP，允许 Cloudflare 在一条连接上复用多个访客。
4. 示例启用 TLS，需要 PEM 证书链和未加密的 PKCS#8 PEM 私钥。按服务实际工作目录放好 [blocked-ips.txt](blocked-ips.txt)。指定了 `blocklist_path` 时，文件必须存在且内容有效，允许空文件。相对路径以进程工作目录为准。启用 chroot 后，热加载时也须能读取这些路径。
5. 使用默认构建启用 Prometheus。示例只监听 `127.0.0.1:9000`。关闭 metrics 功能编译时删掉整个 `[metrics]` 段。检查文件描述符、`net.core.somaxconn` 和锁定内存上限。可从 [README](README.md#running) 的 `LimitMEMLOCK` 建议值起步，确认日志中没有 io_uring 注册缓冲区失败的告警。

在仓库根目录构建并生成一份带说明的默认配置，保留原生产文件用于回滚。

```sh
cargo build --release --locked -p aquatic_http
./target/release/aquatic_http -p > aquatic-http-defaults.toml
```

在测试实例先检查经代理的 `HEAD /`、常规客户端 announce 和默认关闭的 Scrape。使用 `-c` 指定合并好的 TOML 启动。进程重启会清空内存中的 peer、速率、违规和临时封禁。多台主机或多个独立进程各自计数。

## 默认客户端规则

`GET /announce` 需要 20 字节的 `peer_id`，且其前缀要和 User-Agent 开头的产品名对应。前缀区分大小写，产品名按 ASCII 忽略大小写，后面可以是版本分隔符 `/`、空白或字符串结尾。内置的标准短前缀还检查版本字段的格式。规则只匹配客户端家族，不要求两个版本号逐位相同。

| 家族 | peer_id 前缀 | UA 产品名 |
| --- | --- | --- |
| qBittorrent | `-qB` | qBittorrent |
| Transmission | `-TR` | Transmission |
| Deluge | `-DE` | Deluge |
| µTorrent | `-UT`、`-UM`、`-UE`、`-UW` | uTorrent、µTorrent、uTorrentMac、uTorrentWeb |
| BitTorrent | `-BT`、`-BW` | BitTorrent、BitTorrentWeb |
| BiglyBT | `-BI` | BiglyBT |
| rTorrent | `-lt` | rTorrent |
| aria2 | `A2-`、`aria2-`、`-aria2-` | aria2 |
| libtorrent-rasterbar | `-LT` | libtorrent |
| Free Download Manager | `-FD`、`FD6` | FDM、Free Download Manager |
| Tixati | `TIX`、`-TX` | Tixati |
| WebTorrent | `-WW`、`-WD` | WebTorrent、WebTorrentDesktop |

[客户端前缀约定](https://www.bittorrent.org/beps/bep_0020.html) 并不强制所有版本采用同一格式。[qBittorrent](https://github.com/qbittorrent/qBittorrent/blob/master/src/base/bittorrent/sessionimpl.cpp) 的常规标识可以匹配。使用 [libtorrent 匿名模式](https://github.com/arvidn/libtorrent/blob/RC_2_0/src/http_tracker_connection.cpp) 连接公共种子时可能只发送通用 UA，此时会被拒绝。修改版、浏览器版、改过标识的客户端也可能被拒绝。两项标识都可伪造，低速或分布式采集仍有机会通过。

在现有 `[clients]` 下按实际观测追加，不需要修改源码。下面的名称仅作示例。

```toml
extra_clients = ["-XY=MyClient", "Z9-=AnotherClient"]
blocked_peer_prefixes = ["-XY0000-"]
blocked_user_agents = ["markscan", "maskscan", "crawler", "spider", "googlebot", "bingbot", "ExampleBot"]
```

`extra_clients` 按字面前缀和产品名扩展内置规则。两项拒绝列表优先，即使关闭白名单仍生效。显式设置 `blocked_user_agents` 会替换整个默认数组。UA 拒绝词按子串匹配，按 ASCII 忽略大小写。不会通过 DNS 查询或根据机构名猜测来源网段。

`[protocol]` 下默认 `enable_scrape = false`，访问 `/scrape` 和未知路径一样返回 404，不查询 swarm，也不记违规。改成 `true` 后接受 `GET /scrape`。[BEP 48](https://www.bittorrent.org/beps/bep_0048.html) 请求通常没有 `peer_id`，因此只检查 UA、IP 和行为规则。整次最多处理前 `max_scrape_torrents` 个 hash，先执行种子访问列表，再按 worker 分发。健康检查可经受信回源使用 `GET /` 或 `HEAD /`。

## 封禁与解封

- 按单个 IPv4 或 IPv6 地址计数。IPv4 映射地址与原 IPv4 合并。一个进程的全部 socket worker 共享计数。来自同一 NAT 出口的用户也共享计数。
- 违规请求立即返回 HTTP 200 携带 bencode `failure reason`。违规包括无效的 tracker 参数、缺失或不匹配的标识、命中明确的客户端拒绝规则和超过已启用的行为限制。首页、未知路径、HTTP 消息格式错误和代理头错误不参与。通过客户端及行为检查的正常请求会打断连续违规。
- 滚动 60 秒内连续 5 次违规，触发 3600 秒临时封禁。封禁期间继续请求不会延长时长。对应配置是 `violation_window_secs`、`ban_threshold` 和 `ban_secs`。
- 手动拒绝时，在 `blocklist_path` 文件中每行写一个 IP 或 CIDR，支持空行和 `#` 注释。解除手动限制时删除对应行。清空名单请保留空文件。通用默认配置将此路径留空，生产示例指定 `./blocked-ips.txt`。
- 临时解封时，将本次目标写入 `unban_path`，默认 `./unban-ips.txt`。这也会清掉目标的违规记录和行为窗口。解封不能覆盖手动拒绝规则。每次重写解封文件，只保留本批目标。程序按文件修改时间识别新批次，启动前已存在的内容不会重放。程序不会删除或清空文件。
- 修改完 IP 文件后向目标进程发送 `SIGUSR1`。建议先写临时文件再原子替换。名单或新解封文件解析失败时保留上一批 IP 规则。信号也会尝试重载首页、种子访问列表和 TLS 文件。TOML 中的客户端规则、代理网段、阈值以及 Scrape 开关需要重启。

例如在服务工作目录解封两个测试地址，将 `TRACKER_PID` 设为实际进程号。

```sh
printf '%s\n' '192.0.2.8' '2001:db8::10' > unban-ips.txt.new
mv unban-ips.txt.new unban-ips.txt
kill -USR1 "${TRACKER_PID:?}"
```

## 生产调优和观察

默认每个 IP 在首次通过身份检查后开启一个 60 秒固定窗口，允许 2400 次请求和 1200 个不同种子。相同种子重复上报只增加请求次数。开启 Scrape 后，一次请求中提交的多个不同 hash 都会参与计数。超过任一阈值时，默认拒绝并记一次违规。没有按同种子重复次数另设阈值。

- 可调 `rate_window_secs`、`max_requests_per_window`、`max_torrents_per_window`。任一上限设为 0 可关闭该项。`rate_observe_only = true` 仅记录行为超限，身份违规和手动名单仍执行。共享出口和大种盒较多时，按高峰期误拒和正常请求量校准。
- `max_tracked_ips` 默认 1048576，速率表与违规表各自按 256 个分片分配额度。不同种子使用进程随机密钥计算的 64 位摘要，首个摘要内联，额外摘要的分片预算为 IP 分片额度的四倍。表按需增长。分片满时会跳过无法记录的新状态，既有封禁、手动名单和身份拒绝仍有效。
- 查看 `aquatic_http_policy_events_total` 的 `reason`。关注 `new_ban`、`banned`、`blocked_ip`、`blocked_agent`、`blocked_peer`、`missing_agent`、`client_mismatch`、`invalid_request`、`request_rate` 和 `torrent_rate`。如果 `rate_capacity`、`hash_capacity`、`ban_capacity` 持续增长，结合可用内存调高记录容量。指标标签不包含访客 IP 或种子哈希。
- 联合观察源站每秒请求数、请求延迟、连接数、RSS、CPU 分布和错误率。以边缘日均值估算单 IP 峰值容易误封。先在同一负载下比较 worker 配比，保留 CPU 和内存余量，再扩大流量。若发生误拒，可切到仅观察行为超限，或恢复上一版配置与二进制。

### 本机性能对照

基线为 `c78c1d20`。两个版本均用同一台 Linux 主机上的 release 构建，通过 IPv4 回环和 HTTP/1.1 长连接测试。使用受信回环代理、模拟的访客 IP 和 qBittorrent 标识。每条连接先预热 512 次，随后每次读完整响应再发下一个请求，并校验返回值。新版开启默认白名单和行为限制。

| socket / swarm worker | 并发连接 | 每次返回的 IPv4 peer | 每轮请求数 | 轮数 | 每秒请求数中位数，基线 → 新版 | 每轮 P99 延迟的中位数，基线 → 新版 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 / 1 | 32 | 0 | 262144 | 3 | 43211 → 46937 | 1073 → 966 µs |
| 4 / 2 | 32 | 0 | 262144 | 3 | 101054 → 94062 | 458 → 485 µs |
| 4 / 2 | 96 | 50 | 393216 | 7 | 114079 → 119263 | 1115 → 1046 µs |

每条连接循环访问 128 个种子。空列表场景使用各自独立的种子，50 个 peer 场景使用共享种子。后者新版每轮吞吐从 98553 到 130602 请求/秒，波动超过中位数差异。另测 800 个空闲 TCP 连接，进程 RSS 增量从 22532 KiB 降至 10244 KiB。

测试机锁定内存上限为 8 MiB，部分 io_uring 缓冲区注册失败。上表没有计入 TLS、Cloudflare 链路、生产种子分布或外部网络延迟，不能据此承诺线上容量。
