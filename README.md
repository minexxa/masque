# masque

用 Rust 实现的基于 **QUIC / HTTP/3 (MASQUE)** 的代理，客户端与服务端合一（单二进制、子命令切换），支持 **二进制规则集分流 / 分流 DNS / 协议嗅探 / 透明代理（tproxy）**。

## 功能

- **MASQUE 隧道**：CONNECT-TCP（draft，`vendor/h3` 补丁）+ CONNECT-UDP（RFC 9298）+ HTTP Datagram（RFC 9297）
- **多入站**：SOCKS5（含 RFC 1929 认证、UDP ASSOCIATE 多目标 + 来源校验）、HTTP 代理（CONNECT + absolute-form）、**Linux TProxy 透明代理**（TCP + UDP）
- **分流**：ARST 二进制规则集（兼容 silk 工具链），命中 → 直连，其余 → masque；IP 目标支持 DNS 反查与嗅探重判
- **分流 DNS**（UDP）：按查询域名选上游 —— 直连 DNS 直查；代理 DNS 查询**经 masque 隧道出站**；解析结果写入 IP→域名反查缓存
- **嗅探**：TLS ClientHello SNI、HTTP Host、QUIC Initial SNI（解密提取，对齐 mihomo/silk）
- **认证**：MASQUE 侧 Bearer token（407）；真实证书 + CA 校验
- **连接池**：多连接轮询、懒建扩容、建流超时快速重连

## 编译与运行

```bash
cargo build --release
```

### 服务端

```bash
./target/release/masque server \
  --listen 0.0.0.0:4433 \
  --token my-secret-token \
  --cert /path/to/fullchain.pem \
  --key  /path/to/privkey.pem
```

### 客户端（配置文件模式，推荐）

```toml
[server]
address = "1.2.3.4:4433"        # MASQUE 服务端
token = "my-secret-token"
sni = "proxy.example.com"       # SNI，缺省 localhost
ca = "/path/to/ca.pem"          # 可选，真实验证
pool = 2                        # 连接池上限

[dns]
listen = "127.0.0.1:1053"       # UDP DNS 端口（端口可配）
direct = "223.5.5.5"            # 直连 DNS（IP[:port]）
proxy = "8.8.8.8"               # 代理 DNS（查询经 masque 出站）

[sniff]
enable = true                   # TLS SNI / HTTP Host / QUIC SNI

[rules]
direct = ["/etc/masque/cn.rules"]   # ARST 二进制规则集，可多个

[inbounds]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:8080"
tproxy = "0.0.0.0:7894"         # 需 root（CAP_NET_ADMIN/NET_RAW）+ iptables 透明代理规则
# socks_auth = ["user", "pass"] # SOCKS5 入站认证
```

```bash
./target/release/masque client -c /etc/masque/config.toml
```

### 客户端（简模式，无配置文件）

```bash
./target/release/masque client --server 1.2.3.4:4433 --token my-secret-token --pool-connections 2
./target/release/masque http   --server 1.2.3.4:4433 --token my-secret-token   # 仅 HTTP 入站，全部走 masque
```

### 规则集转换

```bash
# 文本（每行一个域名后缀/CIDR，# 注释）或 sing-box JSON source -> ARST 二进制
./target/release/masque convert geosite-cn.txt /etc/masque/cn.rules
# 也可用 silk 的 --convert-ruleset 生成，格式完全兼容
```

### tproxy 透明代理（示例 iptables）

```bash
iptables -t mangle -A PREROUTING -p tcp -j TPROXY --on-port 7894 --tproxy-mark 0x1/0x1
iptables -t mangle -A OUTPUT -p tcp -m mark ! --mark 0x1 -j MARK --set-mark 0x1  # 按需
ip rule add fwmark 0x1 lookup 100; ip route add local 0.0.0.0/0 dev lo table 100
```

## 分流行为

- **规则语义**：任一 `direct` 规则集命中（域名/后缀/IP CIDR）→ **direct 本地直连**；其余 → **masque 隧道**
- **域名目标**（socks5h / HTTP Host / 嗅探所得）：按域名匹配
- **IP 目标**：先查 DNS 反查缓存还原域名参与匹配，再按 CIDR；嗅探开启时对 IP 目标嗅探 TLS/HTTP/QUIC 的域名后**重新分流**
- **DNS**：查询域名命中规则 → 直连上游；否则代理上游（查询数据经 masque CONNECT-UDP 隧道）；A/AAAA 结果按 TTL 记入反查缓存

## 架构

```
SOCKS5 ─┐
HTTP  ──┼─► 嗅探(TLS/HTTP/QUIC) ─► 分流引擎(ARST 规则集 + DNS 反查)
TProxy ─┘                              ├─ direct ─► 本地 TCP/UDP 直连
                                       └─ masque ─► H3 连接池 ─► 服务端
DNS(:1053) ── 查询域名分流 ──► 直连 DNS | 代理 DNS（经 masque）
```

| 模块 | 职责 |
|---|---|
| `src/config.rs` | TOML 配置 |
| `src/ruleset.rs` | ARST 二进制规则集加载/匹配/转换（FST） |
| `src/router.rs` | 分流引擎 + IP→域名反查缓存 |
| `src/sniffer.rs` | TLS SNI / HTTP Host / QUIC Initial SNI（解密） |
| `src/dns_server.rs` | UDP 分流 DNS + 最小 DNS 消息解析 |
| `src/tproxy.rs` | Linux 透明代理（SO_ORIGINAL_DST / IP_RECVORIGDSTADDR / raw 回源） |
| `src/client.rs` | SOCKS5/HTTP 入站、多目标 UDP 中继、`UdpFlowTarget` 隧道抽象 |
| `src/pool.rs` | 多连接 H3 连接池、按需重连 |
| `src/server.rs` | 服务端：按 `:protocol` 分派、502 错误响应 |
| `src/tunnel.rs` / `src/udp.rs` / `src/dispatch.rs` / `src/socks5.rs` / `src/auth.rs` / `src/cert.rs` | 隧道与底层协议 |
| `vendor/h3` | h3 0.0.8 补丁：`Protocol::CONNECT_TCP`（`[patch.crates-io]` 引用） |

## 验证状态

- `cargo test`：31 个单测（规则集往返/匹配、DNS 解析、分流判决、QUIC SNI 嗅探等）全过
- 分流：TCP/UDP 域名与 IP 目标 direct/masque 判定与数据面全部通过
- DNS：直连上游（cn 命中）与代理上游（经 masque 隧道到 8.8.8.8）双路径通过
- 嗅探：SNI 命中规则集 → 直连；未命中 → masque（服务端日志佐证）
- 基础链路：CONNECT-TCP / CONNECT-UDP 多目标 / Bearer token / 真实证书 / HTTP 入站回归通过

## 已知限制

1. tproxy 数据面需自行配置 iptables/nftables 透明代理规则，并具备 CAP_NET_ADMIN / CAP_NET_RAW
2. DNS 仅支持 UDP 上游（IP[:port]）；无 fake-ip
3. UDP 超过 1100 字节的包明确拒绝（QUIC DATAGRAM 不可分片）
4. 服务端不在时单次请求最长约 20s 报错（3 次 5s 建流超时重试）
5. 无分流规则热重载（改配置需重启）
