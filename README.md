# masque

用 Rust 实现的基于 **QUIC / HTTP/3** 的 SOCKS5 代理，客户端与服务端合一（单二进制、子命令切换）。

功能：

- **TCP 代理**：CONNECT-TCP（draft-ietf-masque-connect-tcp），保留经典 H3 CONNECT（RFC 9114）兼容
- **UDP 代理**：CONNECT-UDP（RFC 9298）+ HTTP Datagram（RFC 9297），**一个 ASSOCIATE 会话支持多目标**
- **两种客户端入站**：SOCKS5（`client` 子命令）与 **HTTP 代理**（`http` 子命令，CONNECT + absolute-URI）
- **SOCKS5 入站认证**：RFC 1929 用户名密码（`--socks-user/--socks-pass`），UDP ASSOCIATE 校验包来源 IP
- **Bearer token 认证**（407）、**真实证书 + CA 校验**（也支持自签名测试模式）
- **多连接 H3 连接池**：轮询复用、懒建扩容、失效重建、建流超时快速重连

## 编译与运行

```bash
cargo build --release
```

服务端（未提供 `--cert/--key` 时生成自签名证书）：

```bash
./target/release/masque server \
  --listen 0.0.0.0:4433 \
  --token my-secret-token \
  --cert /path/to/fullchain.pem \
  --key  /path/to/privkey.pem
```

客户端：

```bash
./target/release/masque client \
  --listen 127.0.0.1:1080 \
  --server 127.0.0.1:4433 \
  --server-name proxy.example.com \
  --token my-secret-token \
  --ca /path/to/ca.pem \
  --pool-connections 2
```

参数说明：

| 参数 | 位置 | 说明 |
|---|---|---|
| `--token` | server / client | Bearer token；服务端不设置则不启用认证 |
| `--cert` / `--key` | server | PEM 证书链与私钥；不提供则自签名 |
| `--ca` | client | CA 根证书；提供后做真实验证，否则跳过校验（仅测试） |
| `--pool-connections` | client | H3 连接池上限，默认 2 |
| `--socks-user` / `--socks-pass` | client | SOCKS5 入站用户名密码（RFC 1929），两者同时提供才启用 |

### HTTP 代理入站

`http` 子命令提供 clash-rs 风格的 HTTP 正向代理（TCP only）：支持 `CONNECT host:port`（回 200 后隧道转发）与 absolute-form `GET http://host/path`（改写为 origin-form 经隧道转发），其他参数与 `client` 相同：

```bash
./target/release/masque http \
  --listen 127.0.0.1:8080 \
  --server 127.0.0.1:4433 \
  --token my-secret-token \
  --pool-connections 2
```

```bash
curl -x http://127.0.0.1:8080 http://example.com/   # absolute-form
curl -x http://127.0.0.1:8080 https://example.com/  # CONNECT 隧道
```

请求头超过 64KB 或非 `http://` 的 absolute-form 返回 400；隧道建流失败返回 502。

使用（SOCKS5）：

```bash
curl -x socks5h://127.0.0.1:1080 https://example.com
```

`socks5h` 表示域名由服务端解析，避免本地 DNS 泄漏。UDP 通过 SOCKS5 `UDP ASSOCIATE`（命令 0x03）接入；**同一 ASSOCIATE 会话可向不同目标发包**，每个目标自动建立独立的 CONNECT-UDP 流。

## 架构

```
                    ┌─ CONNECT-TCP (draft) ──► TCP 目标
┌──────────┐ SOCKS5 │ ┌──────────┐  QUIC/TLS1.3  ┌──────────┐
│ 浏览器/   │ ─────► └►│ client   │ ════════════► │ server   │
│ curl     │  1080  ┌─►│ (H3)     │   UDP/4433    │ (H3)     │
└──────────┘        │ └──────────┘               └──────────┘
                    └─ CONNECT-UDP (RFC 9298) ──► UDP 目标
                       + HTTP Datagram (RFC 9297)
```

协议栈（自下而上）：UDP → QUIC (quinn) → TLS 1.3 → HTTP/3 (h3) → CONNECT-TCP / CONNECT-UDP 隧道 → TCP 字节流 / UDP 数据报。

- **连接池（`src/pool.rs`）**：最多 N 条 H3 连接，轮询分配 + 懒建扩容；driver 任务驱动 `wait_idle()`，连接失效自动剪除重建。QUIC keepalive 15s + idle timeout 60s
- **TCP（`src/tunnel.rs`）**：`TunnelStream` trait 解耦建流与转发；`open_connect_tcp` 使用 `:protocol: connect-tcp`、目标放 `:authority`
- **UDP（`src/udp.rs` + `src/dispatch.rs` + `src/client.rs`）**：按目标动态建 CONNECT-UDP 流，每流一个接收泵；连接级 datagram reader 按 stream_id 分发避免串包
- **认证（`src/auth.rs`）**：客户端请求带 `Authorization: Bearer <token>`，服务端校验失败返回 407

> ⚠️ **已绕开上游 bug**：h3-datagram 0.0.2 的 `Datagram::encode()` 把 quarter stream id 写死为 0，多会话会串包。本项目改用 quinn connection 直接发送、自行正确编码 quarter stream id。

> ℹ️ **本地补丁**：h3 0.0.8 的 `Protocol` 不含 `connect-tcp`，项目内 `vendor/h3` 补充了该变体，`Cargo.toml` 通过 `[patch.crates-io]` 引用。

## 模块说明

| 文件 | 职责 |
|---|---|
| `src/main.rs` | CLI 解析（clap）、rustls provider、启动 client/server |
| `src/lib.rs` | 模块导出 |
| `src/auth.rs` | Bearer token 构造、时序安全比较、407 响应 |
| `src/cert.rs` | 自签名证书、PEM 证书/私钥/CA 加载、客户端两种 TLS 配置 |
| `src/client.rs` | SOCKS5 监听、TCP 隧道代理（与 HTTP 入站共用）、UDP 多目标中继 |
| `src/http_inbound.rs` | HTTP 代理入站：CONNECT / absolute-form 解析与改写 |
| `src/server.rs` | QUIC/H3 监听、按 `:protocol` 分派、拨号目标、双向桥接 |
| `src/pool.rs` | 多连接 H3 连接池、按需重连、CA/TLS 选择 |
| `src/dispatch.rs` | 连接级 datagram reader，按 stream_id 分发 |
| `src/socks5.rs` | SOCKS5 服务端（CONNECT + UDP ASSOCIATE、UDP 包编解码） |
| `src/target.rs` | 目标地址解析（域名 / IPv4 / IPv6） |
| `src/tunnel.rs` | `TunnelStream` trait、CONNECT-TCP / 经典 CONNECT 实现、桥接 |
| `src/udp.rs` | CONNECT-UDP 请求、HTTP Datagram 编解码（正确 quarter stream id） |
| `vendor/h3` | h3 0.0.8 本地补丁：新增 `Protocol::CONNECT_TCP` |

## 验证状态

- `cargo build --release` / `cargo test`：通过（22 个单测）
- TCP（CONNECT-TCP）HTTP 200、连续多请求通过
- UDP 单目标 / 域名 / 5 会话 / **多目标交替 + 交叉**全部通过
- HTTP 入站：absolute-form（IP + 域名）、CONNECT 隧道内 HTTP 请求、400/502 错误响应全部通过
- Bearer token：错误 token 被 407 拒绝，正确 token 通过
- 真实证书（Let's Encrypt 泛域名）+ CA 校验：通过；SNI 不匹配时握手失败
- 连接池：2 连接轮询、并发 6 请求零新建；服务端重启后自动重建
- SOCKS5 认证：无凭据/错误密码被拒，正确凭据通过；UDP 包来源 IP 不符被丢弃
- 服务端目标不可达：回 502 后关流；服务端强杀重启后首请求 ~3ms 自动恢复

## 已知限制

1. SOCKS5 密码明文传输（SOCKS5 协议本身如此，仅限信任网络或叠加 TLS 场景）
2. 服务端不在时单次请求最长约 20s 后报错（3 次 5s 建流超时重试）
3. 无分流规则、无 IPv6 特殊处理；UDP 超过 1100 字节的包明确拒绝（QUIC DATAGRAM 不可分片）
