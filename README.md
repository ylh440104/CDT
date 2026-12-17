# CDT

<p align="center">
  <img src="assets/cdt-mark.svg" alt="CDT — Encrypted Network Tunnel" width="320">
</p>

CDT 是一套自部署的加密隧道系统。你在自己的 Linux 主机运行服务端，在设备上运行客户端；客户端开放本地 SOCKS5 入口，也可以通过 TUN 或 TCP REDIRECT 接入更多应用。所有代理目标都经由你配置的出口节点访问。

项目把传输、会话、安全验证和流量管理拆成独立层：TCP、QUIC、SCTP 或自研 UDP 负责承载；CDT 会话层负责认证加密、多路复用和流控；客户端负责端点管理、本地代理与系统接入。可以按部署环境选用单一承载，也可以同时开启多个入口。

## 项目特点

- 自托管：服务端和出站位置由部署者控制，不依赖项目作者提供的节点或账号服务。
- 多种传输：HTTP/2、HTTP chunked、WebSocket、QUIC、SCTP，以及自研可靠 UDP。
- 会话加密：X25519 密钥交换、共享密钥认证、HKDF 密钥派生、ChaCha20-Poly1305 帧加密。
- SOCKS5 代理：支持 TCP CONNECT、UDP ASSOCIATE，可配置用户名和密码。
- QUIC 多流：单个 QUIC 连接可建立多个独立承载流，并由 CDT 会话统一调度。
- SCTP：Linux 内核 SCTP 协议栈承载，可选择 RFC 6951 UDP 封装。
- 服务器信任：TLS 传输支持证书 SHA-256 pin 和 TOFU。
- 网络配置：支持端口跳跃、端点健康检查、连接池、会话轮换及上下行分离。
- 流量整形：支持分片、填充、profile 和速率控制。
- Linux 接入：提供 TUN 和 TCP REDIRECT 工具。
- 运维接口：支持诊断日志、统计导出、配置检查和密钥轮换。

[并发与多路径回归：本地验证、兼容性和对比方法](docs/SESSION_RELIABILITY.md) · [性能对照、QUIC 配置与弱网回归](docs/PERFORMANCE_LAB.md)

[专用 TLS：双端配置、半关闭、回退和验收](docs/OWNED_TLS.md) · [QUIC 会话建立与并发限制](docs/QUIC_ADMISSION.md)

## 架构

```text
应用程序
   │
   ├── SOCKS5 TCP / UDP
   ├── Linux TUN
   └── Linux TCP REDIRECT
          │
          ▼
   CDT 客户端
   ├── 端点选择与健康检查
   ├── TLS / ECH / pin / TOFU
   ├── CDT 会话加密与多路复用
   └── 传输适配层
       ├── TLS 1.3（专用端口）
       ├── HTTP/2
       ├── HTTP chunked
       ├── WebSocket
       ├── QUIC
       ├── SCTP
       └── udp2
          │
          ▼
   CDT 服务端
   ├── 传输监听与会话认证
   ├── 会话解密与流转发
   ├── 目标连接与网络出口
   └── 可选的上游配对与跨机中继
```

CDT 会话与底层传输相互独立。一个承载连接可以复用多个代理流；在支持多路径的模式中，同一会话也可以使用多条独立的承载流。TLS 证书验证和 CDT 会话认证分别处理传输端点信任与隧道会话身份。

## 传输方式

| 名称 | 底层方式 | 服务端选项 | 客户端选项 | 常用场景 |
|---|---|---|---|---|
| `auto` | 探测后选择可用传输 | 依照启用的监听器 | `-transport auto` | 客户端按网络可达性自动选路 |
| `tls` | 专用 TLS 1.3 + CDT | `-tls-listen` | `-transport tls`、`-pin` | 自有证书、单载体、双端升级 |
| `h2` | TLS + HTTP/2 | `-listen`、`-h2` | `-transport h2` | TCP 承载及 TLS 配置 |
| `flv` | TLS + HTTP/1.1 chunked | `-listen` | `-transport flv` | HTTP/1.1 流式承载 |
| `ws` | TLS + WebSocket | `-listen` | `-transport ws` | WebSocket 兼容场景 |
| `quic` | QUIC + CDT 会话 | `-quic` | `-transport quic`、`-quic-server` | UDP 可达时使用的高吞吐承载 |
| `sctp` | Linux SCTP，协议号 132 | `-sctp` | `-transport sctp`、`-sctp-server` | Linux 内核 SCTP 路径 |
| `udp2` | 自研可靠 UDP | `-udp2` | `-transport udp2` | 可达 UDP 网络中的自定义数据报承载 |

`auto` 可按 QUIC、udp2、h2 的次序探测；若 QUIC 使用独立端口，通过 `-quic-server host:port` 提供地址。确定传输方式后，也可在两端显式设置相同模式，便于调试和部署管理。

TCP 监听和 UDP 监听可以使用相同端口号，因为它们属于不同传输协议。服务端可同时启动多个监听器：

```bash
cdt_srv \
  -listen 0.0.0.0:443 \
  -h2 \
  -quic 0.0.0.0:8446 \
  -udp2 0.0.0.0:443 \
  -udp2-hop 8445-8454 \
  -cert /etc/cdt/server.pem \
  -key /etc/cdt/server.key \
  -secret-file /etc/cdt/secret.txt \
  -sni-allow example.com
```

## 快速开始

快速开始使用自签证书、HTTP/2 和本地 SOCKS5。以下命令以 Linux shell 为例。

### 1. 安装程序

从 [GitHub Releases](https://github.com/ylh440104/cdt-tunnel/releases) 下载与系统架构匹配的核心包，解压后设置执行权限：

```bash
unzip cdt-core-linux-arm64.zip
chmod +x cdt_cli cdt_srv cdt_redir
```

AMD64 核心包包含客户端与服务端；ARM64 核心包还包含 TCP REDIRECT 工具。也可以从 GitHub Actions 获取对应提交的构建 artifact。

### 2. 创建证书和密钥

在服务端创建配置目录、TLS 证书和随机共享密钥：

```bash
umask 077
mkdir -p /etc/cdt
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/cdt/server.key \
  -out /etc/cdt/server.pem \
  -subj '/CN=node.invalid' \
  -addext 'subjectAltName=DNS:node.invalid'
openssl rand -hex 32 > /etc/cdt/secret.txt
openssl x509 -in /etc/cdt/server.pem -noout -fingerprint -sha256 |
  cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
```

最后一条命令输出证书 SHA-256 指纹。通过可信渠道将 `secret.txt` 的内容和指纹交给客户端；服务器私钥不需要离开服务端。

### 3. 启动服务端

```bash
./cdt_srv \
  -listen 0.0.0.0:8443 \
  -cert /etc/cdt/server.pem \
  -key /etc/cdt/server.key \
  -secret-file /etc/cdt/secret.txt \
  -h2 \
  -profile bulk
```

在服务器防火墙和云安全组中开放 TCP 8443。

### 4. 启动客户端

将共享密钥文件放到客户端，并限制文件权限：

```bash
mkdir -p "$HOME/.config/cdt"
chmod 700 "$HOME/.config/cdt"
chmod 600 "$HOME/.config/cdt/secret.txt"
```

运行客户端时，`SERVER_IP` 替换为服务端 IP，`CERT_PIN` 替换为证书指纹：

```bash
./cdt_cli \
  -listen 127.0.0.1:1080 \
  -server "${SERVER_IP}:8443" \
  -sni node.invalid \
  -transport h2 \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -pin "$CERT_PIN" \
  -profile bulk
```

使用本地 SOCKS5 测试：

```bash
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

`-pin` 使用证书 SHA-256 指纹。也可以将客户端配置为 `-tofu /path/to/pin.txt`，由客户端在首次连接时记录指纹，后续连接检查一致性。

## 常见部署

### HTTP/2

服务端启动 `-h2`，客户端设置 `-transport h2`。HTTP/2 传输基于 TCP TLS，适用于已有 TCP 入口的部署。服务器可以按本机内核支持启用 BBR 与队列规则：

```bash
modprobe tcp_bbr
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.default_qdisc=fq
```

客户端使用连接池时，可通过 `-conns` 设置池大小。实际吞吐取决于网络、系统缓冲、RTT、并发和目标端响应。

### QUIC 与多流

服务端增加 QUIC UDP 监听，客户端指定对应地址：

```bash
./cdt_srv \
  -listen 0.0.0.0:443 -h2 \
  -quic 0.0.0.0:8446 \
  -cert /etc/cdt/server.pem -key /etc/cdt/server.key \
  -secret-file /etc/cdt/secret.txt \
  -brutal-rate 25
```

```bash
./cdt_cli \
  -listen 127.0.0.1:1080 \
  -server 203.0.113.10:443 \
  -quic-server 203.0.113.10:8446 \
  -transport quic \
  -multipath 4 \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -sni node.invalid -pin "$CERT_PIN" \
  -brutal-rate 25
```

`-brutal-rate` 单位为 Mbps，用于设置 QUIC Brutal 发送速率目标；服务端参数控制服务端的发送方向，客户端参数控制客户端的发送方向。可以按链路容量设置，再通过实际传输测试调整。

`-multipath N` 在一个 QUIC 连接上打开多条独立 stream 作为会话 lane。它在同一条 QUIC 五元组中复用这些 stream，不需要为每条 lane 新建独立 QUIC 连接。

**按阻塞自适应分配**：会话在每条 lane 上记录一次写操作在 `Write` 里停了多久。承载有空余时写入立刻返回，被限速的承载会让写入阻塞，这个差异对独立连接和共享连接都成立。调度器据此给每条 lane 一个 1–16 的权重，在权重上做平滑加权轮询。

判据用「阻塞比例」而不是「实测速率」是刻意的：一条 QUIC 连接上的多条 stream 共享这条连接的容量，某条 lane 因为我们自己发得少而显得慢，用速率做判据就会继续少发它，形成错误的自我强化。共享连接上各 lane 都不阻塞，权重保持相等；只有真正被限速的独立承载才会降权。

```bash
# 打印每条 lane 的实测速率、权重与阻塞比例，用于确认调度行为
CDT_LANES=1 cdt_cli -listen 127.0.0.1:1080 -server 203.0.113.10:443 \
  -quic-server 203.0.113.10:8446 -transport quic -multipath 4 \
  -secret-file "$HOME/.config/cdt/secret.txt" -sni node.invalid -pin "$CERT_PIN"
# cdt: lane 0 rate=16745 B/s weight=16 blocked=0%
```

实测（本机环回，40 MB 目标）：各 lane 均未阻塞时权重保持 16/16/16/16，四 lane 2.38 / 3.11 MB/s 高于单 lane 的 1.94 / 1.61 MB/s。

项目内置的 quic-go 版本经过本地修改以接入固定目标速率控制器和 pacing。依赖更新时应一并检查 `vendor/` 中的补丁。

### SCTP

CDT uses the Linux kernel SCTP stack with protocol number 132. Start a dedicated SCTP listener alongside the TCP endpoint:

```bash
./cdt_srv \
  -listen 0.0.0.0:443 -h2 \
  -sctp 0.0.0.0:8448 \
  -cert /etc/cdt/server.pem -key /etc/cdt/server.key \
  -secret-file /etc/cdt/secret.txt
```

The SCTP endpoint carries the CDT session directly. Point the client at the SCTP listener:

```bash
./cdt_cli \
  -listen 127.0.0.1:1080 \
  -server 203.0.113.10:8448 \
  -transport sctp \
  -sctp-server 203.0.113.10:8448 \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -sni node.invalid -pin "$CERT_PIN"
```

If `-sctp-server` is empty, the client uses `-server` as the SCTP endpoint. The Linux adapter creates an `AF_INET` socket with protocol 132 and exposes it as a `cdt.Conn`, without cgo or an external user-space SCTP library. The server requests 8 MiB receive and send buffers and enables SCTP buffer policies when starting the listener.

For NAT traversal, enable RFC 6951 UDP encapsulation on both peers:

```bash
./cdt_srv ... -sctp 0.0.0.0:8448 -sctp-udp-encap 8449
./cdt_cli ... -transport sctp -sctp-server 203.0.113.10:8448 -sctp-udp-encap 8449
```

UDP 8449 需要在服务器防火墙和安全组中开放。服务端接收封装通过 `net.sctp.udp_port` 配置，客户端通过 `SCTP_REMOTE_UDP_ENCAPS_PORT` 设置远端封装端口。

### 自研 UDP

服务端启动 `-udp2`，客户端选择 `-transport udp2`。端口跳跃可通过服务端 `-udp2-hop` 与客户端 `-port-hop` 配置：

```bash
./cdt_srv -listen 0.0.0.0:443 -udp2 0.0.0.0:443 \
  -udp2-hop 8445-8454 -h2 \
  -cert /etc/cdt/server.pem -key /etc/cdt/server.key \
  -secret-file /etc/cdt/secret.txt
```

```bash
./cdt_cli -listen 127.0.0.1:1080 \
  -server 203.0.113.10:443 -transport udp2 \
  -port-hop 8445-8454 -secret-file "$HOME/.config/cdt/secret.txt" \
  -sni node.invalid -pin "$CERT_PIN"
```

端口跳跃池中的 UDP 端口必须全部在服务器侧放行。`udp2` 使用 CDT 自身的会话加密、可靠传输与整形层。

### ECH

服务端使用 `-ech-public-name` 与 `-ech-key-file` 管理 ECH 配置，启动日志会输出客户端所需的 ECHConfigList。客户端通过 `-ech-config` 接收该配置：

```bash
./cdt_srv ... -ech-public-name node.invalid -ech-key-file /etc/cdt/ech-key.json
./cdt_cli ... -ech-config "$ECH_CONFIG_LIST"
```

ECH 依赖服务端证书、客户端实现、传输协商与网络路径共同支持。使用时应按实际握手结果验证配置生效。

### SNI 候选发现

客户端可在线发现并验证 TLS/ALPN 候选：

```bash
./cdt_cli -sni-list -sni-probe-alpn h2
./cdt_cli -server 203.0.113.10:443 -sni discover -transport h2 ...
```

SNI 候选来源、缓存和验证参数详见 [在线 SNI 候选发现](docs/SNI_DISCOVERY.md)。发现操作独立于隧道服务端配置。

## 客户端参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `127.0.0.1:1080` | 本地 SOCKS5 监听地址 |
| `-server` | 空 | 一个或多个服务端地址，逗号分隔 |
| `-transport` | `auto` | 传输选择：`auto`、`h2`、`flv`、`ws`、`quic`、`sctp`、`udp2` |
| `-quic-server` | 空 | QUIC 独立监听地址 |
| `-sctp-server` | 空 | SCTP 服务端地址 |
| `-sctp-udp-encap` | `0` | RFC 6951 UDP 封装目标端口 |
| `-secret` / `-secret-file` | 空 | 共享密钥或密钥文件 |
| `-pin` | 空 | TLS 证书 SHA-256 指纹 |
| `-tofu` | 空 | 首次使用信任指纹文件路径 |
| `-sni` | 空 | TLS Server Name，支持指定值或发现模式 |
| `-sni-pool` | 空 | 手动 SNI 候选列表 |
| `-ech-config` | 空 | ECHConfigList 的 Base64 表示 |
| `-conns` | `4` | 客户端连接池大小 |
| `-multipath` | `1` | 会话承载 lane 数 |
| `-profile` | `video` | 分片与整形 profile |
| `-rate` | `0` | 应用层速率，单位字节/秒 |
| `-brutal-rate` | `0` | QUIC Brutal 目标速率，单位 Mbps |
| `-pad-min` / `-pad-max` | `0` | 填充范围 |
| `-jitter` | `0` | 整形随机延迟配置 |
| `-budget` | `0` | 会话字节预算 |
| `-max-age` | `0` | 会话最大运行时间 |
| `-port-hop` | 空 | TCP 每连接或 udp2 每数据报目标端口池 |
| `-socks-user` / `-socks-pass` | 空 | SOCKS5 用户认证 |
| `-up-server` | 空 | 独立上行端点 |
| `-up-transport` | `ws` | 上行承载 |
| `-up-profile` | `chat` | 上行 profile |
| `-up-rate` | `500000` | 上行速率，单位字节/秒 |

完整选项以 `cdt_cli -h` 输出为准。

## 服务端参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `:8443` | TCP TLS 入口 |
| `-cert` / `-key` | 空 | TLS 证书和私钥 |
| `-secret` / `-secret-file` | 空 | CDT 共享密钥 |
| `-h2` | 关闭 | 启用 HTTP/2 识别与承载 |
| `-quic` | 空 | QUIC UDP 监听地址 |
| `-brutal-rate` | `0` | QUIC Brutal 速率目标，单位 Mbps |
| `-sctp` | 空 | SCTP 监听地址 |
| `-sctp-udp-encap` | `0` | RFC 6951 UDP 接收封装端口 |
| `-udp2` | 空 | 自研 UDP 监听地址 |
| `-udp2-hop` | 空 | udp2 UDP 端口池 |
| `-profile` | `video` | 服务端默认分片 profile |
| `-rate` | `0` | 应用层速率，单位字节/秒 |
| `-sni-allow` | 空 | 未认证 TCP 透传 SNI 白名单 |
| `-fallback` | 空 | 固定 TCP 回落目标 |
| `-ech-public-name` | 空 | ECH 外层名称 |
| `-ech-key-file` | 空 | ECH 私钥与配置持久化位置 |
| `-relay` / `-relay-secret` | 空 | 跨机中继监听与认证密钥 |
| `-peer` | 空 | 上游中继地址 |
| `-max-conn-per-ip` | `16` | TCP 入口来源并发上限 |
| `-pad-min` / `-pad-max` | `0` | 填充范围 |
| `-jitter` | `0` | 整形延迟配置 |

完整选项以 `cdt_srv -h` 输出为准。

## 使用与运维

### 证书信任

- 证书固定：客户端用 `-pin` 验证服务端证书 SHA-256。
- TOFU：客户端用 `-tofu path` 保存首次观察到的证书指纹。
- ECH：服务端通过 `-ech-public-name` 设置公开名称，通过 `-ech-key-file` 保持密钥稳定；客户端配置对应的 ECHConfigList。
- 配置 ECH 的客户端在 TLS 握手后检查 `ECHAccepted`；服务器没有接受 ECH 时，客户端拒绝建立隧道，不回退到可暴露 inner SNI 的普通握手。
- 抓取真实客户端到服务端的 TCP 握手后解析 ClientHello：不配置 ECH 时，外层 SNI 为 `www.qq.com`；配置 ECH 后，外层 SNI 为 `www.jd.com`，内层名称不在该入站 ClientHello 中。
- 服务器端启用 ECH 并不能替客户端自动加密 SNI；客户端需显式传入 `-ech-config`。
- ECH 隐藏的是 ClientHello 中的 inner SNI 等字段，不隐藏服务器 IP、连接时间、包长、流量大小和通信关系。

TLS 证书在这里只承担一件事：向**已通过 CDT 认证**的客户端证明端点身份，而这一步由 `-pin` 完成，证书里的 CN 并不参与验证。因此证书名称不必也不应指向本机：

- **用自签证书即可**。向 Let's Encrypt 申请会把证书提交到公开的证书透明（CT）日志，永久可查，等于把「这个 IP 在跑 TLS 服务」写进不可删除的公开档案。自签证书不产生任何公开记录。
- **不要把 IP 编进证书名**。`5-180-98-79.sslip.io` 这类名字把地址直接写进域名，任何拿到证书的人一眼就知道是台无域名的裸主机。
- **不要把自己的域名放进 `-sni-allow`**。该名单用于未认证透传，而指向本机的名字会让透传连回自己，形成自环。

未认证连接不应得到本机证书：不启用 `-serve-camo`，并让 `-sni-allow` 保持为空，这样陌生探测既拿不到证书，也不会被转发。借用域名的透传由内置名单单独处理。

```bash
# 自签证书，只给已认证客户端看，不产生 CT 记录
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout edge.key -out edge.pem \
  -subj '/CN=cdn-edge-01' -addext 'subjectAltName=DNS:cdn-edge-01'
openssl x509 -in edge.pem -noout -fingerprint -sha256 |
  cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'   # 客户端 -pin 用这个值
```

### 密钥轮换

服务端可配置 `-rotate-period` 与 `-rotate-window` 进行自动会话密钥轮换，也可以使用 `-secret-old-file` 接受轮换期间的旧密钥。路径派生基于 master secret，保持跨轮次配置稳定。

### 诊断

- `CDT_TRACE=1`：启用会话帧统计。
- `CDT_U2STATS=1`：启用 udp2 传输统计。
- 服务端收到 `SIGUSR1` 时导出已注册会话统计。
- `-strict`：客户端将配置检查告警作为启动错误处理。
- `-probe`：配置端点健康检查基准间隔。

### Linux TUN

```bash
./cdt-tun -tun tun0 -gateway 10.7.0.1 -socks 127.0.0.1:1080
```

`-setup` 可创建地址与路由配置。部署时应为 CDT 服务端 IP 保留直连路线，避免隧道连接被再次送入隧道。

### Linux TCP REDIRECT

```bash
./cdt_redir -listen 127.0.0.1:7891 -socks 127.0.0.1:1080
./cdt_redir -rules
```

`-rules` 输出供管理员审查和应用的规则。配置时排除服务端 IP、本机管理流量与代理自身连接。

## 测试与性能记录

测试需同时记录传输、文件大小、完成字节数、耗时、并发数、RTT 和测试位置。不同网络、不同时间和不同端点的速度不应直接当作同一组对照。

当前项目的代表性测量：

| 测试 | 结果 | 条件 |
|---|---:|---|
| QUIC + Brutal 单流 | 约 2.05–2.11 MB/s | 手机移动网络至香港 VPS，RTT 约 130–168 ms |
| QUIC + Brutal 四 lanes | 约 3.17–3.56 MB/s | 单机环回，8.75 MB 目标 |
| SCTP 默认 socket 缓冲 | 约 1.00–1.29 MB/s | 单机环回，40 MB 目标 |
| SCTP 8 MiB socket 缓冲 | 约 5.02–7.73 MB/s | 单机环回，40 MB 目标 |
| VPS 出口基准 | 约 2.30 MB/s | 服务端到 Cloudflare 测试端点 |

SCTP socket 缓冲调优后，40 MB 环回测试多轮达到 5–7.7 MB/s。QUIC 四 lanes 的环回测量也高于单流。公网测试受服务器出口带宽、移动网络路由和当时负载影响。

## 构建与测试

主模块建议使用 Go 1.24 或更新兼容版本，具体依赖约束以 `go.mod` 为准。构建命令：

```bash
go build -mod=vendor -trimpath -o cdt_srv ./cmd/server
go build -mod=vendor -trimpath -o cdt_cli ./cmd/client
go build -mod=vendor -trimpath -o cdt_redir ./cmd/redir
```

ARM64 Linux 交叉编译：

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -mod=vendor -trimpath -ldflags '-s -w' -o cdt_cli ./cmd/client
```

主模块测试与静态检查：

```bash
go vet ./...
go test -timeout 3m -count=1 ./...
go test -race -timeout 60s -count=1 -run '^TestSNI' .
```

针对性测试：

```bash
CDT_UDP2=1 go test -timeout 3m -count=1 ./...
CDT_BENCH=1 go test -timeout 2m -count=1 -run '^TestQUICRawThroughput$' .
```

TUN 位于独立 Go 模块：

```bash
cd tun
go build -trimpath -o cdt-tun ./cmd/cdt-tun
```

主模块使用 `vendor/` 中的 quic-go 本地补丁。更新依赖时要检查 vendor 差异、运行测试并复测 QUIC 传输。

## 项目目录

```text
.
├── .github/workflows/ 构建、测试与产物上传
├── assets/             CDT 标识与界面资源
│   └── cdt-mark.svg    CDT 图形标识
├── core/               CDT 核心库：传输、会话、加密、流控与协议实现
├── cmd/
│   ├── client/         SOCKS5 客户端、端点池与代理入口
│   ├── server/         TCP/TLS 入口、会话处理及传输监听
│   └── redir/          Linux TCP REDIRECT 程序
├── docs/               项目文档
│   └── SNI_DISCOVERY.md 在线候选发现详解
├── diag/               诊断工具与协议检查
├── internal/           内部共享组件
├── kernel/             可选内核网络模块
├── route/              路由规则工具
├── scripts/            辅助脚本
├── tun/                独立 TUN 模块
├── vendor/             固定依赖与 quic-go 本地补丁
├── session.go          会话、多路复用、流控与多路径
├── crypto.go           密钥交换与 AEAD
├── frame.go            帧、分片、填充与整形
├── h2.go               HTTP/2 承载
├── quic.go             QUIC 承载与多流
├── sctp*.go            Linux SCTP 适配
├── udp2.go             自研可靠 UDP
└── go.mod              主模块依赖
```

## 相关资源

- [GitHub 仓库](https://github.com/ylh440104/cdt-tunnel)
- [Releases](https://github.com/ylh440104/cdt-tunnel/releases)
- [Actions 构建记录](https://github.com/ylh440104/cdt-tunnel/actions/workflows/build.yml)
- [在线 SNI 候选发现](docs/SNI_DISCOVERY.md)

## 参与开发

提交问题时请说明提交号、操作系统与架构、传输方式、命令参数（移除密钥）、复现步骤和完整错误信息。性能报告请附文件大小、字节数、速率单位、并发数、RTT、网络类型和测试时段。

修改会话格式、握手、拥塞控制或传输分派时，应增加相应回归测试，并记录对客户端与服务端版本兼容性的影响。