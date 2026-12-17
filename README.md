<p align="center"><img src="assets/cdt-mark.svg" width="112" alt="CDT 图标"></p>

# CDT

CDT 是一个自托管加密隧道。客户端在本地提供 SOCKS5，服务端在你控制的 Linux 主机上连接目标。日常 TCP 和 UDP 应用可以直接使用 SOCKS5；需要系统级接入时，可另选 Linux TUN 或 TCP REDIRECT。

## 先在本机跑通

以下命令需要 Linux、Go 1.24 或更新版本、Python 3.9+ 和 OpenSSL。使用仓库中的 Go 依赖，只在本机回环启动测试端点，不需要管理员权限。

```sh
mkdir -p dist
go build -mod=vendor -trimpath -o dist/cdt_cli ./cmd/client
go build -mod=vendor -trimpath -o dist/cdt_srv ./cmd/server
python3 scripts/bench_tls_fin.py --cdt dist
python3 scripts/bench_udp_smoke.py --cdt dist --protocols cdt-tls
```

要连接自己管理的两台机器，按[专用 TLS 配置指南](docs/OWNED_TLS.md)配置两端、证书指纹和共享凭据。客户端的 SOCKS5 默认应只监听回环；不要将无认证的 SOCKS5 入口暴露到不受信任的网络。

## 选择传输

| 场景 | 可用传输 |
| --- | --- |
| 两端都由你管理，TCP 可直连 | 专用 TLS 1.3（`tls`），需要预先核对服务器证书指纹 |
| 现有 HTTP 入口兼容 | HTTP/2（`h2`）、HTTP 分块（`flv`）、WebSocket（`ws`） |
| 网络可用 UDP | QUIC（`quic`）、可靠 UDP（`udp2`） |
| Linux SCTP 环境 | SCTP（`sctp`），需要内核支持 |

专用 TLS 有独立监听端口，不会替换现有 H2 入口，也不参与 `auto` 选路。专用 TLS 上的认证、错误处理和资源上限只适用于该入口，不能视为其他模式也有同样保护。

## 部署与验证

- [配置、证书校验和兼容性](docs/OWNED_TLS.md)
- [凭据轮换与本地 SOCKS5 保护](docs/OWNED_TLS_HARDENING.md)
- [专用服务端并发上限、超时与关停](docs/OWNED_SERVER_BOUNDS.md)
- [QUIC 会话限制](docs/QUIC_ADMISSION.md)
- [测试与本地性能对照](docs/PERFORMANCE_LAB.md)

优先用只允许服务账号读取的凭据文件，通过独立可信渠道核对证书指纹，并用防火墙和系统限额控制暴露面。连接中断后，旧 TCP 流不会自动续传。回环测试不代表公网性能或抗攻击能力。

## 维护

- [贡献与测试](CONTRIBUTING.md)
- [安全问题报告](SECURITY.md)
- [GNU AGPL v3](LICENSE)（`AGPL-3.0-only`）及[单独授权组件](THIRD_PARTY_NOTICES.md)
