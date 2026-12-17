# 专用 TLS 传输

如果客户端和服务端都是自己管理的新版本，且两端可以直连 TCP，可选用 `-transport tls`。它有独立端口，使用 TLS 1.3 和 CDT 自有 ALPN，支持 SOCKS5 TCP/UDP。它不会接管现有 H2 端口，也不参与 `auto` 的选路。需要兼容旧端、多路径或其他 HTTP 接入时，请保留原传输。

## 在同一台 Linux 主机试用

需要 Go 1.24、Python 3.9+ 和 OpenSSL。先在仓库根目录运行以下命令，不需要管理员权限。测试数据和证书只用于本机回环。

```bash
mkdir -p dist
go build -mod=vendor -trimpath -buildvcs=false -o dist/cdt_cli ./cmd/client
go build -mod=vendor -trimpath -buildvcs=false -o dist/cdt_srv ./cmd/server
python3 scripts/bench_tls_fin.py --cdt dist
python3 scripts/bench_tls_fin.py --cdt dist --no-reuse
python3 scripts/bench_udp_smoke.py --cdt dist --protocols cdt-tls
```

如果想手动连通自有端点，可在终端一生成临时文件并启动服务端。文件同机复用即可，勿上传密钥。退出前停止两个进程，删除本次新建的临时目录。

```bash
umask 077
D=$(mktemp -d)
printf '临时目录：%s\n' "$D"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout "$D/key.pem" -out "$D/cert.pem" -subj '/CN=cdt-loopback.invalid' \
  -addext 'subjectAltName=DNS:cdt-loopback.invalid'
openssl rand -hex 32 >"$D/secret"
./dist/cdt_srv -listen '' -tls-listen 127.0.0.1:8444 -cert "$D/cert.pem" \
  -key "$D/key.pem" -secret-file "$D/secret" -profile throughput
```

终端二在同一仓库根目录运行，将 `D` 改为上一步打印的路径：

```bash
D=/替换为临时目录
PIN=$(openssl x509 -in "$D/cert.pem" -outform der | openssl dgst -sha256 -r | cut -d' ' -f1)
./dist/cdt_cli -listen 127.0.0.1:1080 -server 127.0.0.1:8444 \
  -transport tls -sni cdt-loopback.invalid -pin "$PIN" \
  -secret-file "$D/secret" -profile throughput -conns 1 -dial-jitter 0
```

单独指定 `-tls-listen` 时，服务端不再默认开启旧的 `:8443`；如果两类客户端都要使用，应显式设置旧端口 `-listen`，且两个 TCP 地址不能冲突。回退时先把客户端切回保留的旧入口，待旧的 TLS 流结束再停专用端口。旧版本没有该功能，不可只升级一端后尝试使用专用 TLS。

## 信任和行为边界

- 客户端以可信渠道预先取得的完整叶证书 SHA-256 为信任锚，还会检查证书有效期和 DNS/IP 名称。不能用未校验的在线首次请求替代 pin。证书更换需同步更新 pin。专用 TLS 不支持 TOFU、其他身份自动选择、端口跳跃、上下行分离或多路径。
- 两端协商 TLS 1.3。客户端将共享密钥证明绑定在本次 TLS 握手的导出值和已协商协议上，之后仍执行 CDT 的 X25519 交换、服务端认证和双向记录加密。普通 `cdt/1` 使用 ChaCha20-Poly1305；两端支持硬件加速时可以协商 `cdt/1-aes256gcm`，以 HKDF 按协议和方向分离 AES-256-GCM 密钥。新模式未经过独立密码学审计。更换密钥前先在受控节点验证轮换窗口。
- 单条应用流收到写方向 EOF 后，另一方向仍然可继续传输。独占连接在发送 FIN 后需等对端收妥，超时为 15 秒；中断时只给已经进入队列的尾部数据有限的排空时间，不保证断点续传。会话空闲时控制帧维持双向活动。可运行 `python3 scripts/bench_tls_fin.py --cdt dist --idle-seconds 96`，在同一条 SOCKS 连接上跨过 90 秒读活动检查。
- 专用入口每 IP 默认最多 16 个连接，全局最多 256 个连接、48 个待握手连接，握手含 CDT 认证最长 10 秒。通过 `-max-conn-per-ip`、`-tls-max-active`、`-tls-max-pending` 调整；待握手数不能大于活动上限。其他监听器不共享此处的额度。连接上限不等于进程内存或复用流数上限。
- 仅专用 TLS 的 `throughput` 字节流启用记录复用。发送端直接读入有独立所有权的缓冲区，单写协程按 FIFO 分配序号、就地加密，每条流至多占用 8 个此类记录。满块连同头和认证标签不超过 64 KiB。接收端保留解密后的连续有效数据；过小、带大量填充或接近内存上限的片段会压实。向应用成功写出后才累计返回流控额度。性能取决于处理器、系统调用、TLS 实现和网络，不能从单机回环推断公网速度。

## 可复现验收

按 [性能实验室](PERFORMANCE_LAB.md) 准备匹配校验值的 Xray 与 Hysteria 可执行文件。两个 CDT 二进制目录必须用同一编译器、同一开关构建，且均含 `cdt_cli` 与 `cdt_srv`。基线指上一轮累计性能版，不能拿尚无 `throughput` 或 CUBIC 参数的上游初版代替。

```bash
bash scripts/bench_matrix.sh . dist-baseline dist ./tools/xray ./tools/hysteria reports
# 只运行项目中的某些场景时，使用新的输出目录：
MATRIX_CASES="tls-A tls-B tls-mixed tls-limited" \
  bash scripts/bench_matrix.sh . dist-baseline dist ./tools/xray ./tools/hysteria reports-tcp
python3 scripts/bench_gate.py --kind tcp-tls reports-tcp/tls-A.json
```

输出包含运行前的配置和二进制校验值、逐项追加的 JSONL、带全部样本的 JSON 与验收记录。请检查每份 `*.gate.json` 的 `passed` 和失败项，脚本记录不达标的结果后会继续其余场景。已写完整验收记录的场景不会覆盖；中断后保留原目录，另建目录重跑缺失场景。TCP 使用单独的字节中继模拟延时和共享带宽，不模拟 TCP 丢包；每条连接每方向最多 128 个 16 KiB 块，队列按单向在途量留余量，极高带宽时延积仍可能受限。UDP 使用逐包独立丢包与有界排队，不是公网实验。两种模型的绝对数字不可互换。

### Optional bulk TCP sender credit

For a dedicated large-transfer lane, add `-tls-bulk-credit` to the
`throughput` client (`-transport tls`) or server (`-tls-listen`).
It is off by default. On an enabled endpoint it raises only the
initial TCP send credit from 4 MiB to 4.5 MiB; it does not affect UDP,
the receiver's 8 MiB queue limit, or compatibility with older peers.
Enable it separately on each sender whose large transfers need the
extra credit. Leave it off on the interactive lane. For bidirectional
bulk tuning with an independent interactive lane, enable it only on the
bulk client and its separate dedicated server listener/process.
