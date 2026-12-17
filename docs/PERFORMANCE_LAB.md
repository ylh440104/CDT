# CDT 可复现传输评测

这组测试通过真正的客户端 SOCKS5 和服务端做保真回显。它可用来比较本项目变化及几个竞品的指定传输配置，不能证明公网表现、安全等价、互操作或功能齐平。

## 选择配置

- 日常兼容：原有线上帧格式不变。QUIC 不指定参数时仍是固定速率，默认 100 Mbps（进程环境原有覆盖项仍有效）。修复后只在实际发包时扣额度，耗完额度会安排下一次唤醒。
- 自托管大流量：两端加 `-profile throughput`，使用较大 CDT 帧，不应用流量轮廓填充。限速仍独立由 `-rate` 控制。新实现复用读写缓冲，减少内存分配，且缩小大帧模式的待发送帧队列。
- 已知容量的链路：两端明确设置 `-quic-cc fixed -brutal-rate <Mbps>`，目标速率应低于可持续容量，尤其是共享出口，不要把回环实验的数字直接搬到公网。
- 可选自适应：两端用 `-quic-cc cubic`，不与 `-brutal-rate` 一起用。干净、容量较高的链路可能更快；本次 60 ms RTT、有丢包的模拟链路出现了超时，所以没有把 CUBIC 设成默认。
- SOCKS5 UDP 关联绑定 TCP 会话同一 IP 上的首个有效 UDP 端点。每个关联保留最多 64 个目的流；结束时关闭相应数据报 socket 和流。重要的生产迁移仍需先在受控节点验证。

## 环境和参考实现

Linux 下用 Go 1.24.x 编译 CDT，Python 3.9+、OpenSSL 启动固定回环夹具。第三方程序请自行从官方发布页下载，核对发布资产 SHA-256，再将可执行文件的本地绝对路径传给驱动；驱动不下载、不写入发布仓库、不安装系统服务。明确使用服务端实际持有的测试证书，各客户端做证书校验。

| 实现 | 锁定版本和资产 | SHA-256 |
|---|---|---|
| VLESS/TLS、Trojan/TLS | [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，`Xray-linux-64.zip` | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` |
| Hysteria2 | [HyNetworks Hysteria v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1)，`hysteria-linux-amd64` | `365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115` |

Xray 使用标准原生 TLS 1.3、证书指纹验证、不打开 Xray 复用或 Vision，只允许本次回环回显端口。Trojan 数字来自 Xray 对该协议的实现，不是其他 Trojan 程序。Hysteria2 默认由官方程序自己选拥塞控制；有标注时才对比明确带宽配置。CDT 固定单会话，项目既有 H2 与 QUIC 载体，所有进程的 GOMAXPROCS 默认为 4。采用临时凭据和证书，仅监听 IPv4 回环，测试目标也是本机回环；同一机器/同一个夹具内没有外部网络因素。本次未测 VLESS/REALITY 或其他隐蔽传输。

## 运行

```sh
mkdir -p dist
go build -mod=vendor -o dist/cdt_cli ./cmd/client
go build -mod=vendor -o dist/cdt_srv ./cmd/server

python3 scripts/bench_compare.py --cdt dist --xray ./tools/xray --hysteria ./tools/hysteria \
  --protocols direct cdt-h2 cdt-quic cdt-quic-cubic vless trojan hysteria2 \
  --blocks 3 --rounds 4 --short 25 --checkpoint clean.jsonl > clean.json

python3 scripts/bench_compare.py --cdt dist --hysteria ./tools/hysteria \
  --protocols cdt-quic cdt-quic-fixed hysteria2 --rtt-ms 60 --loss-pct 1 --link-mbps 100 \
  --bulk-kib 4096 --blocks 3 --rounds 3 --short 10 --checkpoint weak.jsonl > weak.json

python3 scripts/bench_udp_smoke.py --cdt dist --xray ./tools/xray --hysteria ./tools/hysteria \
  --protocols cdt-h2 cdt-quic cdt-quic-cubic vless trojan hysteria2 --count 12

go test -mod=vendor -run '^$' -bench '^BenchmarkFrameReadScratch$' -benchmem -count=3 ./core
go test -mod=vendor -run '^TestCDT' github.com/quic-go/quic-go/internal/congestion
```

驱动默认用 `--cdt-profile throughput`，用 `--cdt-profile video` 单独核验未改轮廓配置。加 `--baseline /path/to/previous-built-bins` 及 `baseline-h2 baseline-quic` 可对比上一个补丁版本的程序。基线默认 profile bulk，可基于同一版本按需设为相同轮廓。记录基线对应上游提交基于 `5da6e1a7687ad218f7a5f51dd4d976a6d55dc4eb` 先应用第 1 阶段可靠性补丁，而非把本轮改善混入基线。取洁净 worktree，避免覆写正在修改的本地文件。

每区块重启两端后，先测首次 1 KiB 回显，再测暖启动负载。每轮随机化协议顺序，每种复用同一测试夹具。默认大流单路 16 MiB 往返，16 并发每条 128 KiB，另有 1 KiB 短请求；最后均验证全部数据，目的端发送完立刻关闭。吞吐是成功轮**往返有效载荷**每秒 MiB 的中位数，不能当作单向线路带宽。p95 汇总所有成功请求的完成时间，失败另列而非下调 p95。全失败轮无吞吐，脚本返回非零。启动到进程就绪与首次请求延迟单列，因为 Hysteria2 在宣布 SOCKS5 就绪前已建连。CPU 秒是同一工作量的流程合计，RSS 是各进程区块内的高水位，不含回显驱动。

弱网层是同机、单客户端、仅 UDP 的用户态模型，提供指定双向延时、每方向独立的种子随机丢包和可选速率/队列上限。它没有模拟交叉流量、移动切换或真实链路的分布，内核丢包也不计在模拟层的 `loss` 计数内。每次记录在 JSONL 中立刻落盘，包括超时和两方向计数；若实验中止，已落盘记录仍可审计，不应当作完整对照。

## 可审计的发布门槛

CI 仅阻断明确错误：构建、单测、race、回环多路径、轻量混合负载、弱网 QUIC 和 SOCKS UDP。机器配额不断变化，不把 CI 时延或吞吐数字当作性能证明。正式比较需保存独立基线和候选可执行文件；同一机器上串行运行协议、记录可执行文件哈希、测试配置、分区对照和所有失败，避免同时运行其他负载。Xray 表中是压缩包哈希，解包后的 `xray` 还必须匹配 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`；Hysteria 哈希为可执行文件本身。实测使用 `--require-official-pins`，在启动进程前校验。Hysteria 的[版本检查](https://hysteria.network/docs/advanced/Environment-Variables/)在两个进程都关闭，并只允许连接本轮回环回显端口。驱动本身不能替代 Linux egress firewall。

```sh
# dist-baseline 和 dist 均含各自编译的 cdt_cli / cdt_srv。
# 新建输出文件名；每组至少 8 个等量随机顺序的区块。
python3 scripts/bench_compare.py --cdt dist --baseline dist-baseline --xray ./tools/xray \
  --protocols baseline-h2 cdt-h2 vless trojan --workloads bulk concurrent short mixed \
  --cdt-profile throughput --baseline-profile throughput --require-official-pins \
  --blocks 8 --rounds 5 --short 30 --mixed-short 16 --min-mixed-overlap .75 \
  --manifest tcp-manifest.json --checkpoint tcp.jsonl > tcp.json
python3 scripts/bench_gate.py --kind tcp tcp.json > tcp-gate.json

# 同机第二组：TCP 用户态延时/限速，不支持丢包，不能叙述为 TCP 弱网丢包证据。
python3 scripts/bench_compare.py --cdt dist --baseline dist-baseline --xray ./tools/xray \
  --protocols baseline-h2 cdt-h2 vless trojan --workloads bulk concurrent short mixed \
  --cdt-profile throughput --baseline-profile throughput --require-official-pins \
  --blocks 8 --rounds 3 --short 10 --bulk-kib 4096 --mixed-short 16 --mixed-parallel 4 --min-mixed-overlap .75 \
  --rtt-ms 60 --link-mbps 100 --manifest tcp-limited-manifest.json \
  --checkpoint tcp-limited.jsonl > tcp-limited.json
python3 scripts/bench_gate.py --kind tcp tcp-limited.json > tcp-limited-gate.json

# QUIC 默认控制器：同等工作量，但各实现默认控制器不同。
python3 scripts/bench_compare.py --cdt dist --baseline dist-baseline --hysteria ./tools/hysteria \
  --protocols baseline-quic cdt-quic hysteria2 --workloads bulk concurrent short \
  --cdt-profile video --baseline-profile video --require-official-pins \
  --blocks 8 --rounds 3 --short 10 --bulk-kib 2048 --rtt-ms 60 --loss-pct 1 --link-mbps 100 \
  --manifest quic-weak-manifest.json --checkpoint quic-weak.jsonl > quic-weak.json
python3 scripts/bench_gate.py --kind quic quic-weak.json > quic-weak-gate.json
```

已知速率对照改用 `baseline-quic-fixed cdt-quic-fixed hysteria2`，两家都显式指定相同 Mbps（`--cdt-brutal 24 --hysteria-bandwidth 24`），再用 `--kind quic-fixed`；显式 CUBIC 用 `baseline-quic-cubic cdt-quic-cubic hysteria2` 及 `--kind quic-cubic`，不配置 Hysteria 带宽。不跨场景合并默认与可选配置。分别运行干净回环及弱网；若匹配 TCP 两组，保持两组内负载严格相同，而不是要求两种链路使用同一大小的样本。

脚本重新计算每区块和汇总，拒绝丢行/重复行、缺少样本、CDT 配置档不同、官方竞品哈希不匹配或固定带宽不等。以下阈值在比较之前确定：

| 检查 | 通过条件 |
|---|---|
| 保真/存活 | 各实现所有样本都成功、字节全相等；失败不从结论剔除 |
| 有效吞吐 | 单大流和 16 流分别达到最强匹配竞品中位数 90%，至少四分之三区块都达到同一比例；不低于前版 95% |
| p95 | 16 流和独立短请求不超过前版 `max(5%, 0.25 ms)`，不超过最快匹配竞品 `max(20%, 0.25 ms)`；整形场景的绝对宽限为 10 ms |
| 开销 | 两端 CPU 秒中位数不超过前版 105%；每端峰值 RSS 增长最多 5 MiB；缺数据判失败 |
| 混用 | 选测时至少 75% 的短请求在确认大流已经开始且尚未完成的区间内发起并完成；只用这些重叠请求计算额外 p95，适用同一尾延迟门槛 |

混用场景每轮在已接收大流前 4 KiB 后发起一串短请求，默认逐个发起，也可用 `--mixed-parallel` 规定短请求的并发上限，校验全部往返字节。因为不人为暂停大流，若大流太短或机器干扰，可能找不到足够的重叠样本；应按预先确定的新负载作为下一次实验重新运行，不应删除该轮或用全体短请求代替。短请求延迟上升能暴露共享载体竞争，单个数字不足以分辨 TCP 丢包导致的队头阻塞、会话调度和系统线程争用。TCP 代理分段转发并模拟双向延时和每方向总速率，回环 TCP 在用户态代理两边分别建立连接，不模拟真实链路 TCP 重传、丢包或 RTT 控制器行为。随机丢包仍只由 UDP 模型提供。

每份 `*-gate.json` 只回答本场景是否通过。要称某个默认配置具备可比性能，还须另外保留干净/整形两组、混用、两端编译、单测、race、回环 SOCKS UDP 和回退验证结果；任何缺失报告不算通过。不要把这些结果写成对所有设备、链路和竞品配置的承诺。

| 兼容/上线风险 | 本地门槛 / 限制 |
|---|---|
| CDT H2 和 QUIC、SOCKS5 TCP/UDP | 两端同类 transport、使用归属本机的证书与 pin、绑定回环；混合 profile 与旧版本分别运行，不假设兼容 |
| 两端版本升级 | 保持同一证书和密钥，先在受控节点试运行；如必须混布，先验证旧客户端/新服务端及反向组合，再进行维护窗口切换 |
| QUIC 固定和 CUBIC | 推荐分别出表，默认失败不应靠仅汇报 CUBIC 结果来掩盖；报告明确带宽与丢包条件 |
| TUN/redir、IPv6、其他架构 | 独立验证转发与构建；Linux amd64 IPv4 SOCKS 回环数据不构成这些环境的运行证据 |
| 互操作 | 对照 Xray/Hysteria 实现使用 SOCKS5 作为共同入口，不表示线协议兼容，不能互换客户端 |
