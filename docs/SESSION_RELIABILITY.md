# CDT 并发与多路径回归

这组测试回答两个问题：同一会话能否同时传完多条流，以及目的端立即关闭时，最后一批数据会不会丢。它不代表公网性能或对其他协议的排名。

## 实现约束

* 会话写协程按出队顺序分配 DATA 序号、选路、加密并写入。入队时复制应用数据，调用者可以立即复用其缓冲区。并发发送不再使隐式计数器次序和线上帧次序错位。
* 本地主动开的流在收到首个 DATA 或 WINDOW 之前，使用发送 OPEN 的同一条有序通道，之后允许调度器分流。这牺牲了初始阶段的部分并行度，换取首帧不会跑到 OPEN 前面。
* 字节流 CLOSE 的现有 seq 字段在新版本上表示最后一帧之后的序号。提前到达的 CLOSE 立即禁止继续写入，但接收端可继续补齐尾部，最多等 15 秒；缺口未补齐时读取返回 io.ErrUnexpectedEOF。旧版本发送的零序号、未发送数据时的零序号、计数正好绕回零时以及数据报流均沿用立即关闭。帧长、握手和算法不变；旧接收端忽略该字段，因此要在两端升级才能完整获得尾帧保护。尚未实测所有历史版本的混跑。
* 乱序队列按增量计算字节数，先去重再计入上限，支持 uint32 序号回绕。每条流限制 8 MiB 未读及待重组的有效载荷，并限制 16,384 条乱序帧或 1,024 个排队数据报；超限只关闭对应流。这不是整个进程的内存上限。
* 关闭对端流、会话或 QUIC 通道时释放相应资源。QUIC 监听器不再因空闲 30 秒退出；同一连接上的通道只释放自身引用，末条通道关闭时回收连接及拨号端 UDP 资源。

## 本地运行

从仓库顶层运行。所需：Go 1.24、Python 3.9+、OpenSSL。使用仓库自带的 vendor，不调用外部代理、DNS 或测速站。脚本生成临时密钥和证书，在 127.0.0.1 启动回显端、服务端及客户端，最后回收子进程。

```sh
mkdir -p dist
go build -mod=vendor -o dist/cdt_srv ./cmd/server
go build -mod=vendor -o dist/cdt_cli ./cmd/client
go vet -mod=vendor ./...
CDT_UDP2=1 go test -mod=vendor -timeout 3m -count=1 ./...
go test -mod=vendor -race -timeout 90s -count=1 -run '^Test(SNI|Session|Stream|QUIC)' ./core
go test -mod=vendor -run '^$' -bench '^BenchmarkStreamReassembly$' -benchmem -benchtime=250ms -count=5 -cpu=4 ./core
for t in h2 quic; do
  python3 scripts/bench_loopback.py --transport "$t" --streams 12 --kib 256 --rounds 4 --timeout 5
  python3 scripts/bench_loopback.py --transport "$t" --paths 2 --close-after-echo --streams 8 --kib 128 --rounds 6 --timeout 3
done
python3 scripts/bench_loopback.py --transport quic --streams 1 --kib 1 --rounds 1 --idle-seconds 32 --timeout 5
```

每轮让所有流同时开始。每条流发送随机有效载荷，逐字节校验等长回显，超时、提前 EOF、内容不符都算一次失败；有失败进程返回非零。首轮包含冷启动。后续全成功轮的中位数为 warm_echo_mib_s_median，单位是每秒 MiB，按应用层上传加回显的总量计算，并非单向带宽。p95_ms 为成功请求从连接到校验完成的每轮 95 分位。先比较成功率，再比较速度；不要忽略失败轮。--timeout 是单次 socket 操作超时，不是整轮时限。

## 对比时怎么控制变量

先用 --transport direct 估计本地回显和驱动开销。比较其他实现时，在同一台受控机器上自行启动它们的客户端和服务端，使用无认证回环 SOCKS5 入口，确保服务端的 127.0.0.1 指向脚本所在的网络命名空间，且允许访问本地测试目的端。不要将此模式指向远端服务。脚本不会自动下载或部署其他软件。

```sh
python3 scripts/bench_loopback.py --transport direct --streams 12 --kib 256 --rounds 4
python3 scripts/bench_loopback.py --transport socks --socks-port 1080 --streams 12 --kib 256 --rounds 4
```

固定同一 CPU 预算、实现版本、证书校验、复用方式、并发数、负载大小、轮数和限速。轮换顺序，另外记录 CPU、峰值内存和失败原因。弱网测试另需独立可控环境，统一 RTT、丢包率、抖动和带宽上限。回环数据不能用于推测这些场景。没有重传机制可以恢复一条永久失效通道上已丢失的数据；本次改变保证已到达帧能按序交付，并让部分缺失尾帧显式报错。
