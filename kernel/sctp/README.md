# SCTP 承载：现状与配置

这份文档记录的是**实测结论**，不是设计设想。SCTP 作为第三条传输路径（既非 TCP 也非 UDP）
在这台服务器上已经验证可用，但客户端侧存在硬性缺口，所以目前不是默认部署的一部分。

## 为什么考虑 SCTP

| 特性 | TCP | UDP | SCTP |
| --- | --- | --- | --- |
| 拥塞控制 | 有（丢包就降速） | 无 | 有 |
| 多流（流间无队头阻塞） | ❌ | — | ✅ 原生 |
| 多宿主（多路径） | ❌ | — | ✅ 原生 |
| 运营商 TCP QoS 影响 | ❌ 受影响 | ✅ 不受 | ✅ 不受（原生协议 132） |
| 穿过 NAT | ✅ | ✅ | ❌ 需 UDP 封装 |

SCTP 的原生多流正是 TCP 单流队头阻塞的解法，而且它不走 TCP，不受运营商对 TCP 的
QoS 策略影响。代价是绝大多数 NAT/防火墙不转发 IP 协议 132，必须用 RFC 6951 的
UDP 封装才能过公网。

## 服务器侧：已实测可用

```
$ modprobe sctp
$ grep -c sctp /proc/net/protocols
2
$ lsmod | grep sctp
sctp             495616  18
ip6_udp_tunnel   16384   1 sctp      ← 内核自带 UDP 封装
udp_tunnel       32768   1 sctp
```

原生 SCTP（协议 132）环回测试，收发 22 字节成功：

```
NATIVE_SCTP=listening 127.0.0.1:18080 proto=132
SERVER received 22 bytes: hello-over-native-sctp
CLIENT received 22 bytes
NATIVE_SCTP=works
```

内核 UDP 封装开关存在（`0` 表示当前关闭）：

```
$ sysctl net.sctp.udp_port
net.sctp.udp_port = 0
$ ls /proc/sys/net/sctp/
encap_port   udp_port   ...
```

`udp_tunnel` 依赖说明封装是内核实现的，不是用户态模拟——这是它在性能上区别于
usrsctp 的关键。

### 启用服务器

```bash
modprobe sctp

# 全局：把所有 SCTP 关联的包封装进 UDP，端口按对端取值
sysctl -w net.sctp.udp_port=9899

# 持久化
echo sctp > /etc/modules-load.d/sctp.conf
echo "net.sctp.udp_port=9899" >> /etc/sysctl.conf
```

云安全组需要放行对应的 **UDP** 端口（SCTP 本身是协议 132，安全组通常没有这个选项，
所以只配 UDP）。

## 客户端侧：这是唯一的缺口

| 客户端 | 原生 SCTP | SCTP over UDP | 说明 |
| --- | --- | --- | --- |
| **Linux 电脑 / 服务器** | ✅ | ✅ | 内核自带，装 `lksctp-tools` 即可 |
| OpenWrt 路由器 | ✅ | ✅ | 需 `kmod-sctp` 包 |
| **Android 手机（无 root）** | ❌ | ❌ | 内核未编译 `sctp` 模块 |
| Android（有 root） | ⚠️ | ⚠️ | 需按设备内核编译 `sctp.ko` 并加载 |
| 用户态 usrsctp | ✅ | ⚠️ | 能编译运行，UDP 桥接未打通 |

Android 无 root 设备上的实测阻碍（三道门，都关着）：

```
1. CAP_SYS_MODULE    insmod 需要它，shell 用户没有，设备无 su
2. SELinux            Enforcing 模式下连 /vendor/lib/modules 都读不到
3. GKI 签名验证       5.10+ GKI 内核拒绝未签名模块，需解锁 BL 改 boot
```

## 性能：哪些是实测，哪些是推断

| 实现 | 速度 | 来源 |
| --- | --- | --- |
| 服务器原生 SCTP | 收发 22 字节成功 | **实测**（仅功能验证，未测吞吐） |
| pion（Go 用户态 SCTP over DTLS） | 0.08–0.16 MB/s | **实测** |
| pion 全套调优后 | 0.01–0.16 MB/s | **实测**（调优无效） |
| usrsctp（C 用户态） | — | 编译成功、程序运行，但 UDP 桥接未打通，**未测到** |
| 内核 SCTP + UDP 封装 | — | **未测**（缺客户端） |

**不要引用未测的那两行。** 用户态 SCTP 的实测结果（0.1 MB/s 量级）说明：
可靠层的实现质量比协议选型更决定速度。内核实现预期好得多（有 GSO、批量 ACK、
内核级快速重传），但在有 Linux 客户端实测之前，这个判断没有数据支撑。

作为对照，同一链路上 quic-go + Brutal 实测 **2.05–2.11 MB/s**。

## 客户端配置示例（Linux）

```bash
apt install lksctp-tools

# 服务端
sctp_darn -H 0.0.0.0 -P 9899 -l -s

# 客户端
sctp_darn -H <server> -P 9899 -h 127.0.0.1 -p 9899 -s
```

注意 `sctp_darn` 的 UDP 封装需要内核 `net.sctp.udp_port` 配合；不同发行版的
`lksctp-tools` 版本对 encaps 的支持程度不一。

## 未完成项

1. **usrsctp 的 UDP 桥接**：自写的 IPv4 测试程序两端编译运行正常，但端到端连接
   超时。推测缺少应用层的 UDP 收包循环（`usrsctp_conninput` 投喂），因为
   `usrsctp_init(port)` 未必自动接管 UDP socket。
2. **内核 SCTP 的吞吐**：服务器侧配置就绪，缺 Linux 客户端，未测。
3. **SCTP 的实际隐蔽性**：UDP 封装后外观就是普通 UDP，端口固定时与 QUIC 类似；
   原生协议 132 反而更显眼（绝大多数网络没有这种流量）。

## 结论

服务器侧 SCTP 完整可用（原生 + 内核 UDP 封装），**唯一缺口是需要一个有 SCTP
栈的客户端**。在拿到那台客户端之前，这条路径保持为"已在服务端就绪、未验收"的状态，
不进入默认部署。