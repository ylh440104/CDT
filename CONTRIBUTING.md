# 贡献 CDT

用独立分支提交范围清楚的小改动。说明修改的是哪条传输路径，有没有改变默认行为或新旧版本互通，以及你实际验证了什么。不要提交本地构建产物、密钥、真实流量或未脱敏的运行记录。

在仓库根目录运行：

```sh
go vet ./...
CDT_UDP2=1 go test ./...
go test -race ./core ./cmd/client ./cmd/server
python3 -m unittest discover -s scripts -p 'test_bench*.py'
```

涉及 TCP/UDP 生命周期的改动，额外用正常回环连接验证半关闭、退出清理和重启恢复。性能改动保留测试参数、基线版本和不利结果，勿用单次回环数字推断生产表现。

首方源码请避免普通注释，优先用清楚的命名和测试表达意图。保留构建指令、解释器声明及合法授权所需的版权和许可证声明，不改写供应商代码。

CDT 自有代码按 [AGPL-3.0-only](LICENSE) 提交，其他组成部分见 [授权说明](THIRD_PARTY_NOTICES.md)。
