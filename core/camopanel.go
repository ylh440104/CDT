package cdt

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// IP-encoded hostnames such as 5-180-98-79.sslip.io or 1-2-3-4.nip.io read as
// temporary addresses, never as a company homepage. Serving a corporate site on
// such a name is itself a mismatch, so those hosts get a plain service panel
// instead.

var ipDomainSuffixes = []string{".sslip.io", ".nip.io", ".xip.io", ".traefik.me"}

func isIPEncodedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	for _, s := range ipDomainSuffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

var panelKinds = []string{
	"节点状态",
	"边缘探针",
	"回源检查",
	"链路探测",
}

var panelNotes = []string{
	"本页仅供运维排查使用",
	"数据每 60 秒刷新一次",
	"仅内网与授权地址可访问",
	"异常请附时间戳反馈",
}

// DerivePanelPage builds the technical page used for IP-encoded hostnames.
func DerivePanelPage(secret []byte) string {
	m := deriveBytes(secret, "panel")
	seed1 := uint64(m[16])<<56 | uint64(m[17])<<48 | uint64(m[18])<<40 | uint64(m[19])<<32 |
		uint64(m[20])<<24 | uint64(m[21])<<16 | uint64(m[22])<<8 | uint64(m[23])
	seed2 := uint64(m[24])<<56 | uint64(m[25])<<48 | uint64(m[26])<<40 | uint64(m[27])<<32 |
		uint64(m[28])<<24 | uint64(m[29])<<16 | uint64(m[30])<<8 | uint64(m[31])
	r := rand.New(rand.NewPCG(seed1, seed2))
	kind := pick(r, panelKinds)
	note := pick(r, panelNotes)
	ver := fmt.Sprintf("v%d.%d.%d", 1+r.IntN(3), r.IntN(20), r.IntN(9))
	base := DeriveAPIBase(secret)
	statusURL := base + "/status"
	nodesURL := base + "/nodes"
	metricsURL := base + "/metrics"
	return fmt.Sprintf(panelTpl,
		kind, kind, base,
		statusURL, statusURL,
		nodesURL, nodesURL,
		metricsURL, metricsURL,
		ver, note, kind, note)
}

const panelTpl = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
body{font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#c9d1d9;background:#0d1117;margin:0}
main{max-width:720px;margin:0 auto;padding:40px 20px}
h1{font-size:16px;font-weight:600;margin:0 0 4px}
.sub{color:#8b949e;margin:0 0 26px}
table{border-collapse:collapse;width:100%%;margin:0 0 22px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #21262d;font-weight:400}
th{color:#8b949e}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
.ok{color:#3fb950}
footer{color:#6e7681;margin-top:26px;border-top:1px solid #21262d;padding-top:12px}
</style>
</head>
<body><main>
<h1>%s</h1>
<p class="sub">edge probe · %s</p>
<table>
<tr><th>endpoint</th><th>method</th><th>auth</th></tr>
<tr><td><a href="%s">%s</a></td><td>GET</td><td>none</td></tr>
<tr><td><a href="%s">%s</a></td><td>GET</td><td>bearer</td></tr>
<tr><td><a href="%s">%s</a></td><td>GET</td><td>bearer</td></tr>
</table>
<ul>
<li>build <code>%s</code></li>
<li>status <span class="ok">operational</span></li>
<li>%s</li>
</ul>
<footer>%s — %s</footer>
</main></body></html>
`
