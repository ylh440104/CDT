package cdt

import (
	"encoding/base32"
	"fmt"
	"math/rand/v2"
	"strconv"
)

func deriveBytes(secret []byte, kind string) []byte {
	return hmacSHA256(secret, []byte("cdt-gen-v1:"+kind))
}

func pick(r *rand.Rand, list []string) string {
	return list[r.IntN(len(list))]
}

var camoNames = []string{
	"栖湖数据", "云枢科技", "南山网关", "青禾云", "知微数据", "临安网络",
	"木桉科技", "长川信息", "望江云服", "简栅网络", "白鹭数据", "川行云",
}

var camoTags = []string{
	"边缘节点状态与同步服务",
	"内容分发与接口网关",
	"日志汇聚与指标采集",
	"跨区域数据同步节点",
	"流媒体边缘缓存服务",
}

var camoStack = []string{
	"nginx · OpenResty · Redis",
	"nginx · Lua · PostgreSQL",
	"nginx · Go · etcd",
	"nginx · Node · MySQL",
}

var camoFooter = []string{
	"运维值班：工作日 09:00 - 21:00",
	"技术支持：support@example.net",
	"服务状态以监控面板为准",
	"节点维护请关注公告",
}

func DeriveAPIBase(secret []byte) string {
	m := deriveBytes(secret, "api")
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m)
	return "/" + stringLower(enc[:4])
}

func stringLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func DeriveCamoPage(secret []byte) string {
	m := deriveBytes(secret, "page")
	seed1 := uint64(m[0])<<56 | uint64(m[1])<<48 | uint64(m[2])<<40 | uint64(m[3])<<32 |
		uint64(m[4])<<24 | uint64(m[5])<<16 | uint64(m[6])<<8 | uint64(m[7])
	seed2 := uint64(m[8])<<56 | uint64(m[9])<<48 | uint64(m[10])<<40 | uint64(m[11])<<32 |
		uint64(m[12])<<24 | uint64(m[13])<<16 | uint64(m[14])<<8 | uint64(m[15])
	r := rand.New(rand.NewPCG(seed1, seed2))
	name := pick(r, camoNames)
	tag := pick(r, camoTags)
	stack := pick(r, camoStack)
	footer := pick(r, camoFooter)
	year := 2019 + r.IntN(7)
	base := DeriveAPIBase(secret)
	keep := 15 + r.IntN(60)
	return fmt.Sprintf(pageTpl, name, name, tag, base, base, base, base, base, base, stack, year, strconv.Itoa(keep), name, footer)
}

const pageTpl = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>body{font:14px/1.7 -apple-system,"Segoe UI",Roboto,sans-serif;color:#24292f;margin:0;background:#fff}main{max-width:760px;margin:0 auto;padding:48px 24px}h1{font-size:21px;border-bottom:1px solid #e5e7eb;padding-bottom:10px}h2{font-size:15px;margin-top:30px;color:#57606a}ul{list-style:none;padding:0}li{padding:6px 0;border-bottom:1px dashed #eee}a{color:#0969da;text-decoration:none}a:hover{text-decoration:underline}code{background:#f6f8fa;padding:1px 4px;border-radius:3px}footer{margin-top:44px;color:#8b949e;font-size:12px}</style>
</head>
<body><main>
<h1>%s</h1>
<p>%s</p>
<h2>接口</h2>
<ul>
<li><a href="%s/status">%s/status</a> — 服务健康状态</li>
<li><a href="%s/nodes">%s/nodes</a> — 节点列表（需授权）</li>
<li><a href="%s/metrics">%s/metrics</a> — 监控指标（需授权）</li>
</ul>
<h2>说明</h2>
<ul>
<li>技术栈：<code>%s</code></li>
<li>日志保留 <code>%d</code> 天，归档保留 30 天。</li>
<li>接口采用 Bearer 鉴权，未授权请求返回 401。</li>
<li>同步窗口 <code>%s</code> 小时，维护公告见首页。</li>
</ul>
<footer>%s · %s</footer>
</main></body></html>
`
