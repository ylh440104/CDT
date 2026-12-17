package cdt

// BuiltinSNISeed lists large sites that mainland users reach constantly, so a
// connection carrying one of these names is not unusual by itself. They are
// candidates only: every entry still has to resolve, present a valid
// certificate and negotiate the requested ALPN before it can be selected.
//
// Borrowed names never match this server's address. Prefer a domain that
// actually resolves to the server (see DiscoverLocalSNI); these are the
// fallback for deployments that cannot provide one.
var BuiltinSNISeed = MergeSNI([]string{
	"www.qq.com", "www.tencent.com", "mp.weixin.qq.com", "game.qq.com",
	"www.wechat.com", "www.qqmail.com", "www.tencentmusic.com", "y.qq.com",
	"www.taobao.com", "www.tmall.com", "www.alipay.com", "www.alibaba.com",
	"www.aliyun.com", "www.1688.com", "www.fliggy.com", "www.dingtalk.com",
	"www.goofish.com", "www.youku.com", "www.amap.com", "www.aliExpress.com",
	"www.jd.com", "www.jdpay.com", "www.jingdong.com", "www.jdcloud.com",
	"www.pinduoduo.com", "www.yangkeduo.com", "www.duoduo.com",
	"www.douyin.com", "www.toutiao.com", "www.ixigua.com", "www.feishu.cn",
	"www.bytedance.com", "www.jianying.com", "www.fanqie.com",
	"www.kuaishou.com", "www.kuaishouzt.com", "www.zhipin.com",
	"weibo.com", "www.sina.com.cn", "www.sina.com", "www.sina.cn",
	"www.baidu.com", "tieba.baidu.com", "www.iqiyi.com", "www.baidupan.com",
	"www.163.com", "www.126.com", "www.netease.com", "game.163.com",
	"www.bilibili.com", "www.hdslb.com", "www.biliintl.com",
	"www.douyu.com", "www.huya.com", "www.zhihu.com", "www.douban.com",
	"www.meituan.com", "www.dianping.com", "www.maoyan.com",
	"www.xiaohongshu.com", "www.xhscdn.com", "www.ctrip.com", "www.qunar.com",
	"www.58.com", "www.lianjia.com", "www.anjuke.com", "www.ke.com",
	"www.sohu.com", "www.ifeng.com", "www.mgtv.com", "www.migu.cn",
	"www.cctv.com", "www.chinadaily.com.cn", "www.thepaper.cn",
	"www.ximalaya.com", "www.qingting.fm", "www.lrts.me",
	"www.csdn.net", "www.cnblogs.com", "www.oschina.net", "www.gitee.com",
	"www.jianshu.com", "www.segmentfault.com", "www.nowcoder.com",
	"www.autohome.com.cn", "www.pcauto.com.cn", "www.17173.com",
	"www.gamersky.com", "www.3dmgame.com", "www.duowan.com",
	"www.didiglobal.com", "www.hellobike.com", "www.xiangdao.com",
	"www.12306.cn", "www.dhl.com.cn", "www.icbc.com.cn", "www.ccb.com",
})

// BuiltinSNIWorld is kept separate and is not enabled by default: a mainland
// client reaching one of these names at a small hosting address is a stronger
// signal than a local-language site, not a weaker one.
var BuiltinSNIWorld = []string{
	"www.google.com", "www.youtube.com", "www.cloudflare.com", "www.apple.com",
	"www.microsoft.com", "www.amazon.com", "www.wikipedia.org", "www.github.com",
	"www.netflix.com", "www.instagram.com", "www.twitter.com", "www.reddit.com",
}
