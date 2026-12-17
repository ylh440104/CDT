// SPDX-License-Identifier: GPL-2.0
/*
 * brutal: a fixed-rate TCP congestion control.
 *
 * Ordinary controllers treat every loss as a sign of congestion and halve the
 * window, which collapses throughput on a lossy international link even when
 * there is plenty of capacity. brutal keeps the window pinned near
 * rate * rtt * gain and never backs off on loss; recovery is left to TCP
 * retransmission. This is the same idea as the Brutal controller used by
 * QUIC-based tools, applied to TCP.
 *
 * Parameters:
 *   rate_mbps  target rate in Mbit/s (default 200)
 *   gain_pct   window overshoot percentage over BDP (default 150)
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <net/tcp.h>

static unsigned int rate_mbps __read_mostly = 200;
module_param(rate_mbps, uint, 0644);
MODULE_PARM_DESC(rate_mbps, "target sending rate in Mbit/s");

static unsigned int gain_pct __read_mostly = 150;
module_param(gain_pct, uint, 0644);
MODULE_PARM_DESC(gain_pct, "cwnd as a percentage of BDP");

/*
 * brutal_target_segs returns the congestion window to aim for, in segments.
 * Both the rate and the RTT change over the life of a connection, so this is
 * recomputed on every ACK.
 */
static u32 brutal_target_segs(const struct tcp_sock *tp)
{
	u64 rate_bps;      /* bytes per second */
	u64 bdp;           /* bytes in flight */
	u64 win;
	u32 srtt_us;
	u32 mss;

	/* Mbit/s -> bytes/s */
	rate_bps = (u64)rate_mbps * 1000ULL * 1000ULL / 8ULL;

	/* Floor the RTT: a pathologically small sample would shrink the window
	 * to a handful of segments and defeat the purpose.
	 */
	srtt_us = tp->srtt_us;
	if (srtt_us < 20000)
		srtt_us = 20000;
	if (srtt_us > 2000000)
		srtt_us = 2000000;

	bdp = rate_bps * (u64)srtt_us / 1000000ULL;
	win = bdp * (u64)gain_pct / 100ULL;

	mss = tp->mss_cache ? tp->mss_cache : 1460;
	win = win / mss;
	if (win < 16)
		win = 16;
	if (win > 0x7fffffffU / 2)
		win = 0x7fffffffU / 2;
	return (u32)win;
}

static void brutal_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);

	tcp_snd_cwnd_set(tp, brutal_target_segs(tp));
	tp->snd_ssthresh = TCP_INFINITE_SSTHRESH;
}

/*
 * brutal_ssthresh is the whole point: report the current window instead of
 * halving it, so a loss event does not shrink cwnd.
 */
static u32 brutal_ssthresh(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);

	return max(tcp_snd_cwnd(tp), 2U);
}

static void brutal_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 target = brutal_target_segs(tp);
	u32 cwnd = tcp_snd_cwnd(tp);

	if (cwnd < target) {
		/* Grow quickly towards the target rate, then hold. */
		cwnd += acked;
		if (cwnd > target)
			cwnd = target;
		tcp_snd_cwnd_set(tp, cwnd);
	} else if (cwnd > target * 2) {
		/* The path shrank or the RTT dropped; ease back down. */
		tcp_snd_cwnd_set(tp, target);
	}
}

static u32 brutal_undo_cwnd(struct sock *sk)
{
	return tcp_snd_cwnd(tcp_sk(sk));
}

static struct tcp_congestion_ops brutal_ops __read_mostly = {
	.init = brutal_init,
	.ssthresh = brutal_ssthresh,
	.undo_cwnd = brutal_undo_cwnd,
	.cong_avoid = brutal_cong_avoid,
	.owner = THIS_MODULE,
	.name = "brutal",
};

static int __init brutal_register(void)
{
	BUILD_BUG_ON(sizeof(brutal_ops.name) < 8);
	pr_info("brutal: registering, rate=%u Mbit/s gain=%u%%\n",
		rate_mbps, gain_pct);
	return tcp_register_congestion_control(&brutal_ops);
}

static void __exit brutal_unregister(void)
{
	tcp_unregister_congestion_control(&brutal_ops);
	pr_info("brutal: unregistered\n");
}

module_init(brutal_register);
module_exit(brutal_unregister);

MODULE_AUTHOR("CDT");
MODULE_DESCRIPTION("Fixed-rate TCP congestion control that ignores loss");
MODULE_LICENSE("GPL");
MODULE_VERSION("1.0");