#!/usr/bin/env python3
"""Assess one completed 8+ block transport comparison; no network access."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics

from bench_compare import OFFICIAL_SHA256, summary


KINDS = {
    "tcp": ("cdt-h2", "baseline-h2", ("vless", "trojan")),
    "tcp-tls": ("cdt-tls", "baseline-h2", ("vless", "trojan")),
    "quic": ("cdt-quic", "baseline-quic", ("hysteria2",)),
    "quic-fixed": ("cdt-quic-fixed", "baseline-quic-fixed", ("hysteria2",)),
    "quic-cubic": ("cdt-quic-cubic", "baseline-quic-cubic", ("hysteria2",)),
}


def finite(value, default=None):
    return value if isinstance(value, (float, int)) and math.isfinite(value) else default


def peak(rows, side):
    values = [r["processes"].get(side, {}).get("peak_rss_kib") for r in rows]
    return max(values) if all(finite(x) is not None for x in values) else None


def cpu(rows):
    values = [[r["processes"].get(side, {}).get("cpu_s") for side in ("server", "client")]
              for r in rows]
    return statistics.median(sum(v) for v in values) if all(
        finite(x) is not None for v in values for x in v) else None


def ratio(candidate, ref):
    return candidate / ref if finite(candidate) is not None and finite(ref, 0) > 0 else None


def check(report, candidate, baseline, refs):
    a = report["config"]
    raw = report["runs"]
    peers = [candidate, baseline, *refs]
    n = a["blocks"]
    if not isinstance(n, int) or not 8 <= n <= 30:
        raise ValueError("need at least 8 complete blocks")
    if set(a["protocols"]) != set(peers):
        raise ValueError("manifest protocol set does not match gate")
    if a.get("cdt_profile") != a.get("baseline_profile"):
        raise ValueError("baseline and candidate must use the same CDT profile")
    if a["rounds"] < 3 or a["short"] < 10:
        raise ValueError("need at least 3 bulk/concurrent rounds and 10 standalone shorts per block")
    if Counter((r["block"], r["name"]) for r in raw) != Counter(
            (i, mode) for i in range(n) for mode in peers):
        raise ValueError("missing, extra or duplicated raw rows")
    required = {"bulk", "concurrent", "short"}
    if not required <= set(a["workloads"]):
        raise ValueError("bulk, concurrent and short workloads are required")
    if set(refs) == {"hysteria2"}:
        fixed = candidate.endswith("-fixed")
        if fixed and (not a["hysteria_bandwidth"] or a["cdt_brutal"] != a["hysteria_bandwidth"]):
            raise ValueError("fixed-rate comparison requires the same explicit bandwidth on both sides")
        if not fixed and a["hysteria_bandwidth"]:
            raise ValueError("declare the fixed-rate comparison separately from adaptive-controller comparisons")
    for role, used in (("xray", "vless" in refs), ("hysteria", "hysteria2" in refs)):
        if used and set(report["executables_sha256"].get(role, {}).values()) != {OFFICIAL_SHA256[role]}:
            raise ValueError(f"{role} binary hash is not the documented official Linux amd64 pin")
    for role in ("cdt", "baseline"):
        if len(report["executables_sha256"].get(role, {})) != 2:
            raise ValueError(f"missing {role} client/server build hashes")
    impaired = any(a[k] for k in ("rtt_ms", "loss_pct", "link_mbps"))
    expected_rounds = {job: a["short"] if job == "short" else a["rounds"] for job in a["workloads"]}
    expected_count = {"bulk": 1, "concurrent": 16, "short": 1, "mixed": a.get("mixed_short", 0) + 1}
    for row in raw:
        if set(row["warm"]) != set(expected_rounds):
            raise ValueError("run workloads differ from manifest")
        for job, rounds in row["warm"].items():
            if len(rounds) != expected_rounds[job] or any(
                    r["ok"] + r["failed"] != expected_count[job] for r in rounds):
                raise ValueError("invalid/incomplete round counts")
        if bool(row["link"]) != impaired or row["cold"]["ok"] + row["cold"]["failed"] != 1:
            raise ValueError("link configuration or cold sample does not match the manifest")
    stats = summary(raw, peers)
    checks = {}
    for p in peers:
        checks[f"correct:{p}"] = not (stats[p]["cold_failed"] or any(
            stats[p][job]["failed"] for job in expected_rounds))
    floor = 10 if impaired else .25
    values = {}
    for job in ("bulk", "concurrent"):
        pick = "echo_mib_s"
        c, b = stats[candidate][job][pick], stats[baseline][job][pick]
        r = max(finite(stats[p][job][pick], 0) for p in refs)
        per_block = []
        for i in range(n):
            rows = [row for row in raw if row["block"] == i]
            s = summary(rows, peers)
            per_block.append(ratio(s[candidate][job][pick],
                                   max(finite(s[p][job][pick], 0) for p in refs)))
        against_baseline, against_reference = ratio(c, b), ratio(c, r)
        checks[f"rate_vs_previous:{job}"] = finite(against_baseline, 0) >= .95
        checks[f"rate_vs_reference:{job}"] = (
            finite(against_reference, 0) >= .90 and
            sum(finite(x, 0) >= .90 for x in per_block) >= math.ceil(.75 * n))
        values[job] = {"candidate_over_baseline": against_baseline,
                       "candidate_over_best_reference": against_reference, "per_block": per_block}
    jobs = [("concurrent", "p95_ms"), ("short", "p95_ms")]
    if "mixed" in a["workloads"]:
        jobs.append(("mixed", "overlap_short_p95_ms"))
        fractions = {p: stats[p]["mixed"]["overlap_count"] / stats[p]["mixed"]["short_trials"] for p in peers}
        checks["mixed_overlap_at_least_75pct_per_peer"] = min(fractions.values()) >= .75
        values["mixed_overlap"] = fractions
    for job, key in jobs:
        c, b = stats[candidate][job][key], stats[baseline][job][key]
        r = min(finite(stats[p][job][key], math.inf) for p in refs)
        checks[f"p95_vs_previous:{job}"] = (
            finite(c) is not None and finite(b) is not None and c <= b + max(.05 * b, floor))
        checks[f"p95_vs_reference:{job}"] = (
            finite(c) is not None and finite(r) is not None and c <= r + max(.20 * r, floor))
        values[f"p95_ms:{job}"] = {"candidate": c, "baseline": b, "reference": finite(r)}
    c_rows = [r for r in raw if r["name"] == candidate]
    b_rows = [r for r in raw if r["name"] == baseline]
    cpu_ratio = ratio(cpu(c_rows), cpu(b_rows))
    checks["cpu_vs_previous"] = finite(cpu_ratio, math.inf) <= 1.05
    values["cpu_vs_previous"] = cpu_ratio
    for k in ("client", "server"):
        c, b = peak(c_rows, k), peak(b_rows, k)
        delta = c - b if None not in (c, b) else None
        checks[f"rss_vs_previous:{k}"] = finite(delta, math.inf) <= 5120
        values[f"rss_delta_kib:{k}"] = delta
    return {"passed": all(checks.values()), "checks": checks, "values": values, "config": a}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kind", choices=KINDS, required=True)
    p.add_argument("report", type=Path)
    a = p.parse_args()
    try:
        result = check(json.loads(a.report.read_text()), *KINDS[a.kind])
    except (OSError, KeyError, TypeError, ValueError, ZeroDivisionError) as err:
        p.error(str(err))
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
