"""Offline tests for validation and gate failure reporting (unittest)."""
from copy import deepcopy
import unittest

from bench_compare import OFFICIAL_SHA256
from bench_gate import KINDS, check


def synthetic(kind="tcp"):
    candidate, baseline, refs = KINDS[kind]
    peers = [candidate, baseline, *refs]
    cold = {"failed": 0, "ok": 1, "p95_ms": 1}
    warm = {
        job: [{"failed": 0, "ok": streams, "latencies_ms": [2] * streams, "echo_mib_s": 90}
              for _ in range(rounds)]
        for job, streams, rounds in (("bulk", 1, 3), ("concurrent", 16, 3), ("short", 1, 10))
    }
    return {
        "config": {
            "protocols": peers, "blocks": 8, "rounds": 3, "short": 10, "workloads": list(warm),
            "cdt_profile": "throughput", "baseline_profile": "throughput",
            "rtt_ms": 0, "link_mbps": 0, "loss_pct": 0,
            "cdt_brutal": 80, "hysteria_bandwidth": 80 if kind == "quic-fixed" else None,
        },
        "executables_sha256": {
            "xray": {"xray": OFFICIAL_SHA256["xray"]}, "hysteria": {"hy": OFFICIAL_SHA256["hysteria"]},
            "cdt": {"cdt_cli": "a" * 64, "cdt_srv": "b" * 64},
            "baseline": {"cdt_cli": "c" * 64, "cdt_srv": "d" * 64},
        },
        "runs": [{"block": block, "name": p, "setup_ms": 1, "cold": deepcopy(cold),
                  "warm": deepcopy(warm), "link": None,
                  "processes": {side: {"cpu_s": 1, "peak_rss_kib": 4000}
                                for side in ("client", "server")}}
                 for block in range(8) for p in peers],
    }


class GateTests(unittest.TestCase):
    def test_available_modes(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertTrue(check(synthetic(kind), *KINDS[kind])["passed"])

    def test_missing_or_duplicate(self):
        report = synthetic()
        report["runs"][-1] = report["runs"][0]
        with self.assertRaisesRegex(ValueError, "duplicated"):
            check(report, *KINDS["tcp"])

    def test_bad_pin(self):
        report = synthetic()
        report["executables_sha256"]["xray"]["xray"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "binary hash"):
            check(report, *KINDS["tcp"])

    def test_profiles_must_match(self):
        report = synthetic()
        report["config"]["cdt_profile"] = "video"
        with self.assertRaisesRegex(ValueError, "same CDT profile"):
            check(report, *KINDS["tcp"])

    def test_fixed_rates_must_match(self):
        report = synthetic("quic-fixed")
        report["config"]["hysteria_bandwidth"] = 87
        with self.assertRaisesRegex(ValueError, "same explicit bandwidth"):
            check(report, *KINDS["quic-fixed"])

    def test_correctness_not_hidden_by_good_median(self):
        report = synthetic()
        candidate = report["runs"][0]
        r = candidate["warm"]["short"][0]
        r.update(failed=1, ok=0, latencies_ms=[], echo_mib_s=None)
        result = check(report, *KINDS["tcp"])
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["correct:cdt-h2"])
        self.assertTrue(result["checks"]["rate_vs_reference:bulk"])

    def test_pooled_threshold_does_not_hide_inconsistent_blocks(self):
        report = synthetic()
        for i, row in enumerate(r for r in report["runs"] if r["name"] == "cdt-h2"):
            if i < 3:
                for item in row["warm"]["bulk"]:
                    item["echo_mib_s"] = 20
        result = check(report, *KINDS["tcp"])
        self.assertEqual(result["values"]["bulk"]["candidate_over_best_reference"], 1)
        self.assertFalse(result["checks"]["rate_vs_reference:bulk"])

    def test_missing_cpu_is_not_a_pass(self):
        report = synthetic()
        del report["runs"][0]["processes"]["client"]["cpu_s"]
        result = check(report, *KINDS["tcp"])
        self.assertFalse(result["checks"]["cpu_vs_previous"])


if __name__ == "__main__":
    unittest.main()
