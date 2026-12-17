#!/usr/bin/env python3
"""Pinned, self-hosted loopback comparison. Requires Python 3.9+, OpenSSL and Linux."""
import argparse
import contextlib
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import random
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import uuid

from bench_loopback import HOST, NAME, Echo, EchoServer, run_mixed, run_round, unused_port
from bench_udp_link import LoopbackLink
from bench_tcp_link import LoopbackTCPLink

WORK = {"bulk": (1, 16384), "concurrent": (16, 128), "short": (1, 1)}
OFFICIAL_SHA256 = {
    "xray": "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
    "hysteria": "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115",
}

def executable_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

CDT = {"cdt-h2", "cdt-tls", "cdt-quic", "cdt-quic-fixed", "cdt-quic-cubic"}
BASELINE = {p.replace("cdt-", "baseline-") for p in CDT if p != "cdt-tls"}
QUIC = {p for p in CDT | BASELINE if "-quic" in p} | {"hysteria2"}
BINARY_ROLES = {"cdt": CDT, "baseline": BASELINE, "xray": {"vless", "trojan"},
                "hysteria": {"hysteria2"}}
PEERS = tuple(["direct", *sorted(CDT | BASELINE | QUIC | BINARY_ROLES["xray"])])


@contextlib.contextmanager
def process(cmd, logs, marker, env):
    with logs.open("wb") as fd:
        proc = subprocess.Popen(cmd, cwd=logs.parent, env=env, stdin=subprocess.DEVNULL,
                                stdout=fd, stderr=fd)
        try:
            expire = time.monotonic() + 20
            while marker not in logs.read_bytes():
                if proc.poll() is not None or time.monotonic() >= expire:
                    raise RuntimeError(f"{cmd[0].name} startup: {logs.read_text()[-1000:]}")
                time.sleep(0.003)
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def metrics(p):
    try:
        root = Path("/proc") / str(p.pid)
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        status = (root / "status").read_text().splitlines()
        return ((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
                int(next(l.split()[1] for l in status if l.startswith("VmHWM:"))))
    except (OSError, ValueError, IndexError, StopIteration):
        return None


def conf(d, name, obj):
    path = d / name
    path.touch(mode=0o600, exist_ok=False)
    path.write_text(json.dumps(obj))
    return path


def make_configs(a, mode, d, srv, peer, tcp, socks, target, cert, key, pin):
    passwd = os.urandom(32).hex()
    if mode in CDT | BASELINE:
        baseline = mode.startswith("baseline-")
        bin_dir = a.baseline if baseline else a.cdt
        profile = a.baseline_profile if baseline else a.cdt_profile
        trans = "quic" if mode in QUIC else mode.rsplit("-", 1)[1]
        sec = d / "secret"
        sec.touch(mode=0o600)
        sec.write_text(passwd)
        common = ["-secret-file", sec, "-profile", profile]
        if mode.endswith("-quic-fixed"):
            common += ["-quic-cc", "fixed", "-brutal-rate", str(a.cdt_brutal)]
        elif mode.endswith("-quic-cubic"):
            common += ["-quic-cc", "cubic"]
        s = [bin_dir / "cdt_srv", "-listen", f"{HOST}:{tcp}", "-cert", cert,
             "-key", key, "-h2", "-sni-allow", NAME, "-fallback", f"{HOST}:0"] + common
        server_marker = b"dual-face listening"
        if trans == "quic":
            s += ["-quic", f"{HOST}:{srv}"]
        elif trans == "tls":
            s = [bin_dir / "cdt_srv", "-listen", "", "-tls-listen", f"{HOST}:{srv}",
                 "-cert", cert, "-key", key] + common
            server_marker = b"owned TLS listening"
        c = [bin_dir / "cdt_cli", "-listen", f"{HOST}:{socks}", "-server", f"{HOST}:{peer}",
             "-sni", NAME, "-sni-split", "0", "-pin", pin, "-transport", trans,
             "-conns", "1", "-probe", "3600", "-dial-jitter", "0"] + common
        return s, server_marker, c, b"socks5 on"
    if mode == "hysteria2":
        s = {"listen": f"{HOST}:{srv}", "tls": {"cert": str(cert), "key": str(key)},
             "auth": {"type": "password", "password": passwd},
             "acl": {"rules": [
                 {"outbound": "direct", "match": f'cidr("{HOST}/32") && dst.port == {target}'},
                 {"outbound": "reject"},
             ]}}
        c = {"server": f"{HOST}:{peer}", "auth": passwd,
             "tls": {"sni": NAME, "ca": str(cert)}, "socks5": {"listen": f"{HOST}:{socks}"}}
        if a.hysteria_bandwidth:
            c["bandwidth"] = dict.fromkeys(("up", "down"), f"{a.hysteria_bandwidth} mbps")
        return ([a.hysteria, "server", "-c", conf(d, "srv.yaml", s)], b"server up and running",
                [a.hysteria, "client", "-c", conf(d, "cli.yaml", c)], b"SOCKS5 server listening")
    pin_tls = {"minVersion": "1.3", "serverName": NAME,
               "pinnedPeerCertSha256": pin, "fingerprint": "unsafe"}  # Xray name for native TLS
    srv_tls = {"minVersion": "1.3", "certificates": [
        {"certificateFile": str(cert), "keyFile": str(key)}]}
    identity = str(uuid.uuid4())
    vless = mode == "vless"
    user = {"id": identity} if vless else {"password": passwd}
    srv_settings = {"clients": [user], **({"decryption": "none"} if vless else {})}
    dst = {"address": HOST, "port": peer}
    cli_settings = ({"vnext": [{**dst, "users": [{**user, "encryption": "none"}]}]}
                    if vless else {"servers": [{**dst, **user}]})

    def transport(tls):
        return {"network": "raw", "security": "tls", "tlsSettings": tls}

    log = {"loglevel": "warning", "access": "none"}
    s = {"log": log,
         "inbounds": [{"listen": HOST, "port": srv, "protocol": mode,
                       "settings": srv_settings, "streamSettings": transport(srv_tls)}],
         "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
             {"action": "allow", "ip": [HOST + "/32"], "network": "tcp,udp", "port": target},
             {"action": "block", "delay": 0}]}}]}
    c = {"log": log, "inbounds": [{"listen": HOST, "port": socks, "protocol": "socks",
                                   "settings": {"auth": "noauth", "udp": True}}],
         "outbounds": [{"protocol": mode, "settings": cli_settings,
                        "streamSettings": transport(pin_tls)}]}
    return ([a.xray, "run", "-c", conf(d, "srv.json", s)], b"started",
            [a.xray, "run", "-c", conf(d, "cli.json", c)], b"started")


@contextlib.contextmanager
def fixture(a, mode, block, target):
    if mode == "direct":
        yield None, [], 0, None
        return
    with tempfile.TemporaryDirectory(prefix="cdt-lab-") as tmp:
        d = Path(tmp)
        cert, key = d / "cert.pem", d / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-keyout", key, "-out", cert, "-subj", f"/CN={NAME}",
                        "-addext", f"subjectAltName=DNS:{NAME}"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        udp = mode in QUIC
        srv = unused_port(socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        tcp, socks = (unused_port() if udp else srv), unused_port()
        while socks in (srv, tcp, target):
            socks = unused_port()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("CDT_", "HYSTERIA_", "XRAY_", "V2RAY_"))}
        env["GOMAXPROCS"] = str(a.gomaxprocs)
        # Both Hysteria processes must stay in the isolated fixture.
        # https://hysteria.network/docs/advanced/Environment-Variables/
        env["HYSTERIA_DISABLE_UPDATE_CHECK"] = "1"
        link = None
        if a.rtt_ms or a.loss_pct or a.link_mbps:
            link = (LoopbackLink(srv, a.rtt_ms, a.loss_pct, a.link_mbps, a.seed + block * 101)
                    if udp else LoopbackTCPLink(srv, a.rtt_ms, a.link_mbps))
        with link if link else contextlib.nullcontext():
            s, sm, c, cm = make_configs(a, mode, d, srv, link.port if link else srv,
                                        tcp, socks, target, cert, key, pin)
            start = time.perf_counter()
            with process(s, d / "srv.log", sm, env) as sp, process(c, d / "cli.log", cm, env) as cp:
                yield socks, [sp, cp], 1000 * (time.perf_counter() - start), link


def exercise(a, name, block, payloads):
    with EchoServer((HOST, 0), Echo) as echo:
        target = echo.server_address[1]
        with fixture(a, name, block, target) as (proxy, procs, setup, link):
            echo.size, echo.timeout, echo.close_after_echo = 1024, a.timeout, True
            thread = threading.Thread(target=echo.serve_forever, kwargs={"poll_interval": .01})
            thread.start()
            start = [metrics(p) for p in procs]
            try:
                cold = run_round(SimpleNamespace(streams=1, kib=1, timeout=a.timeout),
                                 proxy, target, payloads["short"])
                warm = {}
                for job in a.workloads:
                    if job == "mixed":
                        warm[job] = [run_mixed(a, proxy, echo, payloads["bulk"][0],
                                               payloads["short"][0]) for _ in range(a.rounds)]
                        continue
                    streams, kib = WORK[job]
                    echo.size = kib * 1024
                    spec = SimpleNamespace(streams=streams, kib=kib, timeout=a.timeout)
                    warm[job] = [run_round(spec, proxy, target, payloads[job])
                                 for _ in range(a.short if job == "short" else a.rounds)]
            finally:
                echo.shutdown()
                thread.join()
            stats = {}
            for who, before, after in zip(("server", "client"), start, [metrics(p) for p in procs]):
                if before and after:
                    stats[who] = {"cpu_s": round(after[0] - before[0], 4), "peak_rss_kib": after[1]}
            return {"name": name, "block": block, "setup_ms": round(setup, 3),
                    "cold": cold, "warm": warm, "processes": stats, "link": (link.snapshot() if isinstance(link, LoopbackTCPLink)
                                                  else link.stats if link else None)}


def summary(raw, peers):
    def median(values):
        return statistics.median(values) if values else None

    results = {}
    for name in peers:
        group = [r for r in raw if r["name"] == name]
        cold = [r["cold"]["p95_ms"] for r in group if r["cold"]["ok"]]
        row = {"setup_ms": median([r["setup_ms"] for r in group]), "first_ms": median(cold),
               "cold_failed": len(group) - len(cold)}
        for job in group[0]["warm"]:
            rounds = [round_ for r in group for round_ in r["warm"][job]]
            rates = [r["echo_mib_s"] for r in rounds if r["echo_mib_s"] is not None]
            delays = sorted(ms for r in rounds for ms in r["latencies_ms"])
            row[job] = {"ok": sum(r["ok"] for r in rounds), "failed": sum(r["failed"] for r in rounds),
                        "echo_mib_s": median(rates),
                        "p95_ms": delays[math.ceil(.95 * len(delays)) - 1] if delays else None}
            if job == "mixed":
                overlap = sorted(ms for r in rounds for ms in r["overlap_latencies_ms"])
                row[job].update({
                    "short_trials": sum(r["short_trials"] for r in rounds),
                    "overlap_count": len(overlap),
                    "overlap_short_p95_ms": overlap[math.ceil(.95 * len(overlap)) - 1] if overlap else None,
                    "bulk_echo_mib_s": median([r["bulk_echo_mib_s"] for r in rounds
                                               if r["bulk_echo_mib_s"] is not None]),
                })
        for tag in ("server", "client"):
            samples = [r["processes"][tag] for r in group if tag in r["processes"]]
            if samples:
                row[tag] = {k: median([s[k] for s in samples]) for k in samples[0]}
        results[name] = row
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cdt", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--xray", type=Path)
    p.add_argument("--hysteria", type=Path)
    p.add_argument("--protocols", nargs="+", choices=PEERS, required=True)
    p.add_argument("--workloads", nargs="+", choices=[*WORK, "mixed"], default=list(WORK))
    p.add_argument("--blocks", type=int, default=3)
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--short", type=int, default=30)
    p.add_argument("--timeout", type=float, default=12)
    p.add_argument("--seed", type=int, default=15792)
    p.add_argument("--gomaxprocs", type=int, default=4)
    p.add_argument("--cdt-profile", default="throughput")
    p.add_argument("--baseline-profile", default="bulk")
    p.add_argument("--cdt-brutal", type=float, default=80, help="Mbps only for cdt-quic-fixed")
    p.add_argument("--bulk-kib", type=int, default=16384)
    p.add_argument("--hysteria-bandwidth", type=int)
    p.add_argument("--rtt-ms", type=float, default=0)
    p.add_argument("--loss-pct", type=float, default=0)
    p.add_argument("--link-mbps", type=float, default=0)
    p.add_argument("--checkpoint", type=Path, help="write one JSONL record after each peer; must not exist")
    p.add_argument("--manifest", type=Path, help="write configuration and executable hashes before the first peer")
    p.add_argument("--require-official-pins", action="store_true",
                   help="reject reference executables other than the documented Linux amd64 binaries")
    p.add_argument("--mixed-short", type=int, default=16, help="1 KiB requests during each mixed round")
    p.add_argument("--mixed-parallel", type=int, default=1, help="maximum simultaneous short requests per mixed round")
    p.add_argument("--min-mixed-overlap", type=float, default=0,
                   help="required per-peer fraction of short requests that complete during bulk; 0 means report only")
    a = p.parse_args()
    if not (1 <= a.blocks <= 30 and 1 <= a.rounds <= 50 and 1 <= a.short <= 200 and
            0 < a.timeout <= 120 and 1 <= a.gomaxprocs <= 32 and
            1 <= a.bulk_kib <= 65536 and 0 < a.cdt_brutal <= 100000 and
            1 <= a.mixed_short <= 200 and 1 <= a.mixed_parallel <= min(32, a.mixed_short) and
            0 <= a.min_mixed_overlap <= 1 and
            (a.hysteria_bandwidth is None or 1 <= a.hysteria_bandwidth <= 100000) and
            0 <= a.rtt_ms <= 500 and 0 <= a.loss_pct <= 10 and 0 <= a.link_mbps <= 1000):
        p.error("invalid test bounds")
    if a.rtt_ms or a.loss_pct or a.link_mbps:
        peers = set(a.protocols)
        if "direct" in peers or (peers & QUIC and peers - QUIC):
            p.error("the simulated link requires either all TCP or all QUIC tunnel peers")
        if a.loss_pct and not peers <= QUIC:
            p.error("--loss-pct is supported only by the UDP packet model, not by the TCP delay/rate relay")
    for key, group in BINARY_ROLES.items():
        if set(a.protocols) & group and getattr(a, key) is None:
            p.error(f"--{key} is required by this protocol list")
        if getattr(a, key) is not None:
            setattr(a, key, getattr(a, key).resolve())
    if len(set(a.protocols)) != len(a.protocols) or len(set(a.workloads)) != len(a.workloads):
        p.error("duplicate protocol or workload")
    if a.min_mixed_overlap and "mixed" not in a.workloads:
        p.error("--min-mixed-overlap requires the mixed workload")
    if "mixed" in a.workloads and a.bulk_kib < 8:
        p.error("mixed workload requires --bulk-kib >= 8")
    if a.manifest and a.checkpoint and a.manifest.resolve() == a.checkpoint.resolve():
        p.error("--manifest and --checkpoint must be distinct")
    executables = {}
    for key in ("cdt", "baseline", "xray", "hysteria"):
        path = getattr(a, key)
        if path is None:
            continue
        bins = [path / name for name in ("cdt_cli", "cdt_srv")] if key in ("cdt", "baseline") else [path]
        try:
            executables[key] = {str(binary): executable_sha256(binary) for binary in bins}
        except OSError as err:
            p.error(str(err))
        if a.require_official_pins and key in OFFICIAL_SHA256:
            if executables[key][str(path)] != OFFICIAL_SHA256[key]:
                p.error(f"{key} executable SHA-256 differs from the documented pinned Linux amd64 asset")
    manifest = {"config": vars(a), "executables_sha256": executables,
                "runtime": {"system": platform.system(), "release": platform.release(),
                            "machine": platform.machine(), "python": platform.python_version(),
                            "available_cpus": len(os.sched_getaffinity(0))}}
    if a.manifest:
        with a.manifest.open("x") as file:
            json.dump(manifest, file, indent=2, default=str, allow_nan=False)
            file.write("\n")
    WORK["bulk"] = (1, a.bulk_kib)
    gen = random.Random(a.seed)
    payloads = {job: [gen.randbytes(kib * 1024) for _ in range(streams)]
                for job, (streams, kib) in WORK.items() if job in a.workloads or job == "short" or (job == "bulk" and "mixed" in a.workloads)}
    raw = []
    with a.checkpoint.open("x") if a.checkpoint else contextlib.nullcontext() as file:
        for block in range(a.blocks):
            order = a.protocols.copy()
            gen.shuffle(order)
            for protocol in order:
                row = exercise(a, protocol, block, payloads)
                raw.append(row)
                if file:
                    file.write(json.dumps(row) + "\n")
                    file.flush()
                    os.fsync(file.fileno())
                print(json.dumps({"block": block, **summary([row], [protocol])}), file=sys.stderr, flush=True)
    report = summary(raw, a.protocols)
    def failed(row):
        mixed = row.get("mixed")
        if mixed:
            mixed["overlap_fraction"] = mixed["overlap_count"] / mixed["short_trials"]
            mixed["overlap_gate_failed"] = mixed["overlap_fraction"] < a.min_mixed_overlap
        return (row["cold_failed"] or any(row[j]["failed"] for j in a.workloads)
                or (mixed and mixed["overlap_gate_failed"]))
    failure = any(list(map(failed, report.values())))  # annotate each row, even if one fails
    print(json.dumps({**manifest, "summary": report, "runs": raw},
                     indent=2, default=str, allow_nan=False))
    return int(failure)


if __name__ == "__main__":
    raise SystemExit(main())
