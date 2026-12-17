#!/usr/bin/env python3
"""End-to-end SOCKS5 echo benchmark. All listeners and destinations are loopback."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import ssl
import statistics
import struct
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
NAME = "cdt-loopback.invalid"


def receive(sock, size):
    data = bytearray(size)
    receive_into(sock, memoryview(data))
    return data


def receive_into(sock, view):
    while view:
        n = sock.recv_into(view)
        if not n:
            raise EOFError("incomplete reply")
        view = view[n:]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(self.server.timeout)
        try:
            mixed = getattr(self.server, "mixed", None)
            if mixed is None:
                self.request.sendall(receive(self.request, self.server.size))
            else:
                bulk_size, arrived = mixed
                size = struct.unpack("!I", receive(self.request, 4))[0]
                if size not in (1024, bulk_size):
                    return
                if size == bulk_size:
                    payload = bytearray(size)
                    view = memoryview(payload)
                    receive_into(self.request, view[:4096])
                    arrived.set()
                    receive_into(self.request, view[4096:])
                else:
                    payload = receive(self.request, size)
                self.request.sendall(payload)
            if not self.server.close_after_echo:
                self.request.recv(1)  # optional: keep the reply stream open
        except (OSError, EOFError):
            pass  # the driver counts and reports the corresponding request error


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128


def unused_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def service(cmd, log, marker):
    with log.open("wb") as out:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        try:
            until = time.monotonic() + 5
            while marker not in log.read_bytes():
                if proc.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError(f"{cmd[0]} failed to start: {log.read_text()[-500:]}")
                time.sleep(0.02)
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@contextlib.contextmanager
def local_socks(args):
    if args.transport in ("direct", "socks"):
        yield args.socks_port
        return
    with tempfile.TemporaryDirectory(prefix="cdt-loop-") as d:
        tmp = Path(d)
        cert, key, secret = tmp / "cert.pem", tmp / "key.pem", tmp / "secret"
        secret.write_text(os.urandom(32).hex())
        secret.chmod(0o600)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-keyout", key, "-out", cert, "-subj", f"/CN={NAME}",
                        "-addext", f"subjectAltName=DNS:{NAME}"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        tcp = f"{HOST}:{unused_port()}"
        addr = tcp
        common = ["-secret-file", secret, "-profile", args.profile]
        server = [args.bin_dir / "cdt_srv", "-listen", tcp, "-cert", cert, "-key", key,
                  "-h2", "-sni-allow", NAME, "-fallback", f"{HOST}:0"] + common
        if args.transport == "quic":
            addr = f"{HOST}:{unused_port(socket.SOCK_DGRAM)}"
            server.extend(["-quic", addr])
        with service(server, tmp / "srv.log", b"dual-face listening"):
            if args.idle_seconds:
                time.sleep(args.idle_seconds)
            port = unused_port()
            client = [args.bin_dir / "cdt_cli", "-listen", f"{HOST}:{port}", "-server", addr,
                      "-sni", NAME, "-pin", pin, "-transport", args.transport, "-conns", "1",
                      "-probe", "3600", "-dial-jitter", "0", "-multipath", str(args.paths)] + common
            with service(client, tmp / "cli.log", b"socks5 on"):
                yield port


def negotiate(sock, port):
    sock.sendall(b"\x05\x01\x00")
    if receive(sock, 2) != b"\x05\x00":
        raise OSError("SOCKS method rejected")
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", port))
    version, reply, _, kind = receive(sock, 4)
    if version != 5 or reply:
        raise OSError(f"SOCKS CONNECT failed: {reply}")
    length = receive(sock, 1)[0] if kind == 3 else {1: 4, 4: 16}[kind]
    receive(sock, length + 2)


def run_round(args, proxy, target, payloads):
    gate = threading.Barrier(args.streams + 1, timeout=args.timeout)

    def transfer(payload):
        gate.wait()
        start = time.perf_counter()
        try:
            with socket.create_connection((HOST, proxy or target), timeout=args.timeout) as sock:
                if proxy:
                    negotiate(sock, target)
                sock.sendall(payload)
                if receive(sock, len(payload)) != payload:
                    raise ValueError("payload mismatch")
                return 1000 * (time.perf_counter() - start), None
        except (OSError, EOFError, ValueError, KeyError) as exc:
            return None, f"{type(exc).__name__}: {exc}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.streams) as pool:
        tasks = [pool.submit(transfer, p) for p in payloads]
        start = time.perf_counter()
        gate.wait()
        results = [task.result() for task in tasks]
        duration = time.perf_counter() - start
    latencies = sorted(ms for ms, err in results if not err)
    errors = [err for ms, err in results if err]
    return {
        "ok": len(latencies), "failed": len(errors), "errors": sorted(set(errors)),
        "seconds": round(duration, 6),
        "latencies_ms": [round(ms, 3) for ms in latencies],
        "p95_ms": round(latencies[math.ceil(0.95 * len(latencies)) - 1], 3) if latencies else None,
        "echo_mib_s": round(2 * len(latencies) * args.kib / 1024 / duration, 3) if not errors else None,
    }


def run_mixed(args, proxy, server, bulk, short):
    """Measure short completions that fit within a confirmed bulk transfer."""
    target = server.server_address[1]
    arrived = threading.Event()
    server.mixed = len(bulk), arrived

    def transfer(payload):
        start = time.perf_counter()
        try:
            with socket.create_connection((HOST, proxy or target), timeout=args.timeout) as sock:
                if proxy:
                    negotiate(sock, target)
                sock.sendall(struct.pack("!I", len(payload)) + payload[:4096])
                if len(payload) > 4096:
                    sock.sendall(memoryview(payload)[4096:])
                if receive(sock, len(payload)) != payload:
                    raise ValueError("payload mismatch")
                return start, time.perf_counter(), None
        except (OSError, EOFError, ValueError, KeyError) as exc:
            return start, time.perf_counter(), f"{type(exc).__name__}: {exc}"

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            big = pool.submit(transfer, bulk)
            until = time.monotonic() + args.timeout
            while not (arrived.wait(.01) or big.done() or time.monotonic() >= until):
                pass
            if args.mixed_parallel == 1:
                small = [transfer(short) for _ in range(args.mixed_short)]
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=args.mixed_parallel) as short_pool:
                    small = list(short_pool.map(transfer, [short] * args.mixed_short))
            bulk_start, bulk_end, bulk_err = big.result()
    finally:
        server.mixed = None
    errors = [err for _, _, err in small if err]
    if bulk_err:
        errors.append(bulk_err)
    latencies = [round(1e3 * (end - start), 3) for start, end, err in small if not err]
    overlap = [round(1e3 * (end - start), 3) for start, end, err in small
               if not err and not bulk_err and arrived.is_set() and bulk_start <= start <= end <= bulk_end]
    duration = max(bulk_end, max(end for _, end, _ in small)) - bulk_start
    bulk_rate = 2 * len(bulk) / (1024**2) / (bulk_end - bulk_start) if not bulk_err else None
    return {
        "ok": args.mixed_short + 1 - len(errors), "failed": len(errors),
        "errors": sorted(set(errors)), "latencies_ms": latencies,
        "overlap_latencies_ms": overlap, "short_trials": args.mixed_short,
        "bulk_rx_confirmed": arrived.is_set(), "bulk_echo_mib_s": bulk_rate,
        "seconds": round(duration, 6),
        "echo_mib_s": (2 * (len(bulk) + args.mixed_short * len(short)) / (1024**2) / duration
                       if not errors else None),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", choices=["h2", "quic", "direct", "socks"], default="h2")
    parser.add_argument("--profile", choices=["throughput", "video", "bulk"], default="bulk")
    parser.add_argument("--bin-dir", type=Path, default=Path("dist"))
    parser.add_argument("--socks-port", type=int, help="existing local SOCKS5; only for --transport socks")
    parser.add_argument("--close-after-echo", action="store_true",
                        help="close immediately after replying; exercise the final frame boundary")
    parser.add_argument("--paths", type=int, default=1)
    parser.add_argument("--streams", type=int, default=8)
    parser.add_argument("--kib", type=int, default=256, help="payload KiB per stream each way")
    parser.add_argument("--rounds", type=int, default=4, help="includes one cold round")
    parser.add_argument("--timeout", type=float, default=15, help="timeout per socket operation")
    parser.add_argument("--idle-seconds", type=int, default=0, help="wait before first CDT connection")
    args = parser.parse_args()
    if (args.transport == "socks") != (args.socks_port is not None):
        parser.error("supply --socks-port exactly when using --transport socks")
    if args.socks_port is not None and not 1 <= args.socks_port <= 65535:
        parser.error("invalid --socks-port")
    if not (1 <= args.streams <= 64 and 1 <= args.kib <= 65536 and
            args.streams * args.kib <= 131072 and 1 <= args.paths <= 16 and
            1 <= args.rounds <= 1000 and 0 < args.timeout <= 300 and 0 <= args.idle_seconds <= 600):
        parser.error("invalid limits (max 64 streams, 64 MiB/stream, 128 MiB/round, 16 paths)")
    if args.transport in ("socks", "direct") and (args.idle_seconds or args.paths != 1):
        parser.error("--paths and --idle-seconds are CDT-only")
    args.bin_dir = args.bin_dir.resolve()
    payloads = [os.urandom(args.kib * 1024) for _ in range(args.streams)]
    rows = []
    with EchoServer((HOST, 0), Echo) as server, local_socks(args) as proxy:
        server.size = args.kib * 1024
        server.close_after_echo = args.close_after_echo
        server.timeout = args.timeout
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for i in range(args.rounds):
                result = run_round(args, proxy, server.server_address[1], payloads)
                result["round"] = i + 1
                rows.append(result)
        finally:
            server.shutdown()
            thread.join()
    warm = [r["echo_mib_s"] for r in rows[1:] if r["failed"] == 0]
    report = {"transport": args.transport, "profile": args.profile, "streams": args.streams, "kib": args.kib,
              "paths": args.paths, "idle_seconds": args.idle_seconds,
              "close_after_echo": args.close_after_echo,
              "ok": sum(r["ok"] for r in rows), "failed": sum(r["failed"] for r in rows),
              "warm_echo_mib_s_median": statistics.median(warm) if warm else None,
              "rounds": rows}
    print(json.dumps(report, indent=2))
    return int(bool(report["failed"]))


if __name__ == "__main__":
    raise SystemExit(main())
