#!/usr/bin/env python3
"""Exercise real SOCKS5 UDP ASSOCIATE against a private loopback echo."""
import argparse
import json
from pathlib import Path
import random
import socket
import struct
import threading
import time
from types import SimpleNamespace

from bench_compare import BINARY_ROLES, OFFICIAL_SHA256, PEERS, executable_sha256, fixture
from bench_loopback import HOST, receive


def associate(sock, local_port):
    sock.sendall(b"\x05\x01\x00")
    if receive(sock, 2) != b"\x05\x00":
        raise OSError("SOCKS negotiation rejected")
    addr = socket.inet_aton(HOST)
    sock.sendall(b"\x05\x03\x00\x01" + addr + struct.pack("!H", local_port))
    reply = receive(sock, 4)
    if reply[:3] != b"\x05\x00\x00" or reply[3] != 1:
        raise OSError(f"unexpected UDP associate response code/type: {reply.hex()}")
    if receive(sock, 4) not in (addr, b"\x00" * 4):
        raise OSError("UDP relay address is not on the test host's loopback")
    port, = struct.unpack("!H", receive(sock, 2))
    if not port:
        raise OSError("missing UDP relay port")
    return HOST, port


def check(args, mode, payloads):
    halt = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo:
        echo.bind((HOST, 0))
        echo.settimeout(.05)
        dst = echo.getsockname()

        def serve():
            while not halt.is_set():
                try:
                    p, src = echo.recvfrom(65535)
                except TimeoutError:
                    continue
                echo.sendto(p, src)

        with fixture(args, mode, 0, dst[1]) as (port, _, _, _):
            thread = threading.Thread(target=serve)
            thread.start()
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                    datagram.bind((HOST, 0))
                    datagram.settimeout(args.timeout)
                    if port is None:
                        return echo_packets(datagram, dst, b"", payloads)
                    with socket.create_connection((HOST, port), timeout=args.timeout) as ctl:
                        relay = associate(ctl, datagram.getsockname()[1])
                        header = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", dst[1])
                        return echo_packets(datagram, relay, header, payloads)
            finally:
                halt.set()
                thread.join()


def echo_packets(s, addr, header, payloads):
    rtt = []
    s.connect(addr)
    for payload in payloads:
        t = time.perf_counter()
        s.send(header + payload)
        response = s.recv(65535)
        if response != header + payload:
            raise ValueError("UDP payload or endpoint mismatch")
        rtt.append(round(1000 * (time.perf_counter() - t), 3))
    return {"ok": len(rtt), "rtt_ms": rtt}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--protocols", nargs="+", choices=PEERS, required=True)
    p.add_argument("--cdt", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--xray", type=Path)
    p.add_argument("--hysteria", type=Path)
    p.add_argument("--count", type=int, default=12, help="datagrams per payload size")
    p.add_argument("--timeout", type=float, default=5)
    p.add_argument("--require-official-pins", action="store_true",
                   help="verify reference executable SHA-256 against the documented Linux amd64 pins")
    a = p.parse_args()
    if not 1 <= a.count <= 100 or not 0 < a.timeout <= 30:
        p.error("invalid test bounds")
    args = SimpleNamespace(**vars(a), cdt_profile="throughput", baseline_profile="bulk",
                           gomaxprocs=4, cdt_brutal=80, hysteria_bandwidth=None,
                           rtt_ms=0, loss_pct=0, link_mbps=0)
    if len(set(a.protocols)) != len(a.protocols):
        p.error("duplicate protocol")
    for key, group in BINARY_ROLES.items():
        val = getattr(args, key)
        if val is None and set(a.protocols) & group:
            p.error(f"--{key} required by requested protocols")
        if val is not None:
            resolved = val.resolve()
            setattr(args, key, resolved)
            if a.require_official_pins and key in OFFICIAL_SHA256:
                try:
                    expected = executable_sha256(resolved) == OFFICIAL_SHA256[key]
                except OSError as err:
                    p.error(str(err))
                if not expected:
                    p.error(f"{key} executable SHA-256 differs from the documented Linux amd64 asset")
    rng = random.Random(38567)
    payloads = [rng.randbytes(size) for _ in range(a.count) for size in (8, 256, 1200)]
    results = {}
    for mode in a.protocols:
        try:
            results[mode] = check(args, mode, payloads)
        except (OSError, EOFError, RuntimeError, ValueError) as err:
            results[mode] = {"error": f"{type(err).__name__}: {err}"}
    print(json.dumps(results, indent=2))
    return int(any("error" in r for r in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
