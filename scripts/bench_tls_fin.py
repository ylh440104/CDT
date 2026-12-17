#!/usr/bin/env python3
"""Verify real SOCKS5 TCP half-closes against owned TLS and private loopback."""
import argparse
import json
import socket
import struct
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

import bench_compare

from bench_compare import fixture
from bench_loopback import HOST, negotiate, receive

REQUEST = bytes(range(251)) * 20_000
RESPONSE = bytes(reversed(range(251))) * 20_000


def through_eof(sock, expected):
    if receive(sock, len(expected)) != expected:
        raise ValueError("payload mismatch")
    if sock.recv(1):
        raise ValueError("unexpected bytes after payload")


@contextmanager
def target(port, fn, timeout, role):
    outcomes = []
    with socket.create_server((HOST, port)) as l:
        l.settimeout(timeout)

        def do():
            try:
                conn, _ = l.accept()
                with conn:
                    conn.settimeout(timeout)
                    fn(conn)
                outcomes.append(None)
            except (OSError, EOFError, ValueError) as err:
                outcomes.append(f"{type(err).__name__}: {err}")

        thread = Thread(target=do, daemon=True)
        thread.start()
        yield
        thread.join(timeout + 1)
    if len(outcomes) != 1 or outcomes[0] is not None:
        raise RuntimeError(f"target {role} did not complete: {outcomes}")


def request_first(c):
    through_eof(c, REQUEST)
    c.sendall(RESPONSE)
    c.shutdown(socket.SHUT_WR)


def response_first(c):
    c.sendall(RESPONSE)
    c.shutdown(socket.SHUT_WR)
    through_eof(c, REQUEST)


def abrupt(c):
    if receive(c, 4) != b"PING":
        raise ValueError("target did not receive prefix")
    c.sendall(b"PONG")
    try:
        if c.recv(1):
            raise ValueError("unexpected bytes after reset")
    except ConnectionResetError:
        pass


def idle_echo(c):
    for expected in (b"first", b"after"):
        if receive(c, 5) != expected:
            raise ValueError("idle connection lost payload")
        c.sendall(expected)
    if c.recv(1):
        raise ValueError("trailing bytes after idle test")
    c.shutdown(socket.SHUT_WR)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cdt", type=Path, required=True)
    p.add_argument("--profile", default="throughput")
    p.add_argument("--timeout", type=float, default=5)
    p.add_argument("--no-reuse", action="store_true")
    p.add_argument("--idle-seconds", type=float, default=0,
                   help="keep the same open application stream silent before rechecking it")
    p.add_argument("--repeats", type=int, default=1, help="cycles of request, response, reset, reuse")
    args = p.parse_args()
    if not (0 < args.timeout <= 120 and 0 <= args.idle_seconds <= 600 and 1 <= args.repeats <= 100):
        p.error("invalid timeout, idle duration, or repeat count")
    spec = SimpleNamespace(cdt=args.cdt.resolve(), cdt_profile=args.profile,
                           gomaxprocs=4, rtt_ms=0, loss_pct=0, link_mbps=0)
    # One proxy and one TCP destination per stage; each listen is private.
    with socket.create_server((HOST, 0)) as reservation:
        dst = reservation.getsockname()[1]
    start = time.monotonic()
    completed = []
    make_configs = bench_compare.make_configs

    def configs(*a, **kw):
        server, server_marker, client, client_marker = make_configs(*a, **kw)
        if args.no_reuse:
            client += ["-no-reuse"]
        return server, server_marker, client, client_marker

    with patch.object(bench_compare, "make_configs", side_effect=configs), \
            fixture(spec, "cdt-tls", 0, dst) as (proxy, _, _, _):
        if args.idle_seconds:
            with target(dst, idle_echo, args.idle_seconds + args.timeout, "idle"):
                with socket.create_connection((HOST, proxy), timeout=args.timeout) as c:
                    negotiate(c, dst)
                    c.sendall(b"first")
                    if receive(c, 5) != b"first":
                        raise ValueError("prefix mismatch")
                    time.sleep(args.idle_seconds)
                    c.sendall(b"after")
                    c.shutdown(socket.SHUT_WR)
                    through_eof(c, b"after")
            completed.append("idle")
        for role in ("request", "response", "reset", "reuse") * args.repeats:
            fn = {"request": request_first, "response": response_first,
                  "reset": abrupt, "reuse": request_first}[role]
            with target(dst, fn, args.timeout, role):
                with socket.create_connection((HOST, proxy), timeout=args.timeout) as c:
                    negotiate(c, dst)
                    if role == "response":
                        through_eof(c, RESPONSE)
                        c.sendall(REQUEST)
                        c.shutdown(socket.SHUT_WR)
                    elif role == "reset":
                        c.sendall(b"PING")
                        if receive(c, 4) != b"PONG":
                            raise ValueError("upstream did not echo reset prefix")
                        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    else:
                        c.sendall(REQUEST)
                        c.shutdown(socket.SHUT_WR)
                        through_eof(c, RESPONSE)
            completed.append(role)
    print(json.dumps({"profile": args.profile, "no_reuse": args.no_reuse, "completed": completed,
                      "payload_each_direction": len(REQUEST), "idle_seconds": args.idle_seconds,
                      "seconds": round(time.monotonic() - start, 3)}))


if __name__ == "__main__":
    main()
