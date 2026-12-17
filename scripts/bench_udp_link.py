"""Seeded two-direction UDP simulator with no non-loopback endpoints."""
import heapq
import random
import select
import socket
import threading
import time


class LoopbackLink:
    def __init__(self, server_port, rtt_ms, loss_pct, rate_mbps, seed):
        self.server, self.client = ("127.0.0.1", server_port), None
        self.rtt, self.loss, self.rate = rtt_ms / 1000, loss_pct / 100, rate_mbps * 1_000_000
        self.rng = random.Random(seed), random.Random(seed + 1)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 << 20)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 << 20)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop, self.err = threading.Event(), None
        self.worker = threading.Thread(target=self.run)
        self.stats = {name: dict.fromkeys(("received", "forwarded", "loss", "queue_drop", "bytes"), 0)
                      for name in ("up", "down")}

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, et, err, tb):
        self.stop.set()
        self.worker.join()
        self.sock.close()
        if self.err is not None and err is None:
            raise self.err

    def run(self):
        try:
            self.forward()
        except OSError as err:
            self.err = err

    def forward(self):
        queue, finish = [], [0.0, 0.0]
        seq = 0
        while not self.stop.is_set():
            now = time.monotonic()
            while queue and queue[0][0] <= now:
                _, _, payload, dst, stat = heapq.heappop(queue)
                try:
                    self.sock.sendto(payload, dst)
                except BlockingIOError:
                    stat["queue_drop"] += 1
                else:
                    stat["forwarded"] += 1
                    stat["bytes"] += len(payload)
            wait = min(.01, max(0, queue[0][0] - now)) if queue else .01
            if not select.select([self.sock], [], [], wait)[0]:
                continue
            for _ in range(64):
                try:
                    payload, src = self.sock.recvfrom(65535)
                except BlockingIOError:
                    break
                if src[0] != "127.0.0.1":
                    continue
                if src == self.server:
                    if self.client is None:
                        continue
                    dst, i, direction = self.client, 1, "down"
                else:
                    if self.client is None:
                        self.client = src
                    if src != self.client:
                        continue
                    dst, i, direction = self.server, 0, "up"
                stat = self.stats[direction]
                stat["received"] += 1
                if self.rng[i].random() < self.loss:
                    stat["loss"] += 1
                    continue
                now = time.monotonic()
                leave = now if not self.rate else max(now, finish[i]) + len(payload) * 8 / self.rate
                if leave - now > .05 or len(queue) >= 8192:
                    stat["queue_drop"] += 1
                    continue
                finish[i] = leave
                seq += 1
                heapq.heappush(queue, (leave + self.rtt / 2, seq, payload, dst, stat))
