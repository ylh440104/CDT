"""Bounded loopback TCP byte relay: symmetric added delay and shared rate, no packet loss."""
import math
import queue
import socket
import threading
import time

from bench_loopback import HOST


class LoopbackTCPLink:
    def __init__(self, server_port, rtt_ms, rate_mbps, max_connections=96):
        self.server = HOST, server_port
        self.delay = rtt_ms / 2000
        self.rate = rate_mbps * 1_000_000
        # Eight 16 KiB slots only carry ~35 Mbit/s at 30 ms one-way delay,
        # regardless of a nominal 100 Mbit/s limit. Give each connection
        # one in-flight delay window plus scheduling and short-read slack.
        # Cap at 2 MiB per direction. The rate scheduler remains shared
        # across ALL connections in one direction.
        window = math.ceil(self.rate * self.delay / 8 / 16384)
        self.queue_slots = min(128, max(16, 2 * window + 8))
        self.stop = threading.Event()
        self.limiter = threading.BoundedSemaphore(max_connections)
        self.stats = {
            "up": {"received_bytes": 0, "forwarded_bytes": 0},
            "down": {"received_bytes": 0, "forwarded_bytes": 0},
            "max_queued_chunks_per_direction": self.queue_slots,
            "accepted_connections": 0,
            "rejected_connections": 0,
        }
        self.departure = {"up": 0, "down": 0}
        self.lock = threading.Lock()
        self.workers = set()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((HOST, 0))
            self.listener.listen(max_connections)
        except OSError:
            self.listener.close()
            raise
        self.listener.settimeout(.05)
        self.port = self.listener.getsockname()[1]
        self.worker = threading.Thread(target=self.accept, name="tcp-relay")

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.listener.close()
        self.worker.join()
        # The accept thread is stopped; the set may now only shrink.
        with self.lock:
            waiting = list(self.workers)
        for w in waiting:
            w.join()

    def snapshot(self):
        with self.lock:
            return {k: v.copy() if isinstance(v, dict) else v for k, v in self.stats.items()}

    def accept(self):
        while not self.stop.is_set():
            try:
                downstream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                raise
            if not self.limiter.acquire(blocking=False):
                downstream.close()
                with self.lock:
                    self.stats["rejected_connections"] += 1
                continue
            w = threading.Thread(target=self.handle, args=(downstream,))
            with self.lock:
                self.stats["accepted_connections"] += 1
                self.workers.add(w)
            w.start()

    def handle(self, downstream):
        try:
            with downstream, socket.create_connection(self.server, timeout=.5) as upstream:
                for s in (downstream, upstream):
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    s.settimeout(.1)
                abort = threading.Event()
                up = threading.Thread(target=self.direction, args=(downstream, upstream, "up", abort))
                up.start()
                try:
                    self.direction(upstream, downstream, "down", abort)
                finally:
                    up.join()
        except OSError:
            pass  # byte-exact driver records failed requests
        finally:
            self.limiter.release()
            with self.lock:
                self.workers.discard(threading.current_thread())

    def direction(self, src, dst, side, abort):
        chunks = queue.Queue(maxsize=self.queue_slots)

        def stopped():
            return self.stop.is_set() or abort.is_set()

        def drain():
            try:
                while not stopped():
                    try:
                        item = chunks.get(timeout=.05)
                    except queue.Empty:
                        continue
                    if item is None:
                        dst.shutdown(socket.SHUT_WR)
                        return
                    due, payload = item
                    while (delay := due - time.monotonic()) > 0 and not stopped():
                        self.stop.wait(min(.05, delay))
                    view = memoryview(payload)
                    while view and not stopped():
                        try:
                            n = dst.send(view)
                        except socket.timeout:
                            continue
                        if not n:
                            raise EOFError("relay socket closed during send")
                        view = view[n:]
                    if not view:
                        with self.lock:
                            self.stats[side]["forwarded_bytes"] += len(payload)
            except (OSError, EOFError):
                abort.set()

        out = threading.Thread(target=drain)
        out.start()
        try:
            while not stopped():
                try:
                    payload = src.recv(16 * 1024)
                except socket.timeout:
                    continue
                item = None
                if payload:
                    now = time.monotonic()
                    with self.lock:
                        self.stats[side]["received_bytes"] += len(payload)
                        departure = now
                        if self.rate:
                            departure = max(now, self.departure[side]) + 8 * len(payload) / self.rate
                            self.departure[side] = departure
                    item = departure + self.delay, payload
                while not stopped():
                    try:
                        chunks.put(item, timeout=.05)
                        break
                    except queue.Full:
                        continue
                if not payload:
                    break
        except OSError:
            abort.set()
        finally:
            out.join()
