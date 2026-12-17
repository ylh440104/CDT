"""Small local/in-process tests for fixture and pacing protocol behavior."""
import socket
import socketserver
import threading
import unittest

from bench_loopback import HOST, receive
from bench_tcp_link import LoopbackTCPLink


class HalfCloseEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = bytearray()
        while chunk := self.request.recv(8192):
            data.extend(chunk)
        self.request.sendall(data)
        self.request.shutdown(socket.SHUT_WR)


class FixtureTests(unittest.TestCase):
    def test_tcp_buffer_covers_each_one_way_flight(self):
        with LoopbackTCPLink(1, 60, 100) as link:
            self.assertGreaterEqual(link.queue_slots * 16384, 100_000_000 * .030 / 8)
        with LoopbackTCPLink(1, 500, 1000) as link:
            self.assertLessEqual(link.queue_slots * 16384, 2 << 20)

    def test_tcp_relay_eof_and_exact_payload(self):
        payload = bytes(range(256)) * 257
        with socketserver.TCPServer((HOST, 0), HalfCloseEcho) as echo:
            echo.timeout = 2
            listener = threading.Thread(target=echo.handle_request)
            listener.start()
            try:
                with LoopbackTCPLink(echo.server_address[1], 2, 100) as link:
                    with socket.create_connection((HOST, link.port), timeout=2) as cli:
                        cli.sendall(payload)
                        cli.shutdown(socket.SHUT_WR)
                        self.assertEqual(receive(cli, len(payload)), payload)
                        self.assertEqual(cli.recv(1), b"")
                    status = link.snapshot()
                    self.assertEqual(status["up"]["forwarded_bytes"], len(payload))
                    self.assertEqual(status["down"]["forwarded_bytes"], len(payload))
                    self.assertEqual(status["accepted_connections"], 1)
            finally:
                listener.join(timeout=3)
                self.assertFalse(listener.is_alive())


if __name__ == "__main__":
    unittest.main()
