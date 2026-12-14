"""Harmless local Stratum-like fake pool server for MineWatch lab testing."""

from __future__ import annotations

import argparse
import json
import signal
import socket
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def load_config() -> dict[str, Any]:
    return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))


class FakePoolServer:
    """Minimal TCP server on 127.0.0.1 that responds to dummy Stratum-like lines."""

    def __init__(self, host: str = "127.0.0.1", port: int = 3333) -> None:
        self.host = host
        self.port = int(port)
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._clients: list[socket.socket] = []
        self._lock = threading.Lock()

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(1.0)
        with conn:
            try:
                welcome = json.dumps({"id": None, "method": "mining.notify", "params": ["lab-job-1"]}) + "\n"
                conn.sendall(welcome.encode("utf-8"))
            except OSError:
                return
            while not self._stop_event.is_set():
                try:
                    data = conn.recv(1024)
                    if not data:
                        break
                    for line in data.splitlines():
                        req_id = 1
                        try:
                            msg = json.loads(line.decode("utf-8", errors="ignore"))
                            req_id = msg.get("id", 1)
                        except ValueError:
                            pass
                        reply = json.dumps({"id": req_id, "result": True, "error": None}) + "\n"
                        conn.sendall(reply.encode("utf-8"))
                except socket.timeout:
                    continue
                except OSError:
                    break

    def serve_forever(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        print(f"Fake pool listening on {self.host}:{self.port}", flush=True)

        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with self._lock:
                    self._clients.append(conn)
                t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
                t.start()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        with self._lock:
            for c in self._clients:
                try:
                    c.close()
                except OSError:
                    pass
            self._clients.clear()


def main() -> None:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="MineWatch fake Stratum pool (lab use only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(cfg.get("pool_port", 3333)))
    args = parser.parse_args()

    server = FakePoolServer(host=args.host, port=args.port)

    def _sig(_signum: int, _frame: Any) -> None:
        server.stop()

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    server.serve_forever()


if __name__ == "__main__":
    main()
