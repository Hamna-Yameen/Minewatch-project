"""Network connection monitoring and persistence tracking for MineWatch."""

from __future__ import annotations

import socket
import time
from typing import Any

import psutil


class NetworkMonitor:
    """Tracks per-PID remote TCP/UDP connections and their open durations."""

    def __init__(self, resolve_hostnames: bool = False) -> None:
        self.resolve_hostnames = resolve_hostnames
        self._active: dict[tuple[int, str, int], float] = {}
        self._host_cache: dict[str, str] = {"127.0.0.1": "localhost", "::1": "localhost"}

    def _lookup_host(self, ip: str) -> str:
        if not ip:
            return ""
        if ip in self._host_cache:
            return self._host_cache[ip]
        if not self.resolve_hostnames:
            return ""
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            self._host_cache[ip] = host
            return host
        except OSError:
            self._host_cache[ip] = ""
            return ""

    def sample_connections(self, now: float | None = None) -> dict[int, list[dict[str, Any]]]:
        """Collect active remote connections grouped by PID and update open durations."""
        ts = time.time() if now is None else float(now)
        by_pid: dict[int, list[dict[str, Any]]] = {}
        current_keys: set[tuple[int, str, int]] = set()

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            conns = []

        for conn in conns:
            pid = conn.pid
            raddr = conn.raddr
            if not pid or not raddr:
                continue
            r_ip = getattr(raddr, "ip", None) or raddr[0]
            r_port = int(getattr(raddr, "port", None) or raddr[1])
            key = (int(pid), str(r_ip), r_port)
            current_keys.add(key)
            if key not in self._active:
                self._active[key] = ts
            duration = max(0.0, ts - self._active[key])

            by_pid.setdefault(int(pid), []).append(
                {
                    "pid": int(pid),
                    "remote_ip": str(r_ip),
                    "remote_port": r_port,
                    "hostname": self._lookup_host(str(r_ip)),
                    "status": str(getattr(conn, "status", "") or ""),
                    "first_seen": self._active[key],
                    "duration_seconds": round(duration, 2),
                }
            )

        for old_key in list(self._active.keys()):
            if old_key not in current_keys:
                self._active.pop(old_key, None)

        return by_pid
