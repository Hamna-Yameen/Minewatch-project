"""Antivirus-friendly CPU + fake-pool simulator for MineWatch lab tests.

Does NOT copy itself, generate random names, touch registry/real startup folders,
hide, or connect to the internet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing
import os
import signal
import socket
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def load_config() -> dict[str, Any]:
    return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))


def _parent_alive(parent_pid: int, parent_ctime: float) -> bool:
    import psutil

    try:
        p = psutil.Process(parent_pid)
        return p.is_running() and abs(float(p.create_time()) - parent_ctime) <= 1.0
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def _cpu_worker(target_percent: float, stop_event: Any, parent_pid: int, parent_ctime: float) -> None:
    """Burn CPU with a duty cycle matching target_percent of one core."""
    duty = max(0.05, min(1.0, float(target_percent) / 100.0))
    period = 0.05
    work_sec = period * duty
    sleep_sec = period * (1.0 - duty)
    counter = 0
    cycles = 0

    signal.signal(signal.SIGINT, signal.SIG_IGN)
    while not stop_event.is_set():
        t_end = time.perf_counter() + work_sec
        while time.perf_counter() < t_end:
            hashlib.sha256(f"lab-sim-{counter}".encode("ascii")).digest()
            counter += 1
        if sleep_sec > 0 and not stop_event.is_set():
            time.sleep(sleep_sec)
        cycles += 1
        if cycles % 10 == 0 and not _parent_alive(parent_pid, parent_ctime):
            break


def run_simulator(
    cpu_percent: float | None = None,
    max_minutes: float | None = None,
    pool_host: str | None = None,
    pool_port: int | None = None,
    use_pool: bool = True,
) -> None:
    cfg = load_config()
    target_cpu = float(cpu_percent if cpu_percent is not None else cfg.get("simulator_default_cpu", 80))
    limit_mins = float(max_minutes if max_minutes is not None else cfg.get("simulator_max_minutes", 15))
    host = pool_host or str(cfg.get("pool_host", "127.0.0.1"))
    port = int(pool_port if pool_port is not None else cfg.get("pool_port", 3333))

    num_workers = max(1, os.cpu_count() or 1)
    stop_event = multiprocessing.get_context("spawn").Event()
    workers: list[multiprocessing.Process] = []
    sock: socket.socket | None = None

    def _shutdown(*_args: Any) -> None:
        # Setting the Event inside a signal handler can deadlock; exit and let "finally" clean up.
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        import psutil
        parent_pid = os.getpid()
        parent_ctime = float(psutil.Process(parent_pid).create_time())

        for _ in range(num_workers):
            p = multiprocessing.get_context("spawn").Process(
                target=_cpu_worker,
                args=(target_cpu, stop_event, parent_pid, parent_ctime),
                daemon=True,
            )
            p.start()
            workers.append(p)

        deadline = time.monotonic() + (limit_mins * 60.0)
        print(
            f"Miner simulator started (PID {os.getpid()}, {num_workers} workers @ {target_cpu:.0f}% CPU, "
            f"pool {host}:{port}, auto-stop {limit_mins:.1f}m)",
            flush=True,
        )

        while not stop_event.is_set() and time.monotonic() < deadline:
            if not use_pool:
                pass
            elif sock is None:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect((host, port))
                    sub = json.dumps({"id": 1, "method": "mining.subscribe", "params": ["minewatch-lab"]}) + "\n"
                    s.sendall(sub.encode("utf-8"))
                    sock = s
                except OSError:
                    sock = None
            else:
                try:
                    hb = json.dumps({"id": 2, "method": "mining.submit", "params": ["lab", "job1"]}) + "\n"
                    sock.sendall(hb.encode("utf-8"))
                    sock.recv(1024)
                except OSError:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
            stop_event.wait(timeout=2.0)
    finally:
        stop_event.set()
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        for w in workers:
            if w.is_alive():
                w.terminate()
        for w in workers:
            w.join(timeout=2.0)
            if w.is_alive():
                w.kill()
                w.join(timeout=1.0)
        print("Miner simulator stopped cleanly.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="MineWatch antivirus-friendly lab miner simulator")
    parser.add_argument("--cpu", type=float, default=None, help="Target total CPU percentage (default from config)")
    parser.add_argument("--max-minutes", type=float, default=None, help="Auto-stop timeout in minutes")
    parser.add_argument("--pool-host", default=None)
    parser.add_argument("--pool-port", type=int, default=None)
    parser.add_argument("--no-pool", action="store_true", help="CPU load only (normal heavy program)")
    args = parser.parse_args()
    run_simulator(
        cpu_percent=args.cpu,
        max_minutes=args.max_minutes,
        pool_host=args.pool_host,
        pool_port=args.pool_port,
        use_pool=not args.no_pool,
    )


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
