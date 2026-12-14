"""Evaluation script for MineWatch: detection rate, false positives, time to alert, and overhead."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.agent import MineWatchAgent
from agent.scoring import get_effective_settings, score_process
from simulator.fake_pool import FakePoolServer


def evaluate_classification(cfg: dict) -> dict[str, float | int]:
    eff = get_effective_settings({**cfg, "demo_mode": True})

    miners = [
        # 1. Temp folder + pool port 3333 + shell parent = 70
        {
            "pid": 101,
            "name": "temp_miner.py",
            "effective_path": str(ROOT / "lab_temp" / "temp_miner.py"),
            "parent_name": "bash",
            "cpu_history": [50.0] * eff["short_samples"],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 3333, "hostname": "", "duration_seconds": 5}],
        },
        # 2. Sustained CPU + pool hostname + persistence = 75
        {
            "pid": 102,
            "name": "worker",
            "effective_path": "/home/user/worker",
            "parent_name": "systemd",
            "cpu_history": [85.0] * eff["long_samples"],
            "connections": [{"remote_ip": "10.0.0.5", "remote_port": 8080, "hostname": "pool.monero.lab", "duration_seconds": eff["net_persist_seconds"]}],
        },
        # 3. Fake sshd in temp + sustained CPU + new startup = 65
        {
            "pid": 103,
            "name": "sshd",
            "effective_path": "/tmp/sshd",
            "parent_name": "sh",
            "cpu_history": [80.0] * eff["short_samples"],
            "connections": [],
            "new_startup_match": True,
        },
        # 4. Random name + pool port + temp folder = 70
        {
            "pid": 104,
            "name": "x8k2m9q4",
            "effective_path": "/tmp/x8k2m9q4",
            "parent_name": "systemd",
            "cpu_history": [20.0],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 4444, "hostname": "", "duration_seconds": 10}],
        },
        # 5. Sustained CPU + pool port = 60
        {
            "pid": 105,
            "name": "xmrig_sim",
            "effective_path": "/home/user/xmrig_sim",
            "parent_name": "systemd",
            "cpu_history": [75.0] * eff["short_samples"],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 14444, "hostname": "", "duration_seconds": 5}],
        },
    ]

    benign = [
        # 1. Trusted system binary
        {
            "pid": 201,
            "name": "sshd",
            "effective_path": "/usr/sbin/sshd",
            "parent_name": "systemd",
            "cpu_history": [1.0, 2.0],
            "connections": [{"remote_ip": "192.168.1.10", "remote_port": 22, "hostname": "", "duration_seconds": 500}],
        },
        # 2. Browser in Program Files with brief CPU spike
        {
            "pid": 202,
            "name": "chrome.exe",
            "effective_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_name": "explorer.exe",
            "cpu_history": [75.0, 15.0],
            "connections": [{"remote_ip": "93.184.216.34", "remote_port": 443, "hostname": "", "duration_seconds": 60}],
        },
        # 3. Compiler run from shell in /usr/bin (20 CPU - 10 trusted + 10 shell = 20 Normal)
        {
            "pid": 203,
            "name": "gcc",
            "effective_path": "/usr/bin/gcc",
            "parent_name": "bash",
            "cpu_history": [90.0] * eff["short_samples"],
            "connections": [],
        },
        # 4. IDE background process
        {
            "pid": 204,
            "name": "code",
            "effective_path": "/opt/vscode/code",
            "parent_name": "systemd",
            "cpu_history": [12.0, 15.0],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 9000, "hostname": "localhost", "duration_seconds": 100}],
        },
        # 5. Idle normal script
        {
            "pid": 205,
            "name": "backup.py",
            "effective_path": "/home/user/scripts/backup.py",
            "parent_name": "cron",
            "cpu_history": [5.0, 4.0],
            "connections": [],
        },
    ]

    tp = sum(1 for m in miners if score_process(m, eff, str(ROOT))["tier"] == "Likely miner")
    fn = len(miners) - tp
    fp = sum(1 for b in benign if score_process(b, eff, str(ROOT))["tier"] in ("Suspicious", "Likely miner"))
    tn = len(benign) - fp

    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "detection_rate_pct": round((tp / len(miners)) * 100.0, 1),
        "false_positive_rate_pct": round((fp / len(benign)) * 100.0, 1),
    }


def evaluate_live_time_to_alert_and_overhead(cfg: dict) -> dict[str, float]:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    pool_port = int(probe.getsockname()[1])
    probe.close()

    pool = FakePoolServer("127.0.0.1", pool_port)
    pool_thread = threading.Thread(target=pool.serve_forever, daemon=True)
    pool_thread.start()
    time.sleep(0.2)

    with tempfile.TemporaryDirectory() as tmp:
        eval_cfg = {
            **cfg,
            "pool_port": pool_port,
            "suspicious_ports": list(set(cfg.get("suspicious_ports", [3333])) | {pool_port}),
            "sample_interval_seconds": 1,
            "demo_mode": True,
            "data_dir": tmp,
        }
        agent = MineWatchAgent(config=eval_cfg, project_root=ROOT, include_os_startup=False)
        me = psutil.Process(os.getpid())
        me.cpu_percent(interval=None)

        sim = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "lab_temp" / "temp_miner.py"),
                "--cpu",
                "30",
                "--max-minutes",
                "1",
                "--pool-port",
                str(pool_port),
            ],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        t_start = time.monotonic()
        time_to_alert = -1.0
        sweep_times: list[float] = []

        try:
            for _ in range(15):
                s0 = time.perf_counter()
                snap = agent.collect_once()
                sweep_times.append((time.perf_counter() - s0) * 1000.0)
                hit = next(
                    (p for p in snap["processes"] if int(p["pid"]) == sim.pid and p["tier"] == "Likely miner"),
                    None,
                )
                if hit:
                    time_to_alert = round(time.monotonic() - t_start, 2)
                    break
                time.sleep(1.0)
        finally:
            try:
                p = psutil.Process(sim.pid)
                for c in p.children(recursive=True):
                    c.terminate()
                p.terminate()
                p.wait(timeout=3)
            except (psutil.NoSuchProcess, psutil.TimeoutExpired):
                sim.kill()
            pool.stop()
            pool_thread.join(timeout=2)

        cpu_pct = round(me.cpu_percent(interval=None) / (psutil.cpu_count(logical=True) or 1), 2)
        rss_mb = round(me.memory_info().rss / (1024 * 1024), 2)
        avg_sweep_ms = round(sum(sweep_times) / max(1, len(sweep_times)), 1)

    return {
        "time_to_alert_seconds": time_to_alert,
        "agent_cpu_percent": cpu_pct,
        "agent_rss_mb": rss_mb,
        "avg_sweep_ms": avg_sweep_ms,
    }


def main() -> None:
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    cls_metrics = evaluate_classification(cfg)
    live_metrics = evaluate_live_time_to_alert_and_overhead(cfg)
    report = {**cls_metrics, **live_metrics}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
