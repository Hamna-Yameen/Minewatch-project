"""Phase 1 unit tests: scoring rules, monitors, history size, boundaries, and floor 0."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil

from agent.network_monitor import NetworkMonitor
from agent.process_monitor import ProcessMonitor, resolve_effective_path
from agent.scoring import (
    get_effective_settings,
    is_random_looking_name,
    is_system_name_outside_system_folder,
    score_process,
)
from agent.startup_monitor import StartupMonitor

ROOT = Path(__file__).resolve().parent.parent


def _load_config() -> dict:
    return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))


def test_history_size_and_demo_mode():
    cfg = _load_config()
    cfg["demo_mode"] = False
    eff_normal = get_effective_settings(cfg)
    assert eff_normal["cpu_short_seconds"] == 120
    assert eff_normal["cpu_long_seconds"] == 600
    assert eff_normal["net_persist_seconds"] == 300
    assert eff_normal["history_size"] == 120  # 600 / 5

    cfg["demo_mode"] = True
    eff_demo = get_effective_settings(cfg)
    assert eff_demo["cpu_long_seconds"] < eff_normal["cpu_long_seconds"]
    assert eff_demo["history_size"] == max(
        eff_demo["cpu_short_seconds"],
        eff_demo["cpu_long_seconds"],
        eff_demo["net_persist_seconds"],
    ) // eff_demo["sample_interval_seconds"]


def test_score_floor_zero_with_reason():
    cfg = _load_config()
    res = score_process(
        {
            "pid": 100,
            "name": "python",
            "effective_path": "/usr/bin/python3",
            "parent_name": "systemd",
            "cpu_history": [5.0],
            "connections": [],
            "new_startup_match": False,
        },
        cfg,
        project_root=str(ROOT),
    )
    assert res["raw_score"] == -10
    assert res["score"] == 0
    assert res["tier"] == "Normal"
    assert any("floor" in r.lower() for r in res["reasons"])


def test_score_tier_boundaries():
    cfg = _load_config()
    cfg["demo_mode"] = True
    eff = get_effective_settings(cfg)

    # 29 -> Normal, 30 -> Suspicious (+20 temp +10 parent = 30)
    r29 = score_process(
        {
            "pid": 1,
            "name": "app.py",
            "effective_path": str(ROOT / "lab_temp" / "app.py"),
            "parent_name": "explorer.exe",
            "cpu_history": [10.0],
            "connections": [],
        },
        eff,
        project_root=str(ROOT),
    )
    assert r29["score"] == 20
    assert r29["tier"] == "Normal"

    r30 = score_process(
        {
            "pid": 2,
            "name": "app.py",
            "effective_path": str(ROOT / "lab_temp" / "app.py"),
            "parent_name": "bash",
            "cpu_history": [10.0],
            "connections": [],
        },
        eff,
        project_root=str(ROOT),
    )
    assert r30["score"] == 30
    assert r30["tier"] == "Suspicious"

    # 59 -> Suspicious vs 60 -> Likely miner
    # +40 pool port + 20 short CPU = 60
    r60 = score_process(
        {
            "pid": 3,
            "name": "worker",
            "effective_path": "/home/user/worker",
            "parent_name": "systemd",
            "cpu_history": [80.0] * eff["short_samples"],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 3333, "hostname": "", "duration_seconds": 5}],
        },
        eff,
        project_root=str(ROOT),
    )
    assert r60["score"] == 60
    assert r60["tier"] == "Likely miner"

    # +40 pool port + 20 temp + 10 parent - 10 trusted? Wait: +40 + 10 net_persist + 10 parent - 10?
    # Better: +25 long CPU + 20 temp + 15 new startup = 60; without 10? Let's test 55 (+40 + 15) -> Suspicious
    r55 = score_process(
        {
            "pid": 4,
            "name": "worker",
            "effective_path": "/home/user/worker",
            "parent_name": "systemd",
            "cpu_history": [10.0],
            "connections": [{"remote_ip": "127.0.0.1", "remote_port": 4444, "hostname": "", "duration_seconds": 5}],
            "new_startup_match": True,
        },
        eff,
        project_root=str(ROOT),
    )
    assert r55["score"] == 55
    assert r55["tier"] == "Suspicious"


def test_cpu_long_replaces_short_and_network_rules():
    cfg = _load_config()
    cfg["demo_mode"] = True
    eff = get_effective_settings(cfg)

    # Long window should give +25 (not +20 + +25 = +45)
    res = score_process(
        {
            "pid": 5,
            "name": "x8k2m9q4",
            "effective_path": "/home/user/x8k2m9q4",
            "parent_name": "systemd",
            "cpu_history": [75.0] * eff["long_samples"],
            "connections": [
                {
                    "remote_ip": "10.0.0.2",
                    "remote_port": 9999,
                    "hostname": "eu.stratum-xmr.example",
                    "duration_seconds": eff["net_persist_seconds"],
                }
            ],
        },
        eff,
        project_root=str(ROOT),
    )
    # 25 (long CPU) + 40 (hostname) + 10 (persist) + 10 (random name) = 85
    assert res["score"] == 85
    assert res["tier"] == "Likely miner"
    assert not any("[+20]" in r for r in res["reasons"])
    assert any("[+25]" in r for r in res["reasons"])


def test_first_sample_and_unreadable_not_scored():
    cfg = _load_config()
    first = score_process({"pid": 10, "name": "x", "first_sample": True}, cfg)
    assert first["status"] == "unscored"
    assert first["score"] is None

    unreadable = score_process({"pid": 11, "name": "sys", "unreadable": True}, cfg)
    assert unreadable["status"] == "unscored"
    assert unreadable["score"] is None


def test_random_and_system_name_helpers():
    assert is_random_looking_name("x8k2m9q4.exe")
    assert is_random_looking_name("a3f8c1d9b2")
    assert not is_random_looking_name("python.exe")
    assert not is_random_looking_name("miner_sim.py")

    assert is_system_name_outside_system_folder("sshd", "/tmp/sshd")
    assert not is_system_name_outside_system_folder("sshd", "/usr/sbin/sshd")
    assert not is_system_name_outside_system_folder("svchost.exe", r"C:\Windows\System32\svchost.exe")


def test_resolve_effective_path_uses_script_path():
    p = resolve_effective_path(
        r"C:\Program Files\Python313\python.exe",
        ["python.exe", "-u", "lab_temp/miner_sim.py", "--cpu", "80"],
        cwd=str(ROOT),
    )
    assert p.endswith("miner_sim.py")
    assert "Program Files" not in p


def test_process_monitor_skips_first_sample_and_handles_access_denied():
    pm = ProcessMonitor(history_size=3)
    pm.num_cpus = 4

    mock_proc = MagicMock()
    mock_proc.pid = 4242
    mock_proc.info = {"pid": 4242, "name": "python.exe", "ppid": 1, "create_time": 1234.0}
    mock_proc.cpu_percent.side_effect = [0.0, 200.0, 240.0]
    mock_proc.exe.return_value = r"C:\Program Files\Python\python.exe"
    mock_proc.cmdline.return_value = ["python.exe", "lab_temp/miner_sim.py"]
    mock_proc.cwd.return_value = str(ROOT)
    mock_proc.oneshot.return_value.__enter__ = lambda s: None
    mock_proc.oneshot.return_value.__exit__ = lambda s, *a: None

    denied_proc = MagicMock()
    denied_proc.pid = 4243
    denied_proc.info = {"pid": 4243, "name": "System", "ppid": 0, "create_time": 100.0}
    denied_proc.cpu_percent.side_effect = psutil.AccessDenied(4243)
    denied_proc.oneshot.return_value.__enter__ = lambda s: None
    denied_proc.oneshot.return_value.__exit__ = lambda s, *a: None

    with patch("psutil.process_iter", return_value=[mock_proc, denied_proc]):
        s1 = pm.sample_all()
        p4242 = next(x for x in s1 if x["pid"] == 4242)
        p4243 = next(x for x in s1 if x["pid"] == 4243)
        assert p4242["first_sample"] is True
        assert p4242["cpu_history"] == []
        assert p4243["unreadable"] is True

        s2 = pm.sample_all()
        p4242_2 = next(x for x in s2 if x["pid"] == 4242)
        assert p4242_2["first_sample"] is False
        assert p4242_2["cpu"] == 50.0  # 200 / 4 CPUs
        assert p4242_2["cpu_history"] == [50.0]


def test_network_monitor_tracks_duration():
    nm = NetworkMonitor(resolve_hostnames=False)
    conn = MagicMock()
    conn.pid = 999
    conn.raddr = MagicMock(ip="127.0.0.1", port=3333)
    conn.status = "ESTABLISHED"

    with patch("psutil.net_connections", return_value=[conn]):
        res1 = nm.sample_connections(now=1000.0)
        assert res1[999][0]["duration_seconds"] == 0.0
        res2 = nm.sample_connections(now=1310.0)
        assert res2[999][0]["duration_seconds"] == 310.0
        assert res2[999][0]["hostname"] == "localhost"


def test_startup_monitor_detects_new_lab_entry(tmp_path):
    startup_dir = tmp_path / "lab_startup"
    startup_dir.mkdir()
    baseline_file = tmp_path / "data" / "baseline.json"

    sm = StartupMonitor(startup_dir, baseline_file=baseline_file, include_os_locations=False)
    assert sm.scan() == []

    (startup_dir / "miner.txt").write_text("python lab_temp/miner_sim.py\n", encoding="utf-8")
    entries = sm.scan()
    assert len(entries) == 1
    assert entries[0]["is_new"] is True
    assert sm.matches_new_entry(str(ROOT / "lab_temp" / "miner_sim.py"), entries)
