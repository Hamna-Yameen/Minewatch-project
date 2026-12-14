"""Phase 2 tests: DB retention, auth, Host/Origin, protected processes, PID reuse, agent queue."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil

from agent.agent import MineWatchAgent, execute_terminate_command
from backend import db
from backend.app import create_app

ROOT = Path(__file__).resolve().parent.parent


def _make_test_app(tmp_path: Path):
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    cfg["data_dir"] = str(tmp_path / "data")
    app = create_app(
        config=cfg,
        project_root=ROOT,
        db_path=tmp_path / "data" / "minewatch.db",
        agent_token="test-agent-token",
        one_time_key="test-launch-key",
    )
    app.config["TESTING"] = True
    return app


def test_auth_required_on_all_routes_and_one_time_cookie(tmp_path):
    app = _make_test_app(tmp_path)
    client = app.test_client()

    # Unauthenticated GET & POST must fail with 401 and leak no tokens
    r_root = client.get("/")
    assert r_root.status_code == 401
    assert b"test-agent-token" not in r_root.data
    assert b"test-launch-key" not in r_root.data

    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/processes").status_code == 401
    assert client.get("/api/detections").status_code == 401
    assert client.get("/api/safe-list").status_code == 401
    assert client.post("/api/safe-list", json={"name": "a", "full_path": "/a"}).status_code == 401
    assert client.post("/api/agent/ingest", json={"processes": []}).status_code == 401

    # One-time key sets HttpOnly + SameSite=Strict cookie
    r_login = client.get("/?key=test-launch-key")
    assert r_login.status_code == 302
    set_cookie = r_login.headers.get("Set-Cookie", "")
    assert "minewatch_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie

    # Cookie grants access to API GET routes
    assert client.get("/api/overview").status_code == 200
    assert client.get("/api/processes").status_code == 200

    # Reusing the one-time key must fail even in a fresh client
    fresh_client = app.test_client()
    assert fresh_client.get("/?key=test-launch-key").status_code == 401


def test_host_and_origin_validation(tmp_path):
    app = _make_test_app(tmp_path)
    client = app.test_client()
    headers = {"X-MineWatch-Token": "test-agent-token"}

    assert client.get("/api/overview", headers={**headers, "Host": "evil.com"}).status_code == 403
    assert client.get(
        "/api/overview",
        headers={**headers, "Host": "127.0.0.1:5050", "Origin": "https://evil.com"},
    ).status_code == 403
    assert client.get(
        "/api/overview",
        headers={**headers, "Host": "127.0.0.1:5050", "Origin": "http://127.0.0.1:5050"},
    ).status_code == 200


def test_protected_processes_and_fake_sshd_terminable(tmp_path):
    app = _make_test_app(tmp_path)
    client = app.test_client()
    headers = {"X-MineWatch-Token": "test-agent-token"}

    fake_sshd_path = str(ROOT / "lab_temp" / "sshd")
    real_sshd_path = "/usr/sbin/sshd"
    payload = {
        "agent_pid": 88888,
        "agent_ppid": 88887,
        "startup_entries": [],
        "processes": [
            {
                "pid": os.getpid(),
                "create_time": 100.0,
                "name": "python.exe",
                "process_name": "python.exe",
                "effective_path": str(ROOT / "backend" / "app.py"),
                "exe": sys.executable,
                "parent_name": "cmd.exe",
                "ppid": os.getppid(),
                "cpu": 1.0,
                "connections": [],
                "score": 0,
                "tier": "Normal",
                "status": "scored",
                "reasons": [],
            },
            {
                "pid": 2001,
                "create_time": 200.0,
                "name": "sshd",
                "process_name": "sshd",
                "effective_path": real_sshd_path,
                "exe": real_sshd_path,
                "parent_name": "systemd",
                "ppid": 1,
                "cpu": 0.5,
                "connections": [],
                "score": 0,
                "tier": "Normal",
                "status": "scored",
                "reasons": [],
            },
            {
                "pid": 2002,
                "create_time": 201.0,
                "name": "sshd",
                "process_name": "sshd",
                "effective_path": fake_sshd_path,
                "exe": fake_sshd_path,
                "parent_name": "bash",
                "ppid": 500,
                "cpu": 80.0,
                "connections": [],
                "score": 60,
                "tier": "Likely miner",
                "status": "scored",
                "reasons": ["Fake sshd in temp folder"],
            },
        ],
    }
    assert client.post("/api/agent/ingest", headers=headers, json=payload).status_code == 200

    # Backend PID is protected
    assert client.post(f"/api/processes/{os.getpid()}/terminate", headers=headers).status_code == 403
    # Real system sshd in /usr/sbin is protected
    assert client.post("/api/processes/2001/terminate", headers=headers).status_code == 403
    # Fake sshd in temp folder MUST be terminable
    r_fake = client.post("/api/processes/2002/terminate", headers=headers)
    assert r_fake.status_code == 201
    cmd_id = r_fake.get_json()["command"]["id"]
    assert client.post(f"/api/commands/{cmd_id}/confirm", headers=headers).status_code == 200


def test_confirmation_expiry(tmp_path):
    db_path = tmp_path / "test.db"
    db.init_db(db_path)
    cmd = db.create_command(
        db_path,
        action="terminate",
        pid=5555,
        name="miner.py",
        process_name="python.exe",
        effective_path=str(ROOT / "lab_temp" / "miner.py"),
        create_time=1000.0,
        ttl_seconds=120.0,
        now=1000.0,
    )
    ok, msg, updated = db.confirm_command(db_path, cmd["id"], now=1125.0)
    assert not ok
    assert "expired" in msg.lower()
    assert updated["status"] == "expired"


def test_pid_reuse_rejected_and_graceful_or_forced_kill():
    now = time.time()
    cmd = {
        "id": 1,
        "action": "terminate",
        "pid": 9001,
        "name": "miner_sim.py",
        "process_name": "python.exe",
        "effective_path": str(ROOT / "lab_temp" / "miner_sim.py"),
        "create_time": 5000.0,
        "expires_at": now + 120.0,
    }

    # Case 1: PID was reused by another process (different create_time / name)
    reused_proc = MagicMock()
    reused_proc.name.return_value = "notepad.exe"
    reused_proc.create_time.return_value = 6000.0
    with patch("psutil.Process", return_value=reused_proc):
        status, msg = execute_terminate_command(cmd, protected_pids=set(), now=now)
        assert status == "rejected"
        assert "reuse" in msg.lower()
        reused_proc.terminate.assert_not_called()

    # Case 2: Identity matches, graceful terminate times out -> force kill after 5s
    live_proc = MagicMock()
    live_proc.name.return_value = "python.exe"
    live_proc.create_time.return_value = 5000.0
    live_proc.exe.return_value = sys.executable
    live_proc.cmdline.return_value = ["python.exe", str(ROOT / "lab_temp" / "miner_sim.py")]
    live_proc.cwd.return_value = str(ROOT)
    live_proc.wait.side_effect = [psutil.TimeoutExpired(5), None]
    with patch("psutil.Process", return_value=live_proc):
        status, msg = execute_terminate_command(cmd, protected_pids=set(), now=now)
        assert status == "completed"
        live_proc.terminate.assert_called_once()
        live_proc.kill.assert_called_once()


def test_real_subprocess_termination_via_agent_command():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        p = psutil.Process(proc.pid)
        cmd = {
            "id": 2,
            "action": "terminate",
            "pid": proc.pid,
            "name": p.name(),
            "process_name": p.name(),
            "effective_path": sys.executable,
            "create_time": p.create_time(),
            "expires_at": time.time() + 120.0,
        }
        status, _ = execute_terminate_command(cmd, protected_pids=set(), grace_seconds=2.0)
        assert status == "completed"
        proc.wait(timeout=3)
    finally:
        if proc.poll() is None:
            proc.kill()


def test_sample_retention_and_safe_list_matching(tmp_path):
    db_path = tmp_path / "test.db"
    db.init_db(db_path)

    # Add safe-list entry matching exact name + path
    safe_path = str(ROOT / "lab_temp" / "good_tool.py")
    db.add_safe_entry(db_path, "good_tool.py", safe_path, now=1000.0)

    # Seed an old sample (>24h ago) that must be purged
    db.ingest_snapshot(
        db_path,
        processes=[
            {
                "pid": 10,
                "create_time": 10.0,
                "name": "old_high",
                "cpu": 12.0,
                "score": 10,
                "tier": "Normal",
                "status": "scored",
                "reasons": [],
            }
        ],
        startup_entries=[],
        now=1000.0,
    )
    assert len(db.list_samples(db_path)) == 1

    # New ingest 25 hours later: old sample deleted, <=5% normal not saved, safe-listed becomes Safe
    now = 1000.0 + 25 * 3600.0
    stats = db.ingest_snapshot(
        db_path,
        processes=[
            {
                "pid": 11,
                "create_time": 11.0,
                "name": "idle_app",
                "effective_path": "/usr/bin/idle_app",
                "cpu": 2.0,
                "score": 0,
                "tier": "Normal",
                "status": "scored",
                "reasons": [],
            },
            {
                "pid": 12,
                "create_time": 12.0,
                "name": "good_tool.py",
                "effective_path": safe_path,
                "cpu": 80.0,
                "score": 40,
                "tier": "Suspicious",
                "status": "scored",
                "reasons": ["High CPU"],
            },
            {
                "pid": 13,
                "create_time": 13.0,
                "name": "good_tool.py",
                "effective_path": str(ROOT / "other_dir" / "good_tool.py"),
                "cpu": 25.0,
                "score": 35,
                "tier": "Suspicious",
                "status": "scored",
                "reasons": ["Flagged"],
            },
        ],
        startup_entries=[],
        now=now,
    )
    assert stats["samples_saved"] == 1  # only pid 13 (>5% & flagged)
    samples = db.list_samples(db_path)
    assert len(samples) == 1
    assert samples[0]["pid"] == 13

    procs = {p["pid"]: p for p in db.list_processes(db_path)}
    assert procs[12]["status"] == "safe"
    assert procs[12]["tier"] == "Safe"
    assert procs[13]["tier"] == "Suspicious"  # different path, NOT safe-listed


def test_agent_bounded_queue_and_backend_down_resilience(tmp_path):
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    cfg["backend_port"] = 59999  # unreachable port
    cfg["data_dir"] = str(tmp_path / "data")
    agent = MineWatchAgent(
        config=cfg,
        project_root=ROOT,
        include_os_startup=False,
        queue_size=2,
    )
    agent.enqueue_snapshot({"seq": 1})
    agent.enqueue_snapshot({"seq": 2})
    agent.enqueue_snapshot({"seq": 3})  # drops oldest (seq 1)
    assert agent.send_queue.qsize() == 2
    assert agent.send_queue.get_nowait()["seq"] == 2
    assert agent.send_queue.get_nowait()["seq"] == 3
    assert agent._http_json("POST", "/api/agent/ingest", {"processes": []}) is None
