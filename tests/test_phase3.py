"""Phase 3 tests: dashboard security/assets, fake pool, simulator multiprocessing, and launcher checks."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil

from backend.app import create_app
from simulator.fake_pool import FakePoolServer

ROOT = Path(__file__).resolve().parent.parent


def test_dashboard_assets_no_cdn_and_auth_protected(tmp_path):
    html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html
    assert "/static/chart.umd.min.js" in html
    assert (ROOT / "dashboard" / "chart.umd.min.js").stat().st_size > 50_000

    js = (ROOT / "dashboard" / "app.js").read_text(encoding="utf-8")
    assert "escapeHtml" in js

    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    cfg["data_dir"] = str(tmp_path / "data")
    app = create_app(
        config=cfg,
        project_root=ROOT,
        db_path=tmp_path / "data" / "mw.db",
        agent_token="tok",
        one_time_key="key123",
    )
    client = app.test_client()

    assert client.get("/static/chart.umd.min.js").status_code == 401
    assert client.get("/?key=key123").status_code == 302
    assert client.get("/").status_code == 200
    assert client.get("/static/chart.umd.min.js").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_fake_pool_and_simulator_cleanup():
    # Pick a free ephemeral port for isolated test
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
    probe.close()

    pool = FakePoolServer("127.0.0.1", free_port)
    t = threading.Thread(target=pool.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)

    proc = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "lab_temp" / "temp_miner.py"),
            "--cpu",
            "20",
            "--max-minutes",
            "1",
            "--pool-port",
            str(free_port),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        time.sleep(1.5)
        assert proc.poll() is None
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
        assert len(children) >= 1  # multiprocessing workers spawned
        conns = [c for c in parent.net_connections(kind="inet") if c.raddr and c.raddr.port == free_port]
        assert len(conns) >= 1

        # Terminate parent and verify all worker children also exit
        proc.terminate()
        proc.wait(timeout=5)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not any(c.is_running() for c in children):
                break
            time.sleep(0.1)
        assert not any(c.is_running() for c in children)
    finally:
        if proc.poll() is None:
            proc.kill()
        pool.stop()
        t.join(timeout=2)


def test_launcher_scripts_line_endings_and_entrypoint():
    bat_bytes = (ROOT / "Start MineWatch.bat").read_bytes()
    sh_bytes = (ROOT / "start_minewatch.sh").read_bytes()

    assert b"\r\n" in bat_bytes
    assert b"\r\n" not in sh_bytes
    assert "run.py" in bat_bytes.decode("utf-8")
    assert "run.py" in sh_bytes.decode("utf-8")
