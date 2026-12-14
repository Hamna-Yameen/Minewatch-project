"""Phase 4 end-to-end test: start pool, backend, agent, run simulator, detect Likely miner, terminate, shut down."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def _api(base_url: str, path: str, token: str, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"X-MineWatch-Token": token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _terminate_tree(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        p = psutil.Process(proc.pid)
        for child in p.children(recursive=True):
            try:
                child.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        p.terminate()
        p.wait(timeout=4)
    except (psutil.NoSuchProcess, psutil.TimeoutExpired):
        try:
            proc.kill()
        except OSError:
            pass


def test_end_to_end_detect_and_terminate(tmp_path):
    # Create an isolated project folder WITH SPACES to verify path handling
    work_dir = tmp_path / "MineWatch E2E Folder"
    work_dir.mkdir(parents=True)
    data_dir = work_dir / "data"
    data_dir.mkdir(parents=True)

    backend_port = _free_port()
    pool_port = _free_port()

    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    cfg["backend_port"] = backend_port
    cfg["pool_port"] = pool_port
    cfg["suspicious_ports"] = list(set(cfg.get("suspicious_ports", [3333])) | {pool_port})
    cfg["sample_interval_seconds"] = 2
    cfg["demo_mode"] = True
    cfg["data_dir"] = str(data_dir)
    cfg["temp_dirs"] = [str(ROOT / "lab_temp")]
    cfg["lab_startup_dir"] = str(ROOT / "lab_startup")

    cfg_file = work_dir / "config.json"
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    # Runner scripts pointing to our isolated config.json
    pool_proc = None
    backend_proc = None
    agent_proc = None
    sim_proc = None
    log_files = []

    def _log(name: str):
        fh = open(work_dir / f"{name}.log", "w", encoding="utf-8")
        log_files.append(fh)
        return fh

    try:
        pool_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "simulator" / "fake_pool.py"), "--port", str(pool_port)],
            cwd=str(ROOT),
            stdout=_log("pool"),
            stderr=subprocess.STDOUT,
        )

        backend_code = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); "
            "from backend.app import create_app; "
            "cfg = json.load(open(sys.argv[2], encoding='utf-8')); "
            "app = create_app(config=cfg, project_root=sys.argv[1]); "
            "app.run(host='127.0.0.1', port=int(cfg['backend_port']), debug=False, use_reloader=False, threaded=True)"
        )
        backend_proc = subprocess.Popen(
            [sys.executable, "-c", backend_code, str(ROOT), str(cfg_file)],
            cwd=str(ROOT),
            stdout=_log("backend"),
            stderr=subprocess.STDOUT,
        )

        # Wait for token & backend readiness
        token_file = data_dir / "agent_token"
        base_url = f"http://127.0.0.1:{backend_port}"
        token = ""
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            assert backend_proc.poll() is None, "Backend exited early"
            if token_file.is_file():
                token = token_file.read_text(encoding="utf-8").strip()
                try:
                    code, _ = _api(base_url, "/api/overview", token)
                    if code == 200:
                        break
                except OSError:
                    pass
            time.sleep(0.25)
        assert token, "Agent token was not generated"

        agent_code = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); "
            "from agent.agent import MineWatchAgent; "
            "cfg = json.load(open(sys.argv[2], encoding='utf-8')); "
            "ag = MineWatchAgent(config=cfg, project_root=sys.argv[1], include_os_startup=False); "
            "ag.run_forever()"
        )
        agent_proc = subprocess.Popen(
            [sys.executable, "-c", agent_code, str(ROOT), str(cfg_file)],
            cwd=str(ROOT),
            stdout=_log("agent"),
            stderr=subprocess.STDOUT,
        )

        # Start harmless simulator from lab_temp/
        sim_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "lab_temp" / "temp_miner.py"),
                "--cpu",
                "40",
                "--max-minutes",
                "2",
                "--pool-port",
                str(pool_port),
            ],
            cwd=str(ROOT),
            stdout=_log("sim"),
            stderr=subprocess.STDOUT,
        )

        # Wait until simulator is scored as "Likely miner"
        sim_pid = sim_proc.pid
        detected = None
        detect_deadline = time.monotonic() + 25.0
        while time.monotonic() < detect_deadline:
            assert sim_proc.poll() is None, "Simulator exited prematurely"
            code, data = _api(base_url, "/api/processes", token)
            if code == 200:
                for p in data.get("processes", []):
                    if int(p["pid"]) == sim_pid and p.get("tier") == "Likely miner":
                        detected = p
                        break
            if detected:
                break
            time.sleep(1.0)

        assert detected is not None, "Simulator was not detected as Likely miner"
        assert detected["score"] >= 60

        # Request termination and confirm
        code, term_resp = _api(base_url, f"/api/processes/{sim_pid}/terminate", token, method="POST")
        assert code == 201
        cmd_id = term_resp["command"]["id"]

        code, conf_resp = _api(base_url, f"/api/commands/{cmd_id}/confirm", token, method="POST")
        assert code == 200
        assert conf_resp["command"]["status"] == "pending"

        # Wait for agent to execute termination and simulator to exit
        term_deadline = time.monotonic() + 15.0
        cmd_done = None
        while time.monotonic() < term_deadline:
            _, cmds_resp = _api(base_url, "/api/commands", token)
            for c in cmds_resp.get("commands", []):
                if int(c["id"]) == cmd_id and c["status"] in ("completed", "failed", "rejected"):
                    cmd_done = c
                    break
            if cmd_done:
                break
            time.sleep(0.5)

        assert cmd_done is not None
        assert cmd_done["status"] == "completed"
        sim_proc.wait(timeout=5)
        assert sim_proc.poll() is not None
    finally:
        _terminate_tree(sim_proc)
        _terminate_tree(agent_proc)
        _terminate_tree(backend_proc)
        _terminate_tree(pool_proc)
        for fh in log_files:
            try:
                fh.close()
            except OSError:
                pass
