"""Flask backend for MineWatch (127.0.0.1 only, Host/Origin checks, cookie & token auth)."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, make_response, redirect, request, send_from_directory

from agent.scoring import get_effective_settings, is_protected_process
import psutil

from backend import db
from backend.lab import SCENARIOS, LabManager

DEFAULT_ROOT = Path(__file__).resolve().parent.parent


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(config_path) if config_path else DEFAULT_ROOT / "config.json"
    return json.loads(path.read_text(encoding="utf-8"))


def init_auth_secrets(data_dir: Path) -> tuple[str, str]:
    """Ensure agent token and one-time launch key exist in data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    agent_token_file = data_dir / "agent_token"
    if agent_token_file.is_file():
        agent_token = agent_token_file.read_text(encoding="utf-8").strip()
    else:
        agent_token = secrets.token_urlsafe(32)
        agent_token_file.write_text(agent_token, encoding="utf-8")
        try:
            os.chmod(agent_token_file, 0o600)
        except OSError:
            pass

    launch_key_file = data_dir / "launch_key"
    if launch_key_file.is_file():
        launch_key = launch_key_file.read_text(encoding="utf-8").strip()
    else:
        launch_key = secrets.token_urlsafe(32)
        launch_key_file.write_text(launch_key, encoding="utf-8")
        try:
            os.chmod(launch_key_file, 0o600)
        except OSError:
            pass

    return agent_token, launch_key


def create_app(
    config: dict[str, Any] | None = None,
    project_root: str | Path | None = None,
    db_path: str | Path | None = None,
    agent_token: str | None = None,
    one_time_key: str | None = None,
) -> Flask:
    root = Path(project_root) if project_root else DEFAULT_ROOT
    cfg = config if config is not None else load_config(root / "config.json")
    data_dir = Path(cfg.get("data_dir", "data"))
    if not data_dir.is_absolute():
        data_dir = root / data_dir
    data_dir.mkdir(parents=True, exist_ok=True)

    resolved_db = Path(db_path) if db_path else data_dir / "minewatch.db"
    db.init_db(resolved_db)

    disk_agent_token, disk_launch_key = init_auth_secrets(data_dir)
    active_agent_token = agent_token or disk_agent_token
    active_launch_key = one_time_key or disk_launch_key

    dashboard_dir = root / "dashboard"
    lab = LabManager(root, data_dir)
    psutil.cpu_percent(interval=None)  # first call only sets the starting point

    app = Flask(__name__, static_folder=None)
    app.json.sort_keys = False  # keep the test cards in their intended order
    app.config["PROJECT_ROOT"] = str(root)
    app.config["CONFIG"] = cfg
    app.config["EFFECTIVE"] = get_effective_settings(cfg)
    app.config["DB_PATH"] = str(resolved_db)
    app.config["DATA_DIR"] = str(data_dir)
    app.config["AGENT_TOKEN"] = active_agent_token
    app.config["ONE_TIME_KEY"] = active_launch_key
    app.config["ONE_TIME_KEY_USED"] = False
    app.config["SESSIONS"] = set()
    app.config["AGENT_STATUS"] = {
        "online": False,
        "last_seen": None,
        "agent_pid": None,
        "agent_ppid": None,
        "backend_pid": os.getpid(),
        "backend_ppid": os.getppid(),
    }

    port = int(cfg.get("backend_port", 5050))
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", "127.0.0.1", "localhost"}
    allowed_origins = {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        "http://127.0.0.1",
        "http://localhost",
    }

    def _protected_pids() -> set[int]:
        st = app.config["AGENT_STATUS"]
        pids = {os.getpid(), os.getppid()}
        for key in ("agent_pid", "agent_ppid", "backend_pid", "backend_ppid"):
            val = st.get(key)
            if val:
                pids.add(int(val))
        return pids

    def _has_valid_agent_token() -> bool:
        header = request.headers.get("X-MineWatch-Token", "")
        if not header:
            auth = request.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                header = auth[7:].strip()
        if not header:
            return False
        return hmac.compare_digest(header, app.config["AGENT_TOKEN"])

    def _has_valid_session() -> bool:
        sid = request.cookies.get("minewatch_session", "")
        return bool(sid and sid in app.config["SESSIONS"])

    def _is_authenticated() -> bool:
        return _has_valid_session() or _has_valid_agent_token()

    @app.before_request
    def _security_checks():
        host = (request.host or "").lower()
        if host not in allowed_hosts:
            return jsonify({"error": "Forbidden Host header"}), 403
        origin = request.headers.get("Origin")
        if origin is not None and origin.lower() not in allowed_origins:
            return jsonify({"error": "Forbidden Origin header"}), 403

        # Allow one-time key exchange only on GET /
        if request.path == "/" and request.method == "GET":
            return None

        if not _is_authenticated():
            return jsonify({"error": "Authentication required"}), 401
        return None

    @app.get("/")
    def index():
        key = request.args.get("key", "")
        if key:
            expected = app.config["ONE_TIME_KEY"]
            if not app.config["ONE_TIME_KEY_USED"] and expected and hmac.compare_digest(key, expected):
                app.config["ONE_TIME_KEY_USED"] = True
                launch_file = Path(app.config["DATA_DIR"]) / "launch_key"
                if launch_file.is_file():
                    try:
                        launch_file.unlink()
                    except OSError:
                        pass
                session_id = secrets.token_urlsafe(32)
                app.config["SESSIONS"].add(session_id)
                resp = make_response(redirect("/"))
                resp.set_cookie(
                    "minewatch_session",
                    session_id,
                    httponly=True,
                    samesite="Strict",
                    path="/",
                )
                return resp
            return make_response("This launch link was already used. Close MineWatch and start it again to get a new secure link.", 401)

        if not _is_authenticated():
            return make_response(
                "Authentication required. This dashboard opens only from the MineWatch launcher (secure one-time link). Close MineWatch and start it again with Start MineWatch.bat.",
                401,
            )

        index_file = dashboard_dir / "index.html"
        if not index_file.is_file():
            return make_response("Dashboard not installed.", 404)
        return send_from_directory(str(dashboard_dir), "index.html")

    @app.get("/static/<path:filename>")
    def dashboard_static(filename: str):
        if not dashboard_dir.is_dir():
            return jsonify({"error": "Dashboard assets missing"}), 404
        return send_from_directory(str(dashboard_dir), filename)

    @app.get("/api/overview")
    def api_overview():
        procs = db.list_processes(app.config["DB_PATH"])
        counts = {
            "total": len(procs),
            "normal": sum(1 for p in procs if p["tier"] == "Normal"),
            "suspicious": sum(1 for p in procs if p["tier"] == "Suspicious"),
            "likely_miner": sum(1 for p in procs if p["tier"] == "Likely miner"),
            "unscored": sum(1 for p in procs if p["status"] == "unscored"),
            "safe": sum(1 for p in procs if p["status"] == "safe"),
        }
        st = dict(app.config["AGENT_STATUS"])
        interval = app.config["EFFECTIVE"]["sample_interval_seconds"]
        if st["last_seen"] is not None:
            st["online"] = (time.time() - float(st["last_seen"])) <= max(15, interval * 3)
        top_procs = procs[:15]
        samples = db.list_samples(app.config["DB_PATH"], limit=120)
        return jsonify(
            {
                "counts": counts,
                "agent_status": st,
                "effective_settings": app.config["EFFECTIVE"],
                "top_processes": top_procs,
                "samples": samples,
            }
        )

    @app.get("/api/lab")
    def api_lab():
        running = lab.state()
        if running:
            running["process"] = db.get_process(app.config["DB_PATH"], running["pid"])
        return jsonify({"scenarios": SCENARIOS, "running": running, "system_cpu": psutil.cpu_percent(interval=None)})

    @app.post("/api/lab/launch")
    def api_lab_launch():
        data = request.get_json(silent=True) or {}
        ok, message = lab.launch(str(data.get("scenario", "")))
        return (jsonify({"message": message}), 200) if ok else (jsonify({"error": message}), 409)

    @app.post("/api/lab/stop")
    def api_lab_stop():
        lab.stop()
        return jsonify({"message": "Test stopped"})

    @app.post("/api/quit")
    def api_quit():
        lab.stop()
        (data_dir / "quit.flag").write_text("quit", encoding="utf-8")
        return jsonify({"message": "MineWatch is closing"})

    @app.get("/api/processes")
    def api_processes():
        procs = db.list_processes(app.config["DB_PATH"])
        prot_pids = _protected_pids()
        for p in procs:
            is_prot, prot_reason = is_protected_process(
                p["pid"], p["name"], p["effective_path"], prot_pids, exe=p.get("exe", "")
            )
            p["protected"] = is_prot
            p["protected_reason"] = prot_reason
        return jsonify({"processes": procs})

    @app.get("/api/processes/<int:pid>")
    def api_process_detail(pid: int):
        if pid < 0:
            return jsonify({"error": "Invalid PID"}), 400
        proc = db.get_process(app.config["DB_PATH"], pid)
        if not proc:
            return jsonify({"error": "Process not found"}), 404
        prot_pids = _protected_pids()
        is_prot, prot_reason = is_protected_process(
            proc["pid"], proc["name"], proc["effective_path"], prot_pids, exe=proc.get("exe", "")
        )
        proc["protected"] = is_prot
        proc["protected_reason"] = prot_reason
        proc["safe_listed"] = db.is_safe_listed(
            app.config["DB_PATH"], proc["name"], proc["effective_path"]
        )
        return jsonify({"process": proc})

    @app.post("/api/processes/<int:pid>/terminate")
    def api_request_terminate(pid: int):
        if pid <= 0:
            return jsonify({"error": "Invalid PID"}), 400
        proc = db.get_process(app.config["DB_PATH"], pid)
        if not proc:
            return jsonify({"error": "Process not found"}), 404
        prot_pids = _protected_pids()
        is_prot, prot_reason = is_protected_process(
            proc["pid"], proc["name"], proc["effective_path"], prot_pids, exe=proc.get("exe", "")
        )
        if is_prot:
            return jsonify({"error": f"Cannot terminate protected process: {prot_reason}"}), 403

        cmd = db.create_command(
            app.config["DB_PATH"],
            action="terminate",
            pid=proc["pid"],
            name=proc["name"],
            process_name=proc.get("process_name") or proc["name"],
            effective_path=proc["effective_path"],
            create_time=proc["create_time"],
            status="awaiting_confirmation",
            ttl_seconds=120.0,
        )
        return jsonify({"command": cmd}), 201

    @app.post("/api/commands/<int:cmd_id>/confirm")
    def api_confirm_command(cmd_id: int):
        cmd = db.get_command(app.config["DB_PATH"], cmd_id)
        if not cmd:
            return jsonify({"error": "Command not found"}), 404
        prot_pids = _protected_pids()
        is_prot, prot_reason = is_protected_process(
            cmd["pid"], cmd["name"], cmd["effective_path"], prot_pids
        )
        if is_prot:
            db.update_command_result(app.config["DB_PATH"], cmd_id, "rejected", prot_reason)
            return jsonify({"error": f"Protected process: {prot_reason}"}), 403

        ok, msg, updated = db.confirm_command(app.config["DB_PATH"], cmd_id)
        if not ok:
            status_code = 410 if "expired" in msg.lower() else 400
            return jsonify({"error": msg, "command": updated}), status_code
        return jsonify({"command": updated})

    @app.get("/api/commands")
    def api_list_commands():
        return jsonify({"commands": db.list_commands(app.config["DB_PATH"])})

    @app.get("/api/detections")
    def api_detections():
        return jsonify({"detections": db.list_detections(app.config["DB_PATH"])})

    @app.get("/api/startup")
    def api_startup():
        return jsonify({"startup_entries": db.list_startup_entries(app.config["DB_PATH"])})

    @app.get("/api/safe-list")
    def api_safe_list_get():
        return jsonify({"safe_list": db.list_safe_entries(app.config["DB_PATH"])})

    @app.post("/api/safe-list")
    def api_safe_list_add():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON body"}), 400
        name = str(data.get("name") or "").strip()
        full_path = str(data.get("full_path") or "").strip()
        if not name or not full_path or len(name) > 256 or len(full_path) > 1024:
            return jsonify({"error": "Both name and full_path are required"}), 400
        entry_id = db.add_safe_entry(app.config["DB_PATH"], name, full_path)
        return jsonify({"id": entry_id, "name": name, "full_path": db.normalize_path(full_path)}), 201

    @app.delete("/api/safe-list/<int:entry_id>")
    def api_safe_list_delete(entry_id: int):
        removed = db.remove_safe_entry(app.config["DB_PATH"], entry_id)
        if not removed:
            return jsonify({"error": "Safe list entry not found"}), 404
        return jsonify({"deleted": True})

    @app.post("/api/agent/ingest")
    def api_agent_ingest():
        if not _has_valid_agent_token():
            return jsonify({"error": "Agent token required"}), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("processes"), list):
            return jsonify({"error": "Invalid ingest payload"}), 400

        if data.get("agent_pid"):
            app.config["AGENT_STATUS"]["agent_pid"] = int(data["agent_pid"])
        if data.get("agent_ppid"):
            app.config["AGENT_STATUS"]["agent_ppid"] = int(data["agent_ppid"])
        app.config["AGENT_STATUS"]["last_seen"] = time.time()
        app.config["AGENT_STATUS"]["online"] = True

        startup_entries = data.get("startup_entries") or []
        if not isinstance(startup_entries, list):
            return jsonify({"error": "startup_entries must be a list"}), 400

        stats = db.ingest_snapshot(
            app.config["DB_PATH"],
            processes=data["processes"],
            startup_entries=startup_entries,
            sample_save_cpu_threshold=float(cfg.get("sample_save_cpu_threshold", 5.0)),
            sample_retention_hours=float(cfg.get("sample_retention_hours", 24.0)),
        )
        return jsonify(
            {
                "ok": True,
                "stats": stats,
                "backend_pid": os.getpid(),
                "backend_ppid": os.getppid(),
            }
        )

    @app.get("/api/agent/commands")
    def api_agent_commands():
        if not _has_valid_agent_token():
            return jsonify({"error": "Agent token required"}), 401
        cmds = db.list_pending_commands(app.config["DB_PATH"])
        return jsonify({"commands": cmds, "protected_pids": sorted(_protected_pids())})

    @app.post("/api/agent/commands/<int:cmd_id>/result")
    def api_agent_command_result(cmd_id: int):
        if not _has_valid_agent_token():
            return jsonify({"error": "Agent token required"}), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON body"}), 400
        status = str(data.get("status") or "").strip()
        if status not in ("completed", "failed", "rejected", "expired"):
            return jsonify({"error": "Invalid command status"}), 400
        result_msg = str(data.get("result") or "")[:512]
        ok = db.update_command_result(app.config["DB_PATH"], cmd_id, status, result_msg)
        if not ok:
            return jsonify({"error": "Command not found"}), 404
        return jsonify({"ok": True})

    return app


def main() -> None:
    cfg = load_config()
    app = create_app(cfg)
    host = "127.0.0.1"
    port = int(cfg.get("backend_port", 5050))
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
