"""MineWatch endpoint agent: sampling loop, bounded sender queue, and safe command execution."""

from __future__ import annotations

import json
import os
import queue
import signal
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import psutil

from agent.network_monitor import NetworkMonitor
from agent.process_monitor import ProcessMonitor, is_worker_of, resolve_effective_path
from agent.scoring import get_effective_settings, is_protected_process, score_process
from agent.startup_monitor import StartupMonitor

DEFAULT_ROOT = Path(__file__).resolve().parent.parent


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(config_path) if config_path else DEFAULT_ROOT / "config.json"
    return json.loads(path.read_text(encoding="utf-8"))


def execute_terminate_command(
    cmd: dict[str, Any],
    protected_pids: set[int] | list[int] | None = None,
    now: float | None = None,
    grace_seconds: float = 5.0,
) -> tuple[str, str]:
    """Safely verify identity (PID + name + start time) and terminate a process."""
    ts = time.time() if now is None else float(now)
    if ts > float(cmd.get("expires_at", 0.0)):
        return "expired", "Confirmation expired (>2 min)"

    pid = int(cmd["pid"])
    expected_proc_name = (cmd.get("process_name") or cmd.get("name") or "").strip()
    expected_eff_path = (cmd.get("effective_path") or "").strip()
    expected_ctime = float(cmd.get("create_time") or 0.0)

    all_protected = set(int(p) for p in (protected_pids or ()))
    all_protected.update({os.getpid(), os.getppid()})

    is_prot, prot_reason = is_protected_process(
        pid, expected_proc_name, expected_eff_path, all_protected
    )
    if is_prot:
        return "rejected", prot_reason

    try:
        proc = psutil.Process(pid)
        live_name = proc.name()
        live_ctime = float(proc.create_time())
        try:
            live_exe = proc.exe() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            live_exe = ""
        try:
            live_cmd = proc.cmdline() or []
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            live_cmd = []
        try:
            live_cwd = proc.cwd()
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            live_cwd = None
    except psutil.NoSuchProcess:
        return "failed", f"Process PID {pid} no longer exists"
    except psutil.AccessDenied:
        return "failed", f"Access denied inspecting PID {pid}"

    if live_name.lower() != expected_proc_name.lower() or abs(live_ctime - expected_ctime) > 1.0:
        return (
            "rejected",
            f"PID reuse detected for PID {pid}: expected {expected_proc_name}@{expected_ctime:.2f}, "
            f"found {live_name}@{live_ctime:.2f}",
        )

    live_eff_path = resolve_effective_path(live_exe, live_cmd, live_cwd)
    is_prot_live, prot_reason_live = is_protected_process(
        pid, live_name, live_eff_path, all_protected, exe=live_exe
    )
    if is_prot_live:
        return "rejected", prot_reason_live

    # Remember helper processes first, so they are stopped together with their parent.
    helpers = []
    try:
        for child in proc.children(recursive=True):
            try:
                if child.pid not in all_protected and is_worker_of(child.cmdline(), live_cmd, live_exe or live_name):
                    helpers.append(child)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

    try:
        proc.terminate()
        for child in helpers:
            try:
                child.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except psutil.NoSuchProcess:
        return "completed", f"Process PID {pid} exited during termination"
    except psutil.AccessDenied:
        return "failed", f"Access denied terminating PID {pid}"

    try:
        proc.wait(timeout=grace_seconds)
        return "completed", f"Process PID {pid} ({live_name}) terminated gracefully"
    except psutil.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
            return "completed", f"Process PID {pid} ({live_name}) force-killed after {grace_seconds:.0f}s"
        except psutil.NoSuchProcess:
            return "completed", f"Process PID {pid} exited before force kill"
        except (psutil.AccessDenied, psutil.TimeoutExpired) as exc:
            try:
                # Linux: an exited process stays as a "zombie" until its parent collects it.
                if proc.status() == psutil.STATUS_ZOMBIE:
                    return "completed", f"Process PID {pid} ({live_name}) terminated"
            except psutil.NoSuchProcess:
                return "completed", f"Process PID {pid} ({live_name}) terminated"
            return "failed", f"Force kill failed for PID {pid}: {exc}"


class MineWatchAgent:
    """Collects process/network/startup telemetry and communicates with backend asynchronously."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        project_root: str | Path | None = None,
        include_os_startup: bool = True,
        queue_size: int = 10,
    ) -> None:
        self.root = Path(project_root) if project_root else DEFAULT_ROOT
        self.config = config if config is not None else load_config(self.root / "config.json")
        self.eff = get_effective_settings(self.config)

        data_dir = Path(self.config.get("data_dir", "data"))
        if not data_dir.is_absolute():
            data_dir = self.root / data_dir
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)

        lab_startup = Path(self.config.get("lab_startup_dir", "lab_startup"))
        if not lab_startup.is_absolute():
            lab_startup = self.root / lab_startup

        self.process_monitor = ProcessMonitor(self.eff["history_size"])
        self.network_monitor = NetworkMonitor(resolve_hostnames=False)
        self.startup_monitor = StartupMonitor(
            lab_startup,
            baseline_file=self.data_dir / "startup_baseline.json",
            include_os_locations=include_os_startup,
        )

        self.backend_url = f"http://127.0.0.1:{int(self.config.get('backend_port', 5050))}"
        self.send_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(1, queue_size))
        self._stop_event = threading.Event()
        self._sender_thread: threading.Thread | None = None
        self._known_backend_pids: set[int] = set()

    def _read_token(self) -> str:
        token_file = self.data_dir / "agent_token"
        if token_file.is_file():
            return token_file.read_text(encoding="utf-8").strip()
        return ""

    def _http_json(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any] | None:
        token = self._read_token()
        headers = {"X-MineWatch-Token": token}
        data_bytes = None
        if payload is not None:
            data_bytes = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.backend_url}{path}",
            data=data_bytes,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def collect_once(self) -> dict[str, Any]:
        """Run one monitoring sweep across processes, connections, and startup entries."""
        procs = self.process_monitor.sample_all()
        conns_by_pid = self.network_monitor.sample_connections()
        startup_entries = self.startup_monitor.scan()

        enriched: list[dict[str, Any]] = []
        for p in procs:
            pid = int(p["pid"])
            p_conns = list(conns_by_pid.get(pid, []))
            for worker_pid in p.get("worker_pids", []):
                p_conns.extend(conns_by_pid.get(worker_pid, []))
            p["connections"] = p_conns
            if p.get("unreadable"):
                p["new_startup_match"] = False
            else:
                p["new_startup_match"] = self.startup_monitor.matches_new_entry(
                    p.get("effective_path", ""), startup_entries
                )
            scored = score_process(p, self.eff, project_root=str(self.root))
            enriched.append(
                {
                    "pid": pid,
                    "create_time": p.get("create_time", 0.0),
                    "name": p.get("name", f"pid_{pid}"),
                    "process_name": p.get("process_name", p.get("name", "")),
                    "effective_path": p.get("effective_path", ""),
                    "exe": p.get("exe", ""),
                    "parent_name": p.get("parent_name", ""),
                    "ppid": p.get("ppid", 0),
                    "cpu": p.get("cpu", 0.0),
                    "connections": p_conns,
                    "score": scored["score"],
                    "tier": scored["tier"],
                    "status": scored["status"],
                    "reasons": scored["reasons"],
                }
            )

        return {
            "agent_pid": os.getpid(),
            "agent_ppid": os.getppid(),
            "processes": enriched,
            "startup_entries": startup_entries,
        }

    def enqueue_snapshot(self, snapshot: dict[str, Any]) -> None:
        if self.send_queue.full():
            try:
                self.send_queue.get_nowait()
            except queue.Empty:
                pass
        try:
            self.send_queue.put_nowait(snapshot)
        except queue.Full:
            pass

    def _process_pending_commands(self) -> None:
        resp = self._http_json("GET", "/api/agent/commands")
        if not resp:
            return
        protected = set(resp.get("protected_pids") or []) | self._known_backend_pids
        for cmd in resp.get("commands") or []:
            if cmd.get("action") != "terminate":
                continue
            status, result = execute_terminate_command(cmd, protected_pids=protected)
            self._http_json(
                "POST",
                f"/api/agent/commands/{int(cmd['id'])}/result",
                {"status": status, "result": result},
            )

    def _sender_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snapshot = self.send_queue.get(timeout=0.5)
                resp = self._http_json("POST", "/api/agent/ingest", snapshot)
                if resp:
                    if resp.get("backend_pid"):
                        self._known_backend_pids.add(int(resp["backend_pid"]))
                    if resp.get("backend_ppid"):
                        self._known_backend_pids.add(int(resp["backend_ppid"]))
            except queue.Empty:
                pass
            except Exception:
                pass

            try:
                self._process_pending_commands()
            except Exception:
                pass

    def start_sender(self) -> None:
        if self._sender_thread and self._sender_thread.is_alive():
            return
        self._stop_event.clear()
        self._sender_thread = threading.Thread(target=self._sender_loop, daemon=True)
        self._sender_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sender_thread and self._sender_thread.is_alive():
            self._sender_thread.join(timeout=2.0)

    def run_forever(self) -> None:
        self.start_sender()
        interval = self.eff["sample_interval_seconds"]
        while not self._stop_event.is_set():
            t0 = time.monotonic()
            try:
                snapshot = self.collect_once()
                self.enqueue_snapshot(snapshot)
            except Exception:
                pass
            elapsed = time.monotonic() - t0
            wait_time = max(0.2, interval - elapsed)
            self._stop_event.wait(timeout=wait_time)


def main() -> None:
    agent = MineWatchAgent()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        agent.stop()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        agent.run_forever()
    finally:
        agent.stop()


if __name__ == "__main__":
    main()
