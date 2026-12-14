"""MineWatch portable launcher: manages .venv, checks health/ports, starts pool/backend/agent."""

from __future__ import annotations

import atexit
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent


def fail(reason: str, fix: str) -> None:
    print("", file=sys.stderr)
    print(f"[MineWatch Error] {reason}", file=sys.stderr)
    print(f"[How to Fix]      {fix}", file=sys.stderr)
    print("", file=sys.stderr)
    sys.exit(1)


def _venv_dir() -> Path:
    return PROJECT_ROOT / ".venv"


def _venv_python(venv_dir: Path) -> Path:
    if sys.platform == "win32":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _is_running_in_project_venv() -> bool:
    vdir = _venv_dir().resolve()
    try:
        return Path(sys.prefix).resolve() == vdir
    except OSError:
        return False


def _is_venv_healthy(venv_dir: Path) -> bool:
    vpy = _venv_python(venv_dir)
    marker = venv_dir / ".minewatch_root"
    cfg = venv_dir / "pyvenv.cfg"
    if not vpy.is_file() or not cfg.is_file() or not marker.is_file():
        return False
    try:
        recorded_root = marker.read_text(encoding="utf-8").strip()
        if Path(recorded_root).resolve() != PROJECT_ROOT.resolve():
            return False
    except OSError:
        return False

    try:
        res = subprocess.run(
            [str(vpy), "-c", "import sys, psutil, flask; assert sys.version_info >= (3, 10)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        return res.returncode == 0
    except OSError:
        return False


def ensure_venv_and_reexec() -> None:
    if sys.version_info < (3, 10):
        fail(
            f"Python {sys.version.split()[0]} is too old (Python 3.10+ required).",
            "Install Python 3.10+ from https://www.python.org/downloads/ (Windows) or 'sudo apt install python3' (Ubuntu).",
        )

    vdir = _venv_dir()
    if _is_running_in_project_venv() and _is_venv_healthy(vdir):
        return

    if not _is_venv_healthy(vdir):
        if vdir.exists():
            print("Existing .venv is missing packages, broken, or moved. Rebuilding .venv...")
            shutil.rmtree(vdir, ignore_errors=True)
        print("Creating virtual environment in .venv...")
        res = subprocess.run([sys.executable, "-m", "venv", str(vdir)])
        if res.returncode != 0:
            fail(
                "Could not create virtual environment (.venv).",
                "On Ubuntu run: sudo apt update && sudo apt install -y python3-venv python3-pip",
            )
        vpy = _venv_python(vdir)
        req_file = PROJECT_ROOT / "requirements.txt"
        print("Installing required packages (psutil, Flask)...")
        pip_res = subprocess.run(
            [str(vpy), "-m", "pip", "install", "-r", str(req_file)]
        )
        if pip_res.returncode != 0:
            shutil.rmtree(vdir, ignore_errors=True)
            fail(
                "Failed to install required Python packages (psutil, Flask).",
                "First-time setup requires an internet connection. Reconnect and run Start MineWatch again.",
            )
        (vdir / ".minewatch_root").write_text(str(PROJECT_ROOT.resolve()), encoding="utf-8")

    vpy = _venv_python(vdir)
    if not _is_running_in_project_venv():
        rc = subprocess.call([str(vpy), str(PROJECT_ROOT / "run.py"), *sys.argv[1:]], cwd=str(PROJECT_ROOT))
        sys.exit(rc)


def _load_config() -> dict[str, Any]:
    cfg_path = PROJECT_ROOT / "config.json"
    if not cfg_path.is_file():
        fail("config.json is missing.", "Restore config.json from the MineWatch repository.")
    try:
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        fail(f"config.json is invalid JSON: {exc}", "Fix syntax errors in config.json.")


def _check_port_free(port: int, name: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", int(port)))
    except OSError:
        fail(
            f"Port {port} required for {name} is already in use.",
            f"Close the other application using port {port} or change it in config.json.",
        )
    finally:
        s.close()


def _acquire_single_instance_lock(lock_file: Path) -> None:
    import psutil

    lock_file.parent.mkdir(parents=True, exist_ok=True)
    if lock_file.is_file():
        try:
            info = json.loads(lock_file.read_text(encoding="utf-8"))
            old_pid = int(info.get("pid", 0))
        except (OSError, ValueError):
            old_pid = 0
        if old_pid and old_pid != os.getpid() and psutil.pid_exists(old_pid):
            try:
                cmd = " ".join(psutil.Process(old_pid).cmdline())
                if "run.py" in cmd:
                    fail(
                        f"MineWatch is already running (PID {old_pid}).",
                        "Use the already open MineWatch window, or close it before starting a new copy.",
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

    lock_file.write_text(json.dumps({"pid": os.getpid(), "started_at": time.time()}), encoding="utf-8")


def _tail_log(log_path: Path, lines: int = 20) -> str:
    if not log_path.is_file():
        return "(no log output)"
    try:
        content = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        return "\n".join(content[-lines:]) if content else "(log empty)"
    except OSError:
        return "(unable to read log)"


def _wait_for_backend(port: int, agent_token: str, backend_proc: subprocess.Popen[Any], log_path: Path, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/overview"
    while time.monotonic() < deadline:
        if backend_proc.poll() is not None:
            fail(
                f"Backend stopped unexpectedly (exit code {backend_proc.returncode}).\nLast log lines:\n{_tail_log(log_path)}",
                "Check data/logs/backend.log for details.",
            )
        req = urllib.request.Request(url, headers={"X-MineWatch-Token": agent_token})
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.3)
    fail(
        f"Backend did not respond on 127.0.0.1:{port} within {timeout:.0f}s.\nLast log lines:\n{_tail_log(log_path)}",
        "Check data/logs/backend.log for errors.",
    )


def _stop_simulators(project_root: Path) -> None:
    """Stop only the simulator processes that belong to THIS MineWatch folder."""
    import psutil

    root_norm = os.path.normcase(str(project_root.resolve()))
    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            if proc.pid == os.getpid():
                continue
            argv = proc.info.get("cmdline") or []
            if not any(os.path.basename(a) in ("miner_sim.py", "temp_miner.py") for a in argv):
                continue
            cmd_norm = os.path.normcase(" ".join(argv))
            belongs = root_norm in cmd_norm
            if not belongs:
                try:
                    belongs = os.path.normcase(proc.cwd()).startswith(root_norm)
                except (psutil.AccessDenied, OSError):
                    belongs = False
            if not belongs:
                continue
            for child in proc.children(recursive=True):
                try:
                    child.terminate()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            proc.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


def _terminate_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)
    except OSError:
        pass


def _open_app_window(url: str) -> None:
    """Open the dashboard as its own app window with Edge or Chrome, else the default browser."""
    if sys.platform == "win32":
        for base in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
            for tail in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
                exe = Path(os.environ.get(base, "")) / tail
                if os.environ.get(base) and exe.is_file():
                    subprocess.Popen([str(exe), f"--app={url}"])
                    return
    webbrowser.open(url)


def main() -> None:
    ensure_venv_and_reexec()

    # Running inside healthy .venv with Python 3.10+, psutil, and Flask
    try:
        import psutil  # noqa: F401
        import flask  # noqa: F401
    except ImportError as exc:
        fail(f"Missing required dependency: {exc}", "Delete .venv and re-run Start MineWatch.")

    no_browser = "--no-browser" in sys.argv
    cfg = _load_config()
    backend_port = int(cfg.get("backend_port", 5050))
    pool_port = int(cfg.get("pool_port", 3333))

    data_dir = Path(cfg.get("data_dir", "data"))
    if not data_dir.is_absolute():
        data_dir = PROJECT_ROOT / data_dir
    logs_dir = data_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    lock_file = data_dir / "minewatch.lock"

    _acquire_single_instance_lock(lock_file)
    _check_port_free(pool_port, "fake pool")
    _check_port_free(backend_port, "backend server")

    # Fresh one-time launch key per run
    launch_key_file = data_dir / "launch_key"
    if launch_key_file.is_file():
        launch_key_file.unlink()

    sys.path.insert(0, str(PROJECT_ROOT))
    from backend.app import init_auth_secrets

    agent_token, launch_key = init_auth_secrets(data_dir)
    quit_flag = data_dir / "quit.flag"
    quit_flag.unlink(missing_ok=True)

    children: list[tuple[str, subprocess.Popen[Any], Path, Any]] = []
    shutting_down = False

    def shutdown_all(*_args: Any) -> None:
        nonlocal shutting_down
        if shutting_down:
            return
        shutting_down = True
        for _, proc, _, fh in reversed(children):
            _terminate_proc(proc)
            try:
                fh.close()
            except OSError:
                pass
        _stop_simulators(PROJECT_ROOT)
        if lock_file.is_file():
            try:
                lock_file.unlink()
            except OSError:
                pass

    atexit.register(shutdown_all)
    signal.signal(signal.SIGINT, lambda *a: sys.exit(0))
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))

    if sys.platform == "win32":
        try:
            import ctypes
            CTRL_HANDLER = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

            def _win_ctrl(_ctrl_type: int) -> bool:
                shutdown_all()
                return False

            _keep_ref = CTRL_HANDLER(_win_ctrl)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(_keep_ref, True)
        except Exception:
            pass

    try:
        pool_log = logs_dir / "pool.log"
        pool_fh = open(pool_log, "w", encoding="utf-8")
        pool_proc = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "simulator" / "fake_pool.py")],
            cwd=str(PROJECT_ROOT),
            stdout=pool_fh,
            stderr=subprocess.STDOUT,
        )
        children.append(("Fake Pool", pool_proc, pool_log, pool_fh))

        backend_log = logs_dir / "backend.log"
        backend_fh = open(backend_log, "w", encoding="utf-8")
        backend_proc = subprocess.Popen(
            [sys.executable, "-m", "backend.app"],
            cwd=str(PROJECT_ROOT),
            stdout=backend_fh,
            stderr=subprocess.STDOUT,
        )
        children.append(("Backend", backend_proc, backend_log, backend_fh))

        _wait_for_backend(backend_port, agent_token, backend_proc, backend_log)

        agent_log = logs_dir / "agent.log"
        agent_fh = open(agent_log, "w", encoding="utf-8")
        agent_proc = subprocess.Popen(
            [sys.executable, "-m", "agent.agent"],
            cwd=str(PROJECT_ROOT),
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
        )
        children.append(("Agent", agent_proc, agent_log, agent_fh))

        dashboard_url = f"http://127.0.0.1:{backend_port}/?key={launch_key}"
        print("MineWatch is running!")
        if no_browser:
            print(f"Open this secure one-time link in your browser:\n  {dashboard_url}")
        else:
            print("The dashboard opens automatically in its own window (secure one-time link).")
            print("If you close that window by mistake: close this window and start MineWatch again.")
        print("Close this window (or press Ctrl+C) to stop MineWatch and all simulators.")
        if not no_browser:
            _open_app_window(dashboard_url)

        while not shutting_down and not quit_flag.exists():
            for name, proc, log_path, _ in children:
                rc = proc.poll()
                if rc is not None:
                    tail = _tail_log(log_path)
                    shutdown_all()
                    fail(
                        f"{name} stopped unexpectedly (exit code {rc}).\nLast log lines:\n{tail}",
                        f"Inspect {log_path.relative_to(PROJECT_ROOT)} for details.",
                    )
            time.sleep(0.5)
    finally:
        shutdown_all()


if __name__ == "__main__":
    main()
