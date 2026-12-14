"""Process sampling and script path resolution for MineWatch."""

from __future__ import annotations

import os
import re
from collections import deque
from typing import Any

import psutil

_INTERPRETER_RE = re.compile(
    r"^(python(\d+(\.\d+)*)?w?|py|node(js)?|bash|sh|zsh|dash|fish|pwsh|powershell|perl|ruby|wscript|cscript)$"
)
_INLINE_FLAGS = {"-c", "-e", "--eval", "-command", "-encodedcommand"}


def _is_interpreter(exe_or_name: str) -> bool:
    if not isinstance(exe_or_name, str):
        return False
    base = (exe_or_name or "").strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return bool(_INTERPRETER_RE.match(base))


def _first_script_arg(cmdline: list[str]) -> str:
    skip_next = False
    for arg in cmdline[1:]:
        if skip_next:
            skip_next = False
            continue
        low = arg.lower()
        if low in _INLINE_FLAGS:
            return ""
        if low in ("-m", "-w", "-x", "-file", "-f"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return ""


def resolve_effective_path(
    exe: str | None,
    cmdline: list[str] | None,
    cwd: str | None = None,
) -> str:
    """Return script path if running under an interpreter, otherwise executable path."""
    exe_str = (exe or "").strip()
    args = list(cmdline or [])
    if not exe_str and args:
        exe_str = args[0]

    if _is_interpreter(exe_str) and len(args) > 1:
        script = _first_script_arg(args)
        if script:
            if cwd and not os.path.isabs(script):
                script = os.path.join(cwd, script)
            return os.path.normpath(script)

    return os.path.normpath(exe_str) if exe_str else ""


def is_worker_of(child_cmd: list[str], parent_cmd: list[str], parent_exe: str) -> bool:
    """True if the child is a helper of an interpreter-run parent, not a separate program."""
    if len(child_cmd) < 2 or len(parent_cmd) < 2 or not _is_interpreter(parent_exe):
        return False
    return "from multiprocessing" in " ".join(child_cmd) or child_cmd[1:] == parent_cmd[1:]


class ProcessMonitor:
    """Samples running processes via psutil and maintains per-process CPU history."""

    def __init__(self, history_size: int) -> None:
        self.history_size = max(1, int(history_size))
        self.num_cpus = psutil.cpu_count(logical=True) or 1
        self._state: dict[tuple[int, float], dict[str, Any]] = {}
        self._group_history: dict[tuple[int, float], deque] = {}

    def sample_all(self) -> list[dict[str, Any]]:
        """Sample all running processes once and return process info dicts."""
        seen_keys: set[tuple[int, float]] = set()
        results: list[dict[str, Any]] = []
        pid_names: dict[int, str] = {}
        raw_entries: list[tuple[psutil.Process, tuple[int, float], dict[str, Any]]] = []

        for proc in psutil.process_iter(["pid", "name", "ppid", "create_time"]):
            try:
                pid = proc.pid
                name = proc.info.get("name") or f"pid_{pid}"
                pid_names[pid] = name
                create_time = float(proc.info.get("create_time") or 0.0)
                key = (pid, create_time)
                seen_keys.add(key)
                raw_entries.append((proc, key, dict(proc.info)))
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                pid = proc.pid
                results.append(
                    {
                        "pid": pid,
                        "name": f"pid_{pid}",
                        "create_time": 0.0,
                        "exe": "",
                        "effective_path": "",
                        "cmdline": [],
                        "ppid": 0,
                        "parent_name": "",
                        "cpu": 0.0,
                        "cpu_history": [],
                        "first_sample": False,
                        "unreadable": True,
                    }
                )

        for proc, key, info in raw_entries:
            pid = key[0]
            name = info.get("name") or f"pid_{pid}"
            entry = self._state.get(key)

            # Collect static process metadata only once per (pid, create_time)
            if entry is None:
                ppid = int(info.get("ppid") or 0)
                parent_name = pid_names.get(ppid, "")
                if not parent_name and ppid > 0:
                    try:
                        parent_name = psutil.Process(ppid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        parent_name = ""

                unreadable = False
                exe = ""
                cmdline: list[str] = []
                cwd: str | None = None

                try:
                    with proc.oneshot():
                        try:
                            exe = proc.exe() or ""
                        except psutil.AccessDenied:
                            if pid > 4:
                                unreadable = True
                        try:
                            cmdline = proc.cmdline() or []
                        except psutil.AccessDenied:
                            if pid > 4 and not exe:
                                unreadable = True
                        if not unreadable and _is_interpreter(exe or name) and len(cmdline) > 1:
                            script_arg = _first_script_arg(cmdline)
                            if script_arg and not os.path.isabs(script_arg):
                                try:
                                    cwd = proc.cwd()
                                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                                    cwd = None
                except (psutil.NoSuchProcess, psutil.ZombieProcess):
                    continue
                except psutil.AccessDenied:
                    unreadable = True

                effective_path = "" if unreadable else resolve_effective_path(exe, cmdline, cwd)
                eff_name = (
                    os.path.basename(effective_path)
                    if effective_path and cmdline and _is_interpreter(exe or name)
                    else name
                )

                entry = {
                    "proc": proc,
                    "cpu_history": deque(maxlen=self.history_size),
                    "samples_seen": 0,
                    "name": eff_name or name,
                    "process_name": name,
                    "exe": exe,
                    "effective_path": effective_path,
                    "cmdline": cmdline,
                    "ppid": ppid,
                    "parent_name": parent_name,
                    "unreadable": unreadable,
                }
                self._state[key] = entry

            if entry["unreadable"]:
                results.append(
                    {
                        "pid": pid,
                        "name": entry["process_name"],
                        "create_time": key[1],
                        "exe": "",
                        "effective_path": "",
                        "cmdline": [],
                        "ppid": entry["ppid"],
                        "parent_name": entry["parent_name"],
                        "cpu": 0.0,
                        "cpu_history": [],
                        "first_sample": False,
                        "unreadable": True,
                    }
                )
                continue

            try:
                raw_cpu = float(entry["proc"].cpu_percent(interval=None))
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                self._state.pop(key, None)
                continue
            except psutil.AccessDenied:
                entry["unreadable"] = True
                results.append(
                    {
                        "pid": pid,
                        "name": entry["process_name"],
                        "create_time": key[1],
                        "exe": "",
                        "effective_path": "",
                        "cmdline": [],
                        "ppid": entry["ppid"],
                        "parent_name": entry["parent_name"],
                        "cpu": 0.0,
                        "cpu_history": [],
                        "first_sample": False,
                        "unreadable": True,
                    }
                )
                continue

            entry["samples_seen"] += 1
            first_sample = entry["samples_seen"] == 1
            cpu_norm = round(raw_cpu / self.num_cpus, 2)
            if not first_sample:
                entry["cpu_history"].append(cpu_norm)

            results.append(
                {
                    "pid": pid,
                    "name": entry["name"],
                    "process_name": entry["process_name"],
                    "create_time": key[1],
                    "exe": entry["exe"],
                    "effective_path": entry["effective_path"],
                    "cmdline": entry["cmdline"],
                    "ppid": entry["ppid"],
                    "parent_name": entry["parent_name"],
                    "cpu": 0.0 if first_sample else cpu_norm,
                    "cpu_history": list(entry["cpu_history"]),
                    "first_sample": first_sample,
                    "unreadable": False,
                }
            )

        for old_key in list(self._state.keys()):
            if old_key not in seen_keys:
                self._state.pop(old_key, None)

        return self._merge_workers(results)

    def _merge_workers(self, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Count a script's helper processes (multiprocessing, venv launcher) as one program."""
        by_pid = {r["pid"]: r for r in results}

        def parent_of(r: dict[str, Any]) -> dict[str, Any] | None:
            p = by_pid.get(r.get("ppid"))
            if not p or p is r or r.get("unreadable") or p.get("unreadable"):
                return None
            return p if is_worker_of(r.get("cmdline") or [], p.get("cmdline") or [], p.get("exe") or p.get("name")) else None

        groups: dict[int, list[dict[str, Any]]] = {}
        workers: set[int] = set()
        for r in results:
            root, seen = r, {r["pid"]}
            while (p := parent_of(root)) and p["pid"] not in seen:
                seen.add(p["pid"])
                root = p
            if root is not r:
                groups.setdefault(root["pid"], []).append(r)
                workers.add(r["pid"])

        live: set[tuple[int, float]] = set()
        for root_pid, members in groups.items():
            root = by_pid[root_pid]
            key = (root_pid, root["create_time"])
            live.add(key)
            history = self._group_history.setdefault(key, deque(maxlen=self.history_size))
            total = round(min(100.0, root["cpu"] + sum(m["cpu"] for m in members)), 2)
            if not root["first_sample"] and not all(m["first_sample"] for m in members):
                history.append(total)
            root["cpu"] = total
            root["cpu_history"] = list(history)
            root["worker_pids"] = [m["pid"] for m in members]
        for key in list(self._group_history):
            if key not in live:
                del self._group_history[key]
        return [r for r in results if r["pid"] not in workers]
