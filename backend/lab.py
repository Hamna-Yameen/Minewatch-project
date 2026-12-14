"""Attack Lab: start and stop the harmless test programs from dashboard buttons."""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import psutil

SCENARIOS: dict[str, dict[str, Any]] = {
    "miner": {"title": "Crypto miner", "about": "High CPU and a connection to the fake pool", "expected": "Likely miner",
              "script": "simulator/miner_sim.py", "args": ["--cpu", "90"]},
    "temp": {"title": "Miner in temp folder", "about": "Same miner, started from the lab temp folder", "expected": "Likely miner",
             "script": "lab_temp/temp_miner.py", "args": ["--cpu", "90"]},
    "startup": {"title": "Miner with startup entry", "about": "Temp miner plus a practice startup entry", "expected": "Likely miner",
                "script": "lab_temp/temp_miner.py", "args": ["--cpu", "90"], "startup": True},
    "quiet": {"title": "Quiet miner", "about": "Low CPU, still talks to the pool", "expected": "Suspicious, then Likely miner",
              "script": "simulator/miner_sim.py", "args": ["--cpu", "20"]},
    "normal": {"title": "Normal heavy program", "about": "High CPU but no pool connection", "expected": "Suspicious at most, never Likely miner",
               "script": "simulator/miner_sim.py", "args": ["--cpu", "90", "--no-pool"]},
}


class LabManager:
    """Runs one test at a time so that each result is easy to read."""

    def __init__(self, root: Path, data_dir: Path) -> None:
        self.root = root
        self.log = data_dir / "simulator.log"
        self.startup_file = root / "lab_startup" / "button_test.txt"
        self._proc: subprocess.Popen[Any] | None = None
        self._key = ""
        self._started = 0.0
        self._lock = threading.Lock()
        self._remove_startup()

    def _remove_startup(self) -> None:
        try:
            self.startup_file.unlink(missing_ok=True)
        except OSError:
            pass

    def _running(self) -> bool:
        if self._proc is not None and self._proc.poll() is None:
            return True
        if self._proc is not None:
            self._proc = None
            self._remove_startup()
        return False

    def launch(self, key: str) -> tuple[bool, str]:
        spec = SCENARIOS.get(key)
        if not spec:
            return False, "Unknown test"
        with self._lock:
            if self._running():
                return False, "Stop the running test first"
            if spec.get("startup"):
                self.startup_file.parent.mkdir(exist_ok=True)
                self.startup_file.write_text("python lab_temp/temp_miner.py\n", encoding="utf-8")
            with open(self.log, "w", encoding="utf-8") as log:
                self._proc = subprocess.Popen(
                    [sys.executable, str(self.root / spec["script"]), *spec["args"]],
                    cwd=str(self.root), stdout=log, stderr=subprocess.STDOUT,
                )
            self._key, self._started = key, time.time()
        return True, f"{spec['title']} launched"

    def stop(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                try:
                    parent = psutil.Process(self._proc.pid)
                    family = parent.children(recursive=True) + [parent]
                    for p in family:
                        try:
                            p.terminate()
                        except psutil.NoSuchProcess:
                            pass
                    for p in psutil.wait_procs(family, timeout=3)[1]:
                        p.kill()
                except psutil.NoSuchProcess:
                    pass
            self._running()

    def state(self) -> dict[str, Any] | None:
        with self._lock:
            if not self._running():
                return None
            return {"key": self._key, "pid": self._proc.pid, "seconds": int(time.time() - self._started)}
