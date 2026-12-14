"""Startup persistence monitoring (read-only real locations + lab_startup) for MineWatch."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def _normalize(text: str) -> str:
    return os.path.normcase(os.path.normpath(text)).replace("\\", "/")


def _read_lab_startup(lab_startup_dir: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if not lab_startup_dir.is_dir():
        return entries
    for file_path in sorted(lab_startup_dir.iterdir()):
        if not file_path.is_file() or file_path.name.startswith("."):
            continue
        if file_path.name.lower() == "readme.md":
            continue
        try:
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(
                {
                    "source": f"lab_startup:{file_path.name}:{idx}",
                    "name": file_path.stem,
                    "command": stripped,
                }
            )
    return entries


def _read_windows_startup() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if sys.platform != "win32":
        return entries
    try:
        import winreg

        hives = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
        ]
        for hive, subkey, label in hives:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    count = winreg.QueryInfoKey(key)[1]
                    for i in range(count):
                        val_name, val_data, _ = winreg.EnumValue(key, i)
                        entries.append(
                            {
                                "source": label,
                                "name": str(val_name),
                                "command": str(val_data),
                            }
                        )
            except OSError:
                continue
    except ImportError:
        pass

    appdata = os.environ.get("APPDATA", "")
    if appdata:
        startup_folder = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        if startup_folder.is_dir():
            for item in sorted(startup_folder.iterdir()):
                if item.name.lower() == "desktop.ini":
                    continue
                entries.append(
                    {
                        "source": "win_startup_folder",
                        "name": item.name,
                        "command": str(item),
                    }
                )
    return entries


def _read_linux_startup() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if sys.platform == "win32":
        return entries
    autostart_dirs = [
        ("user_autostart", Path.home() / ".config" / "autostart"),
        ("sys_autostart", Path("/etc/xdg/autostart")),
    ]
    for label, d in autostart_dirs:
        if not d.is_dir():
            continue
        for item in sorted(d.glob("*.desktop")):
            cmd = ""
            try:
                for line in item.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("Exec="):
                        cmd = line[5:].strip()
                        break
            except OSError:
                continue
            entries.append(
                {
                    "source": label,
                    "name": item.name,
                    "command": cmd or str(item),
                }
            )
    return entries


class StartupMonitor:
    """Tracks startup entries against a baseline and matches new entries to processes."""

    def __init__(
        self,
        lab_startup_dir: str | Path,
        baseline_file: str | Path | None = None,
        include_os_locations: bool = True,
    ) -> None:
        self.lab_startup_dir = Path(lab_startup_dir)
        self.baseline_file = Path(baseline_file) if baseline_file else None
        self.include_os_locations = include_os_locations
        self._baseline: set[tuple[str, str]] = set()
        self._load_or_init_baseline()

    def collect_entries(self) -> list[dict[str, str]]:
        entries = _read_lab_startup(self.lab_startup_dir)
        if self.include_os_locations:
            entries.extend(_read_windows_startup())
            entries.extend(_read_linux_startup())
        return entries

    @staticmethod
    def _key(entry: dict[str, str]) -> tuple[str, str]:
        return (entry.get("source", ""), entry.get("command", ""))

    def _load_or_init_baseline(self) -> None:
        if self.baseline_file and self.baseline_file.is_file():
            try:
                data = json.loads(self.baseline_file.read_text(encoding="utf-8"))
                self._baseline = {(item[0], item[1]) for item in data}
                return
            except (OSError, ValueError, TypeError):
                pass
        current = self.collect_entries()
        self._baseline = {self._key(e) for e in current}
        if self.baseline_file:
            self.baseline_file.parent.mkdir(parents=True, exist_ok=True)
            self.baseline_file.write_text(
                json.dumps(sorted(self._baseline), indent=2), encoding="utf-8"
            )

    def scan(self) -> list[dict[str, Any]]:
        """Return all current startup entries with an `is_new` flag."""
        results: list[dict[str, Any]] = []
        for entry in self.collect_entries():
            is_new = self._key(entry) not in self._baseline
            results.append({**entry, "is_new": is_new})
        return results

    def matches_new_entry(self, effective_path: str, entries: list[dict[str, Any]] | None = None) -> bool:
        """Return True if any new startup entry points to `effective_path`."""
        if not effective_path:
            return False
        norm_target = _normalize(effective_path)
        base_target = os.path.basename(norm_target)
        scan_entries = entries if entries is not None else self.scan()
        for entry in scan_entries:
            if not entry.get("is_new"):
                continue
            cmd = entry.get("command", "")
            cmd_norm = _normalize(cmd)
            if norm_target in cmd_norm:
                return True
            for raw_tok in cmd.replace('"', " ").replace("'", " ").split():
                tok = _normalize(raw_tok)
                if len(tok) >= 3 and (norm_target == tok or norm_target.endswith("/" + tok)):
                    return True
                if base_target and os.path.basename(tok) == base_target and ("/" in tok or tok == base_target):
                    if "/" not in tok:
                        return True
        return False
