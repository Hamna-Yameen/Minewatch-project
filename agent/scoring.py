"""Rule-based cryptojacking behavior scoring engine for MineWatch."""

from __future__ import annotations

import math
import os
import re
import tempfile
from collections import Counter
from typing import Any

SYSTEM_NAMES = {
    "sshd",
    "svchost",
    "lsass",
    "csrss",
    "services",
    "explorer",
    "systemd",
    "init",
    "cron",
    "crond",
    "winlogon",
    "smss",
    "dwm",
    "wininit",
    "lsm",
}

SHELL_INTERPRETER_PARENTS = {
    "bash",
    "sh",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "python",
    "python3",
    "pythonw",
    "node",
    "perl",
    "ruby",
    "wscript",
    "cscript",
    "mshta",
}


def _strip_exe(name: str) -> str:
    lowered = (name or "").strip().lower()
    if lowered.endswith(".exe"):
        return lowered[:-4]
    return lowered


def _norm_path(path_str: str) -> str:
    if not path_str:
        return ""
    return os.path.normcase(os.path.normpath(path_str))


def _is_under_dir(path_str: str, base_dir: str) -> bool:
    if not path_str or not base_dir:
        return False
    norm_p = _norm_path(path_str).replace("\\", "/")
    norm_b = _norm_path(base_dir).replace("\\", "/").rstrip("/")
    if not norm_b:
        return False
    return norm_p == norm_b or norm_p.startswith(norm_b + "/")


def _system_dirs() -> list[str]:
    dirs = [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/lib",
        "/lib64",
        "/usr/lib",
    ]
    sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    dirs.extend(
        [
            os.path.join(sys_root, "System32"),
            os.path.join(sys_root, "SysWOW64"),
            sys_root,
        ]
    )
    return dirs


def _expand_trusted_dirs(trusted_dirs: list[str], project_root: str | None) -> list[str]:
    expanded: list[str] = []
    for entry in trusted_dirs:
        low = entry.lower().strip()
        if low in ("program files", "program files (x86)"):
            env_key = "ProgramFiles" if low == "program files" else "ProgramFiles(x86)"
            env_val = os.environ.get(env_key)
            if env_val:
                expanded.append(env_val)
            default_win = (
                r"C:\Program Files"
                if low == "program files"
                else r"C:\Program Files (x86)"
            )
            if default_win not in expanded:
                expanded.append(default_win)
        elif not os.path.isabs(entry) and not entry.startswith("/") and project_root:
            expanded.append(os.path.join(project_root, entry))
        else:
            expanded.append(entry)
    return expanded


def _expand_temp_dirs(temp_dirs: list[str], project_root: str | None) -> list[str]:
    expanded: list[str] = []
    for entry in temp_dirs:
        if not os.path.isabs(entry) and not entry.startswith("/") and project_root:
            expanded.append(os.path.join(project_root, entry))
        else:
            expanded.append(entry)
    for os_tmp in (
        tempfile.gettempdir(),
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        "/tmp",
        "/var/tmp",
    ):
        if os_tmp and os_tmp not in expanded:
            expanded.append(os_tmp)
    return expanded


def get_effective_settings(config: dict[str, Any]) -> dict[str, Any]:
    """Return active detection thresholds and window sizes calculated from config."""
    demo_mode = bool(config.get("demo_mode", False))
    interval = max(1, int(config.get("sample_interval_seconds", 5)))
    if demo_mode:
        interval = max(1, int(config.get("demo_sample_interval_seconds", interval)))
    windows_cfg = config.get("windows", {})
    mode_key = "demo" if demo_mode else "normal"
    mode_win = windows_cfg.get(mode_key, {})

    cpu_short = int(mode_win.get("cpu_short_seconds", 15 if demo_mode else 120))
    cpu_long = int(mode_win.get("cpu_long_seconds", 30 if demo_mode else 600))
    net_persist = int(mode_win.get("net_persist_seconds", 20 if demo_mode else 300))

    longest_window = max(cpu_short, cpu_long, net_persist, interval)
    history_size = max(1, math.ceil(longest_window / interval))

    return {
        "demo_mode": demo_mode,
        "sample_interval_seconds": interval,
        "cpu_short_seconds": cpu_short,
        "cpu_long_seconds": cpu_long,
        "net_persist_seconds": net_persist,
        "short_samples": max(1, math.ceil(cpu_short / interval)),
        "long_samples": max(1, math.ceil(cpu_long / interval)),
        "history_size": history_size,
        "cpu_threshold_percent": float(config.get("cpu_threshold_percent", 70)),
        "cpu_sample_ratio": float(config.get("cpu_sample_ratio", 0.9)),
        "suspicious_ports": [int(p) for p in config.get("suspicious_ports", [3333, 4444, 5555, 14444])],
        "suspicious_host_keywords": [
            str(k).lower() for k in config.get("suspicious_host_keywords", ["pool", "xmr", "stratum", "monero"])
        ],
        "temp_dirs": list(config.get("temp_dirs", ["lab_temp"])),
        "trusted_dirs": list(
            config.get("trusted_dirs", ["/usr/bin", "/usr/sbin", "/opt", "Program Files", "Program Files (x86)"])
        ),
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_random_looking_name(name: str) -> bool:
    """Heuristically detect random/obfuscated executable or script names."""
    stem = os.path.splitext((name or "").strip().lower())[0]
    if len(stem) < 6:
        return False
    clean = re.sub(r"[^a-z0-9]", "", stem)
    if len(clean) < 6:
        return False

    # Pure hex string of length >= 8
    if re.fullmatch(r"[0-9a-f]{8,}", clean):
        return True

    digits = sum(c.isdigit() for c in clean)
    letters = sum(c.isalpha() for c in clean)
    vowels = sum(c in "aeiouy" for c in clean)
    transitions = sum(
        clean[i].isdigit() != clean[i - 1].isdigit() for i in range(1, len(clean))
    )

    # Interleaved random letters and digits (e.g. x8k2m9q4)
    if digits >= 2 and letters >= 4 and transitions >= 3:
        return True

    # Very low vowel ratio in long alphanumeric names (e.g. qzxwvkmp)
    if letters >= 7 and (vowels / max(1, letters)) <= 0.15:
        return True

    # High entropy combined with low vowel ratio
    if len(clean) >= 8 and _shannon_entropy(clean) >= 3.3 and (vowels / len(clean)) < 0.22:
        return True

    return False


def is_system_name_outside_system_folder(name: str, effective_path: str) -> bool:
    """Return True if a known system binary name is running outside system directories."""
    if not effective_path:
        return False
    stem = _strip_exe(os.path.basename(name or effective_path))
    if stem not in SYSTEM_NAMES:
        return False
    return not any(_is_under_dir(effective_path, sys_dir) for sys_dir in _system_dirs())


def is_protected_process(
    pid: int,
    name: str,
    effective_path: str,
    protected_pids: set[int] | list[int] | None = None,
    exe: str = "",
) -> tuple[bool, str]:
    """Check whether a process is protected from termination."""
    if protected_pids and int(pid) in {int(p) for p in protected_pids}:
        return True, f"Protected MineWatch or parent PID ({pid})"
    check_path = effective_path or exe
    stem = _strip_exe(os.path.basename(name or check_path))
    if stem in SYSTEM_NAMES and check_path and any(_is_under_dir(check_path, d) for d in _system_dirs()):
        return True, f"Protected system process ({name})"
    return False, ""


def is_in_temp_dir(effective_path: str, temp_dirs: list[str], project_root: str | None = None) -> bool:
    if not effective_path:
        return False
    return any(_is_under_dir(effective_path, d) for d in _expand_temp_dirs(temp_dirs, project_root))


def is_in_trusted_dir(effective_path: str, trusted_dirs: list[str], project_root: str | None = None) -> bool:
    if not effective_path:
        return False
    norm_p = _norm_path(effective_path).replace("\\", "/")
    for d in _expand_trusted_dirs(trusted_dirs, project_root):
        if _is_under_dir(effective_path, d):
            return True
    # Also match drive-root Program Files on Windows regardless of drive letter
    if re.match(r"^[a-z]:/program files( \(x86\))?/", norm_p):
        return True
    return False


def score_tier(score: int) -> str:
    if score >= 60:
        return "Likely miner"
    if score >= 30:
        return "Suspicious"
    return "Normal"


def score_process(
    proc_info: dict[str, Any],
    config_or_effective: dict[str, Any],
    project_root: str | None = None,
) -> dict[str, Any]:
    """Score one process sample using behavioral rules and return score, tier, and reasons."""
    if "short_samples" in config_or_effective and "history_size" in config_or_effective:
        eff = config_or_effective
    else:
        eff = get_effective_settings(config_or_effective)

    if proc_info.get("unreadable"):
        return {
            "status": "unscored",
            "score": None,
            "raw_score": None,
            "tier": "unscored",
            "reasons": ["Process unreadable without admin privileges"],
        }

    if proc_info.get("first_sample"):
        return {
            "status": "unscored",
            "score": None,
            "raw_score": None,
            "tier": "unscored",
            "reasons": ["First sample not scored"],
        }

    raw_score = 0
    reasons: list[str] = []

    cpu_history: list[float] = list(proc_info.get("cpu_history") or [])
    threshold = eff["cpu_threshold_percent"]
    req_ratio = eff["cpu_sample_ratio"]
    long_n = eff["long_samples"]
    short_n = eff["short_samples"]

    # 1. Sustained CPU rule (10 min +25 replaces 2 min +20)
    long_hit = False
    if len(cpu_history) >= long_n:
        recent_long = cpu_history[-long_n:]
        ratio_long = sum(1 for c in recent_long if c >= threshold) / len(recent_long)
        if ratio_long >= req_ratio:
            raw_score += 25
            reasons.append(
                f"[+25] High CPU (>={threshold:.0f}%) in {ratio_long * 100:.0f}% of samples over {eff['cpu_long_seconds']}s"
            )
            long_hit = True

    if not long_hit and len(cpu_history) >= short_n:
        recent_short = cpu_history[-short_n:]
        ratio_short = sum(1 for c in recent_short if c >= threshold) / len(recent_short)
        if ratio_short >= req_ratio:
            raw_score += 20
            reasons.append(
                f"[+20] High CPU (>={threshold:.0f}%) in {ratio_short * 100:.0f}% of samples over {eff['cpu_short_seconds']}s"
            )

    # 2. Suspicious network connection (+40) and persistence (+10)
    sus_ports = set(eff["suspicious_ports"])
    sus_keywords = eff["suspicious_host_keywords"]
    net_persist_sec = eff["net_persist_seconds"]
    connections = proc_info.get("connections") or []

    matched_conns = []
    for conn in connections:
        port = conn.get("remote_port")
        host = (conn.get("hostname") or "").lower()
        port_hit = port in sus_ports
        host_hit = any(kw in host for kw in sus_keywords) if host else False
        if port_hit or host_hit:
            matched_conns.append(conn)

    if matched_conns:
        raw_score += 40
        sample_conn = matched_conns[0]
        target = sample_conn.get("hostname") or sample_conn.get("remote_ip") or "unknown"
        reasons.append(
            f"[+40] Suspicious mining-like connection ({target}:{sample_conn.get('remote_port')})"
        )
        max_dur = max(float(c.get("duration_seconds", 0.0)) for c in matched_conns)
        if max_dur >= net_persist_sec:
            raw_score += 10
            reasons.append(
                f"[+10] Suspicious connection open for {int(max_dur)}s (>={net_persist_sec}s)"
            )

    # 3. Folder location rules (+20 temp, -10 trusted)
    effective_path = proc_info.get("effective_path") or ""
    name = proc_info.get("name") or os.path.basename(effective_path)

    if is_in_temp_dir(effective_path, eff["temp_dirs"], project_root):
        raw_score += 20
        reasons.append(f"[+20] Running from temp folder ({effective_path})")

    if is_in_trusted_dir(effective_path, eff["trusted_dirs"], project_root):
        raw_score -= 10
        reasons.append(f"[-10] Running from trusted folder ({effective_path})")

    # 4. Random-looking name or system name outside system folder (+10)
    rand_name = is_random_looking_name(name)
    spoof_name = is_system_name_outside_system_folder(name, effective_path)
    if rand_name or spoof_name:
        raw_score += 10
        if spoof_name:
            reasons.append(f"[+10] System process name outside system folder ({name})")
        else:
            reasons.append(f"[+10] Random-looking process name ({name})")

    # 5. Shell or interpreter parent (+10)
    parent_stem = _strip_exe(proc_info.get("parent_name") or "")
    if parent_stem in SHELL_INTERPRETER_PARENTS:
        raw_score += 10
        reasons.append(f"[+10] Spawned by shell/interpreter parent ({proc_info.get('parent_name')})")

    # 6. New startup entry pointing to the process (+15)
    if proc_info.get("new_startup_match"):
        raw_score += 15
        reasons.append("[+15] New startup entry points to this process")

    # Floor at 0
    if raw_score < 0:
        reasons.append(f"[0] Score clamped to floor 0 (raw {raw_score})")
        final_score = 0
    else:
        final_score = raw_score

    return {
        "status": "scored",
        "score": final_score,
        "raw_score": raw_score,
        "tier": score_tier(final_score),
        "reasons": reasons,
    }
