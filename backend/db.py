"""SQLite database access layer for MineWatch (all queries parameterized, connections closed)."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any


def normalize_path(path_str: str) -> str:
    if not path_str:
        return ""
    return os.path.normcase(os.path.normpath(path_str))


def _connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path) -> None:
    """Create the 7 required MineWatch tables if they do not exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS processes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    create_time REAL NOT NULL,
                    name TEXT NOT NULL,
                    process_name TEXT NOT NULL DEFAULT '',
                    effective_path TEXT NOT NULL DEFAULT '',
                    exe TEXT NOT NULL DEFAULT '',
                    parent_name TEXT NOT NULL DEFAULT '',
                    ppid INTEGER NOT NULL DEFAULT 0,
                    cpu REAL NOT NULL DEFAULT 0.0,
                    score INTEGER,
                    tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    last_seen REAL NOT NULL,
                    UNIQUE(pid, create_time)
                );

                CREATE TABLE IF NOT EXISTS samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    create_time REAL NOT NULL,
                    name TEXT NOT NULL,
                    cpu REAL NOT NULL,
                    score INTEGER,
                    tier TEXT NOT NULL,
                    sampled_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    create_time REAL NOT NULL,
                    remote_ip TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    hostname TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT '',
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    last_seen REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS startup_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    name TEXT NOT NULL,
                    command TEXT NOT NULL,
                    is_new INTEGER NOT NULL DEFAULT 0,
                    last_seen REAL NOT NULL,
                    UNIQUE(source, command)
                );

                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    create_time REAL NOT NULL,
                    name TEXT NOT NULL,
                    effective_path TEXT NOT NULL DEFAULT '',
                    score INTEGER NOT NULL,
                    tier TEXT NOT NULL,
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    detected_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS safe_list (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    full_path TEXT NOT NULL,
                    added_at REAL NOT NULL,
                    UNIQUE(name, full_path)
                );

                CREATE TABLE IF NOT EXISTS commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    process_name TEXT NOT NULL DEFAULT '',
                    effective_path TEXT NOT NULL DEFAULT '',
                    create_time REAL NOT NULL,
                    status TEXT NOT NULL,
                    result TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )


def get_safe_list_set(db_path: str | Path) -> set[tuple[str, str]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute("SELECT name, full_path FROM safe_list").fetchall()
        return {(r["name"].strip().lower(), normalize_path(r["full_path"])) for r in rows}


def is_safe_listed(db_path: str | Path, name: str, full_path: str) -> bool:
    norm = normalize_path(full_path)
    if not name or not norm:
        return False
    return (name.strip().lower(), norm) in get_safe_list_set(db_path)


def list_safe_entries(db_path: str | Path) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT id, name, full_path, added_at FROM safe_list ORDER BY added_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def add_safe_entry(db_path: str | Path, name: str, full_path: str, now: float | None = None) -> int:
    ts = time.time() if now is None else float(now)
    clean_name = name.strip()
    norm_path = normalize_path(full_path)
    with closing(_connect(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO safe_list (name, full_path, added_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name, full_path) DO UPDATE SET added_at = excluded.added_at
                """,
                (clean_name, norm_path, ts),
            )
            return int(cur.lastrowid or 0)


def remove_safe_entry(db_path: str | Path, entry_id: int) -> bool:
    with closing(_connect(db_path)) as conn:
        with conn:
            cur = conn.execute("DELETE FROM safe_list WHERE id = ?", (int(entry_id),))
            return cur.rowcount > 0


def ingest_snapshot(
    db_path: str | Path,
    processes: list[dict[str, Any]],
    startup_entries: list[dict[str, Any]],
    sample_save_cpu_threshold: float = 5.0,
    sample_retention_hours: float = 24.0,
    now: float | None = None,
) -> dict[str, int]:
    """Store latest process snapshot, selective samples, connections, startup entries, and detections."""
    ts = time.time() if now is None else float(now)
    cutoff = ts - (float(sample_retention_hours) * 3600.0)
    safe_set = get_safe_list_set(db_path)

    saved_samples = 0
    saved_detections = 0

    with closing(_connect(db_path)) as conn:
        with conn:
            # Replace live processes & connections snapshot with latest active sweep
            conn.execute("DELETE FROM processes")
            conn.execute("DELETE FROM connections")
            conn.execute("DELETE FROM samples WHERE sampled_at < ?", (cutoff,))

            for p in processes:
                pid = int(p["pid"])
                ctime = float(p.get("create_time") or 0.0)
                name = str(p.get("name") or f"pid_{pid}")
                proc_name = str(p.get("process_name") or name)
                eff_path = str(p.get("effective_path") or "")
                exe = str(p.get("exe") or "")
                parent_name = str(p.get("parent_name") or "")
                ppid = int(p.get("ppid") or 0)
                cpu = float(p.get("cpu") or 0.0)
                score = p.get("score")
                tier = str(p.get("tier") or "unscored")
                status = str(p.get("status") or "unscored")
                reasons = list(p.get("reasons") or [])

                if eff_path and (name.strip().lower(), normalize_path(eff_path)) in safe_set:
                    score = 0
                    tier = "Safe"
                    status = "safe"
                    reasons = ["Matched Safe List (name + full path)"]

                conn.execute(
                    """
                    INSERT INTO processes (
                        pid, create_time, name, process_name, effective_path, exe,
                        parent_name, ppid, cpu, score, tier, status, reasons_json, last_seen
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(pid, create_time) DO UPDATE SET
                        name = excluded.name,
                        process_name = excluded.process_name,
                        effective_path = excluded.effective_path,
                        exe = excluded.exe,
                        parent_name = excluded.parent_name,
                        ppid = excluded.ppid,
                        cpu = excluded.cpu,
                        score = excluded.score,
                        tier = excluded.tier,
                        status = excluded.status,
                        reasons_json = excluded.reasons_json,
                        last_seen = excluded.last_seen
                    """,
                    (
                        pid,
                        ctime,
                        name,
                        proc_name,
                        eff_path,
                        exe,
                        parent_name,
                        ppid,
                        cpu,
                        score,
                        tier,
                        status,
                        json.dumps(reasons),
                        ts,
                    ),
                )

                for c in p.get("connections") or []:
                    conn.execute(
                        """
                        INSERT INTO connections (
                            pid, create_time, remote_ip, remote_port, hostname,
                            status, duration_seconds, last_seen
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid,
                            ctime,
                            str(c.get("remote_ip") or ""),
                            int(c.get("remote_port") or 0),
                            str(c.get("hostname") or ""),
                            str(c.get("status") or ""),
                            float(c.get("duration_seconds") or 0.0),
                            ts,
                        ),
                    )

                is_flagged = tier in ("Suspicious", "Likely miner")
                if status == "scored" and (is_flagged or cpu > float(sample_save_cpu_threshold)):
                    conn.execute(
                        """
                        INSERT INTO samples (pid, create_time, name, cpu, score, tier, sampled_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (pid, ctime, name, cpu, score, tier, ts),
                    )
                    saved_samples += 1

                last = conn.execute(
                    "SELECT tier FROM detections WHERE pid = ? AND create_time = ? ORDER BY id DESC LIMIT 1",
                    (pid, ctime),
                ).fetchone()
                if is_flagged and score is not None and (last is None or last[0] != tier):
                    conn.execute(
                        """
                        INSERT INTO detections (
                            pid, create_time, name, effective_path, score, tier, reasons_json, detected_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (pid, ctime, name, eff_path, int(score), tier, json.dumps(reasons), ts),
                    )
                    saved_detections += 1

            for se in startup_entries:
                conn.execute(
                    """
                    INSERT INTO startup_entries (source, name, command, is_new, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(source, command) DO UPDATE SET
                        name = excluded.name,
                        is_new = excluded.is_new,
                        last_seen = excluded.last_seen
                    """,
                    (
                        str(se.get("source") or ""),
                        str(se.get("name") or ""),
                        str(se.get("command") or ""),
                        1 if se.get("is_new") else 0,
                        ts,
                    ),
                )

    return {"samples_saved": saved_samples, "detections_saved": saved_detections}


def list_processes(db_path: str | Path) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT pid, create_time, name, process_name, effective_path, exe,
                   parent_name, ppid, cpu, score, tier, status, reasons_json, last_seen
            FROM processes
            ORDER BY COALESCE(score, -1) DESC, cpu DESC, pid ASC
            """
        ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
            out.append(item)
        return out


def get_process(db_path: str | Path, pid: int) -> dict[str, Any] | None:
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            """
            SELECT pid, create_time, name, process_name, effective_path, exe,
                   parent_name, ppid, cpu, score, tier, status, reasons_json, last_seen
            FROM processes WHERE pid = ?
            ORDER BY last_seen DESC LIMIT 1
            """,
            (int(pid),),
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
        conns = conn.execute(
            """
            SELECT remote_ip, remote_port, hostname, status, duration_seconds
            FROM connections WHERE pid = ? AND create_time = ?
            """,
            (int(pid), float(item["create_time"])),
        ).fetchall()
        item["connections"] = [dict(c) for c in conns]
        return item


def list_detections(db_path: str | Path, limit: int = 100) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT id, pid, create_time, name, effective_path, score, tier, reasons_json, detected_at
            FROM detections
            ORDER BY detected_at DESC, id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
            out.append(item)
        return out


def list_samples(db_path: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT id, pid, create_time, name, cpu, score, tier, sampled_at
            FROM samples
            ORDER BY sampled_at DESC, id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        return [dict(r) for r in rows]


def list_startup_entries(db_path: str | Path) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT id, source, name, command, is_new, last_seen FROM startup_entries ORDER BY is_new DESC, id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def create_command(
    db_path: str | Path,
    action: str,
    pid: int,
    name: str,
    process_name: str,
    effective_path: str,
    create_time: float,
    status: str = "awaiting_confirmation",
    ttl_seconds: float = 120.0,
    now: float | None = None,
) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    expires_at = ts + float(ttl_seconds)
    with closing(_connect(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO commands (
                    action, pid, name, process_name, effective_path, create_time,
                    status, result, created_at, expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)
                """,
                (
                    action,
                    int(pid),
                    name,
                    process_name,
                    effective_path,
                    float(create_time),
                    status,
                    ts,
                    expires_at,
                    ts,
                ),
            )
            cmd_id = int(cur.lastrowid)
        row = conn.execute("SELECT * FROM commands WHERE id = ?", (cmd_id,)).fetchone()
        return dict(row)


def get_command(db_path: str | Path, command_id: int) -> dict[str, Any] | None:
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT * FROM commands WHERE id = ?", (int(command_id),)).fetchone()
        return dict(row) if row else None


def confirm_command(db_path: str | Path, command_id: int, now: float | None = None) -> tuple[bool, str, dict[str, Any] | None]:
    ts = time.time() if now is None else float(now)
    with closing(_connect(db_path)) as conn:
        with conn:
            row = conn.execute("SELECT * FROM commands WHERE id = ?", (int(command_id),)).fetchone()
            if not row:
                return False, "Command not found", None
            cmd = dict(row)
            if cmd["status"] != "awaiting_confirmation":
                return False, f"Command already in state '{cmd['status']}'", cmd
            if ts > float(cmd["expires_at"]):
                conn.execute(
                    "UPDATE commands SET status = 'expired', result = 'Confirmation expired (>2 min)', updated_at = ? WHERE id = ?",
                    (ts, int(command_id)),
                )
                row = conn.execute("SELECT * FROM commands WHERE id = ?", (int(command_id),)).fetchone()
                return False, "Confirmation expired", dict(row)
            conn.execute(
                "UPDATE commands SET status = 'pending', updated_at = ? WHERE id = ?",
                (ts, int(command_id)),
            )
            row = conn.execute("SELECT * FROM commands WHERE id = ?", (int(command_id),)).fetchone()
            return True, "Confirmed", dict(row)


def list_pending_commands(db_path: str | Path, now: float | None = None) -> list[dict[str, Any]]:
    ts = time.time() if now is None else float(now)
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.execute(
                "UPDATE commands SET status = 'expired', result = 'Expired before execution', updated_at = ? WHERE status IN ('awaiting_confirmation', 'pending') AND expires_at < ?",
                (ts, ts),
            )
        rows = conn.execute(
            "SELECT * FROM commands WHERE status = 'pending' ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def update_command_result(
    db_path: str | Path,
    command_id: int,
    status: str,
    result: str,
    now: float | None = None,
) -> bool:
    ts = time.time() if now is None else float(now)
    with closing(_connect(db_path)) as conn:
        with conn:
            cur = conn.execute(
                "UPDATE commands SET status = ?, result = ?, updated_at = ? WHERE id = ?",
                (status, result, ts, int(command_id)),
            )
            return cur.rowcount > 0


def list_commands(db_path: str | Path, limit: int = 50) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT * FROM commands ORDER BY id DESC LIMIT ?", (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]
