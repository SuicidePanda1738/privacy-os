"""The local record of blocked connection attempts.

Three small parts:

  cgroup_of / lookup_cgroup   which cgroup owns the socket a dropped packet came from
  identify                    which application or unit that cgroup is (or none)
  ActivityStore               a bounded SQLite table on this machine

An entry says who tried to reach what, when, and how often. It holds no packet
content, no host names (nothing is looked up), and it leaves this computer only
if the user exports it. Attribution is stated only when the kernel still lists
the socket; otherwise the entry carries the user id alone.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import time
from pathlib import Path

from .probe import apps as appprobe

MERGE_SECONDS = 300        # retries of the same attempt within this time are one entry
_COLUMNS = ("first_seen", "last_seen", "count", "direction", "proto", "src", "sport", "dst", "dport",
            "interface", "uid", "app_id", "unit", "cgroup")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL,
    direction TEXT NOT NULL, proto TEXT NOT NULL,
    src TEXT NOT NULL, sport INTEGER NOT NULL, dst TEXT NOT NULL, dport INTEGER NOT NULL,
    interface TEXT NOT NULL, uid INTEGER, app_id TEXT NOT NULL, unit TEXT NOT NULL, cgroup TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_last_seen ON events (last_seen);
"""


# ── attribution ───────────────────────────────────────────────────────────

def cgroup_of(listing: str, proto: str, port: int) -> str | None:
    """The cgroup of the socket bound to a local port, from `ss -H -n -t -u --cgroup`."""
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] != proto:
            continue
        if fields[4].rsplit(":", 1)[-1] != str(port):
            continue
        for field in fields[5:]:
            if field.startswith("cgroup:"):
                return field[len("cgroup:"):].strip("/") or None
    return None


def lookup_cgroup(proto: str, port: int) -> str | None:
    """Ask the kernel (through ss) which cgroup holds the socket on this local port now."""
    if proto not in ("tcp", "udp") or not 0 < port < 65536:
        return None
    try:
        done = subprocess.run(["ss", "-H", "-n", "-t", "-u", "--cgroup", "state", "all",
                               f"sport = :{port}"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return cgroup_of(done.stdout, proto, port) if done.returncode == 0 else None


def identify(cgroup: str | None) -> dict:
    """Application id and unit of a cgroup; empty strings where the cgroup does not say."""
    if not cgroup:
        return {"app_id": "", "unit": "", "cgroup": ""}
    ref = appprobe.parse_cgroup(cgroup)
    return {"app_id": ref.app_id or "", "unit": ref.unit or "", "cgroup": cgroup}


# ── storage ───────────────────────────────────────────────────────────────

class ActivityStore:
    def __init__(self, path: str | Path, retention_days: int = 14, max_rows: int = 200_000) -> None:
        self.path = Path(path)
        self.retention = int(retention_days) * 86400
        self.max_rows = int(max_rows)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():             # private from the first byte
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._db = sqlite3.connect(self.path)
        self._db.row_factory = sqlite3.Row
        try:
            self._db.executescript(_SCHEMA)
            # The whole file, not only the page the schema is on: damage further in would
            # otherwise surface as an error on some later read or write, every time.
            verdict = self._db.execute("PRAGMA quick_check(1)").fetchone()
            if verdict is None or verdict[0] != "ok":
                raise sqlite3.DatabaseError(f"the file fails its consistency check: {verdict[0] if verdict else '?'}")
        except sqlite3.Error:
            self._db.close()
            raise
        os.chmod(self.path, 0o600)

    def record(self, event: dict, now: float | None = None) -> None:
        """Add one blocked attempt; a retry of a recent one only raises its count."""
        now = int(time.time() if now is None else now)
        key = (event["direction"], event["proto"], event["dst"], int(event["dport"]),
               event.get("app_id", ""), event.get("unit", ""), event.get("uid"))
        row = self._db.execute(
            "SELECT id FROM events WHERE direction=? AND proto=? AND dst=? AND dport=? AND app_id=? "
            "AND unit=? AND uid IS ? AND last_seen>=? ORDER BY id DESC LIMIT 1",
            (*key, now - MERGE_SECONDS)).fetchone()
        if row is not None:
            self._db.execute("UPDATE events SET count=count+1, last_seen=?, sport=? WHERE id=?",
                             (now, int(event.get("sport", 0)), row["id"]))
        else:
            self._db.execute(
                f"INSERT INTO events ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))})",
                (now, now, 1, event["direction"], event["proto"], event.get("src", ""),
                 int(event.get("sport", 0)), event["dst"], int(event["dport"]),
                 event.get("interface", ""), event.get("uid"), event.get("app_id", ""),
                 event.get("unit", ""), event.get("cgroup", "")))
        self._db.commit()

    def recent(self, limit: int = 200) -> list[dict]:
        rows = self._db.execute(
            f"SELECT {', '.join(_COLUMNS)} FROM events ORDER BY last_seen DESC, id DESC LIMIT ?",
            (max(1, min(int(limit), 5000)),)).fetchall()
        return [dict(row) for row in rows]

    def prune(self, now: float | None = None) -> None:
        """Drop what is older than the retention time, then the oldest beyond the size limit."""
        now = int(time.time() if now is None else now)
        self._db.execute("DELETE FROM events WHERE last_seen < ?", (now - self.retention,))
        self._db.execute(
            "DELETE FROM events WHERE id NOT IN "
            "(SELECT id FROM events ORDER BY last_seen DESC, id DESC LIMIT ?)", (self.max_rows,))
        self._db.commit()

    def clear(self) -> int:
        removed = self._db.execute("DELETE FROM events").rowcount
        self._db.commit()
        return removed

    def close(self) -> None:
        self._db.close()


def open_store(path: str | Path, **options) -> tuple[ActivityStore | None, str]:
    """Open the record, whatever state its file is in. Returns (store or None, a note for the log).

    The record is a convenience; it must never be the reason the policy
    service does not start. A file SQLite cannot use (a power cut, a full
    disk) is put aside — one copy is kept for whoever wants to look — and a
    new record is started. Where even that fails there is no record.
    """
    path = Path(path)
    try:
        return ActivityStore(path, **options), ""
    except sqlite3.OperationalError as exc:
        # Locked by another process, read-only, cannot be opened: nothing is wrong with the
        # file itself. It is left exactly as it is; there is just no record this time.
        return None, f"the record of blocked connections cannot be used right now: {exc}"
    except sqlite3.Error as exc:
        damaged = path.with_name(path.name + ".damaged")
        try:
            for leftover in (path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm"),
                             path.with_name(path.name + "-journal")):
                leftover.unlink(missing_ok=True)
            os.replace(path, damaged)
            return ActivityStore(path, **options), (f"the record of blocked connections was damaged ({exc}); "
                                                    f"it was moved to {damaged} and a new one started")
        except (OSError, sqlite3.Error) as again:
            return None, f"the record of blocked connections cannot be used: {again}"
    except (OSError, ValueError) as exc:
        return None, f"the record of blocked connections cannot be used: {exc}"
