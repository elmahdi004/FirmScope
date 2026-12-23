"""SQLite storage for scans, stages, events, findings and components."""
import json
import sqlite3
import threading
import time
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, name TEXT, vendor TEXT, model TEXT, version TEXT, filename TEXT, sha256 TEXT, size INTEGER,
  status TEXT, created REAL, started REAL, finished REAL, options TEXT, summary TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS stages(
  scan_id TEXT, key TEXT, status TEXT, started REAL, finished REAL, progress REAL, message TEXT, result TEXT,
  PRIMARY KEY(scan_id, key));
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, ts REAL, type TEXT, stage TEXT, payload TEXT);
CREATE INDEX IF NOT EXISTS ev_scan ON events(scan_id, seq);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, rule TEXT, stage TEXT, title TEXT, severity TEXT, confidence TEXT,
  path TEXT, line INTEGER, evidence TEXT, detail TEXT, extra TEXT, triage TEXT DEFAULT 'open', note TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS fi_scan ON findings(scan_id);
"""
_local = threading.local()
_changed = threading.Condition()


def conn() -> sqlite3.Connection:
    c = getattr(_local, "c", None)
    if c is None or getattr(_local, "path", None) != str(config.DB_PATH):
        config.ensure_dirs()
        c = sqlite3.connect(config.DB_PATH, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript(SCHEMA)
        _local.c, _local.path = c, str(config.DB_PATH)
    return c


@contextmanager
def tx():
    c = conn()
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise


def rows(sql, *args):
    return [dict(r) for r in conn().execute(sql, args)]


def one(sql, *args):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def event(scan_id, type_, stage=None, **payload):
    with tx() as c:
        c.execute("INSERT INTO events(scan_id,ts,type,stage,payload) VALUES(?,?,?,?,?)",
                  (scan_id, time.time(), type_, stage, json.dumps(payload)))
    with _changed:
        _changed.notify_all()


def wait_event(timeout=10):
    with _changed:
        _changed.wait(timeout)


def events_after(scan_id, seq, limit=500):
    out = rows("SELECT * FROM events WHERE scan_id=? AND seq>? ORDER BY seq LIMIT ?", scan_id, seq, limit)
    for e in out:
        e["payload"] = json.loads(e["payload"] or "{}")
    return out


def get_scan(scan_id):
    s = one("SELECT * FROM scans WHERE id=?", scan_id)
    if s:
        for k in ("options", "summary"):
            s[k] = json.loads(s[k]) if s[k] else {}
    return s


def set_scan(scan_id, **kw):
    for k in ("options", "summary"):
        if k in kw:
            kw[k] = json.dumps(kw[k])
    with tx() as c:
        c.execute(f"UPDATE scans SET {','.join(k + '=?' for k in kw)} WHERE id=?", (*kw.values(), scan_id))


def set_stage(scan_id, key, **kw):
    if "result" in kw:
        kw["result"] = json.dumps(kw["result"])
    with tx() as c:
        c.execute("INSERT OR IGNORE INTO stages(scan_id,key,status,progress) VALUES(?,?,'pending',0)", (scan_id, key))
        c.execute(f"UPDATE stages SET {','.join(k + '=?' for k in kw)} WHERE scan_id=? AND key=?",
                  (*kw.values(), scan_id, key))


def stage_result(scan_id, key):
    r = one("SELECT result FROM stages WHERE scan_id=? AND key=?", scan_id, key)
    return json.loads(r["result"]) if r and r["result"] else {}


CONFIDENCE = ["confirmed", "high", "medium", "low"]


def findings(scan_id):
    from .catalog import enrich
    out = rows("SELECT * FROM findings WHERE scan_id=?", scan_id)
    for f in out:
        f["extra"] = json.loads(f["extra"] or "{}")
        enrich(f)
    out.sort(key=lambda f: (f["rank"], CONFIDENCE.index(f["confidence"]), f["rule"], f["path"] or ""))
    return out
