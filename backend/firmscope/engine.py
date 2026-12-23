"""Pipeline engine: a small DAG scheduler. Stages whose inputs are ready run in parallel."""
import json
import shutil
import threading
import time
import traceback
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import catalog, config, db, util


@dataclass
class Stage:
    key: str
    title: str
    about: str
    func: Callable
    needs: tuple = ()
    critical: bool = False          # a failure here stops the scan
    enabled: Callable = lambda o: True


@dataclass
class Context:
    scan_id: str
    image: Path
    work: Path
    options: dict
    cancel: threading.Event = field(default_factory=threading.Event)
    results: dict = field(default_factory=dict)
    files: list = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _seen: set = field(default_factory=set)

    @property
    def root(self) -> Path:
        return self.work / "extracted"

    def check(self):
        if self.cancel.is_set():
            raise util.Cancelled()

    def bind(self, stage):
        return StageContext(self, stage)


class StageContext:
    """What a stage sees: the shared context plus its own log, progress and findings."""

    def __init__(self, ctx: Context, stage: str):
        self.ctx, self.stage, self._last, self.count = ctx, stage, 0.0, 0

    def __getattr__(self, name):
        return getattr(self.ctx, name)

    def log(self, message, level="info"):
        db.event(self.ctx.scan_id, "log", self.stage, message=str(message)[:1000], level=level)

    def progress(self, value, message=None):
        self.ctx.check()
        now = time.time()
        if now - self._last < 0.3 and value < 1:
            return
        self._last = now
        value = round(min(max(value, 0), 1), 3)
        kw = {"progress": value}
        if message:
            kw["message"] = message
        db.set_stage(self.ctx.scan_id, self.stage, **kw)
        db.event(self.ctx.scan_id, "progress", self.stage, value=value, message=message)

    def run(self, cmd, timeout=60, **kw):
        return util.run(cmd, timeout=timeout, cancel=self.ctx.cancel, **kw)

    def finding(self, rule, path="", evidence="", line=None, title=None, severity=None, confidence="high",
                detail="", **extra):
        meta = catalog.RULES[rule]
        title, severity = title or meta["title"], severity or meta["severity"]
        key = (rule, path, line, title)
        with self.ctx._lock:
            if key in self.ctx._seen:
                return
            self.ctx._seen.add(key)
            self.count += 1
        with db.tx() as c:
            fid = c.execute(
                "INSERT INTO findings(scan_id,rule,stage,title,severity,confidence,path,line,evidence,detail,extra) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (self.ctx.scan_id, rule, self.stage, title, severity, confidence, path, line,
                 str(evidence)[:4000], detail, json.dumps(extra))).lastrowid
        db.event(self.ctx.scan_id, "finding", self.stage, id=fid, title=title, severity=severity, path=path)


class Manager:
    """Queues scans and runs them in the background."""

    def __init__(self):
        self.pool = ThreadPoolExecutor(config.SCAN_WORKERS, thread_name_prefix="scan")
        self.active: dict[str, Context] = {}

    def recover(self):
        """Scans that were running when the server stopped cannot be resumed: say so."""
        for s in db.rows("SELECT id FROM scans WHERE status IN ('queued','running')"):
            db.set_scan(s["id"], status="failed", finished=time.time(), error="The server stopped during this scan.")
            with db.tx() as c:
                c.execute("UPDATE stages SET status='cancelled' WHERE scan_id=? AND status IN ('pending','running')",
                          (s["id"],))

    def create(self, image: Path, filename, sha256, size, name=None, vendor="", model="", version="", options=None):
        scan_id = uuid.uuid4().hex[:12]
        with db.tx() as c:
            c.execute("INSERT INTO scans(id,name,vendor,model,version,filename,sha256,size,status,created,options) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (scan_id, name or filename, vendor, model, version, filename, sha256, size, "queued", time.time(),
                       json.dumps(options or {})))
        ctx = Context(scan_id, image, config.SCANS / scan_id, options or {})
        self.active[scan_id] = ctx
        for st in stages():
            db.set_stage(scan_id, st.key, status="pending" if st.enabled(ctx.options) else "skipped")
        db.event(scan_id, "scan", status="queued")
        self.pool.submit(self._guard, ctx)
        return scan_id

    def cancel(self, scan_id):
        ctx = self.active.get(scan_id)
        if ctx:
            ctx.cancel.set()
        return bool(ctx)

    def _guard(self, ctx):
        try:
            run_scan(ctx)
        except Exception:
            traceback.print_exc()
            db.set_scan(ctx.scan_id, status="failed", finished=time.time(), error="Internal error, see the server log.")
            db.event(ctx.scan_id, "scan", status="failed")
        finally:
            self.active.pop(ctx.scan_id, None)


def stages():
    from .stages import PIPELINE
    return PIPELINE


def _run_stage(ctx: Context, st: Stage):
    sc, t0 = ctx.bind(st.key), time.time()
    db.set_stage(ctx.scan_id, st.key, status="running", started=t0, progress=0)
    db.event(ctx.scan_id, "stage", st.key, status="running")
    status, message, result = "done", "", {}
    try:
        ctx.check()
        result = st.func(sc) or {}
        message = result.pop("_message", "")
        status = result.pop("_status", "done")
    except util.Cancelled:
        status, message = "cancelled", "Cancelled"
    except Exception as e:
        traceback.print_exc()
        status, message = "failed", f"{type(e).__name__}: {e}"
        sc.log(message, "error")
    ctx.results[st.key] = result
    t1 = time.time()
    db.set_stage(ctx.scan_id, st.key, status=status, finished=t1, progress=1, message=message, result=result)
    db.event(ctx.scan_id, "stage", st.key, status=status, message=message, seconds=round(t1 - t0, 2), findings=sc.count)
    return status


def run_scan(ctx: Context):
    if ctx.work.exists():
        shutil.rmtree(ctx.work)
    ctx.root.mkdir(parents=True)
    db.set_scan(ctx.scan_id, status="running", started=time.time())
    db.event(ctx.scan_id, "scan", status="running")
    todo = [s for s in stages() if s.enabled(ctx.options)]
    names = {s.key for s in todo}
    done, running, failed = {}, {}, None
    with ThreadPoolExecutor(config.STAGE_WORKERS, thread_name_prefix="stage") as pool:
        while todo or running:
            for st in [s for s in todo if all(n in done or n not in names for n in s.needs)]:
                if failed or ctx.cancel.is_set():
                    break
                todo.remove(st)
                running[pool.submit(_run_stage, ctx, st)] = st
            if not running:
                break
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for f in finished:
                st = running.pop(f)
                done[st.key] = f.result()
                if st.critical and done[st.key] != "done":
                    failed = st
    for st in todo:
        db.set_stage(ctx.scan_id, st.key, status="cancelled")
        db.event(ctx.scan_id, "stage", st.key, status="cancelled")
    if ctx.cancel.is_set():
        status, err = "cancelled", None
    elif failed:
        status, err = "failed", f"The step '{failed.title}' failed, so the scan could not continue."
    else:
        status, err = "done", None
    db.set_scan(ctx.scan_id, status=status, finished=time.time(), error=err)
    db.event(ctx.scan_id, "scan", status=status, error=err)
