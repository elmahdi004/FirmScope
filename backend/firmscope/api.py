"""HTTP API and web app server."""
import asyncio
import hashlib
import json
import os
import re
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from . import __version__, catalog, config, db, engine, reporting, util

manager = engine.Manager()
# Refuse unknown Host headers: this blocks DNS rebinding from a hostile web page.
HOSTS = {"localhost", "127.0.0.1", "testserver", *filter(None, os.environ.get("FIRMSCOPE_HOSTS", "").split(","))}
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; "
       "base-uri 'none'; frame-ancestors 'self'; form-action 'none'")


@asynccontextmanager
async def lifespan(app):
    db.conn()
    manager.recover()
    yield
    for ctx in list(manager.active.values()):
        ctx.cancel.set()


app = FastAPI(title="FirmScope", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.headers.get("host", "").rsplit(":", 1)[0] not in HOSTS:
        return JSONResponse({"detail": "Unknown host name. Add it to FIRMSCOPE_HOSTS."}, 421)
    # A custom header cannot be sent cross-site without permission, so this stops forged requests.
    if request.method not in ("GET", "HEAD") and request.headers.get("x-firmscope") != "1":
        return JSONResponse({"detail": "Missing X-FirmScope header."}, 403)
    r = await call_next(request)
    r.headers.setdefault("Content-Security-Policy", CSP)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    return r


def scan_or_404(scan_id):
    s = db.get_scan(scan_id) if re.fullmatch(r"[0-9a-f]{12}", scan_id) else None
    if not s:
        raise HTTPException(404, "This scan does not exist.")
    return s


def clean(text, n=80):
    return re.sub(r"[\x00-\x1f\x7f]", "", text or "").strip()[:n]


def start(path, filename, sha, size, q):
    options = dict(cves=q.get("cves", "1") == "1", ghidra=q.get("ghidra", "1") == "1", john=q.get("john", "1") == "1",
                   vendor=clean(q.get("vendor")), model=clean(q.get("model")))
    return manager.create(path, filename, sha, size, clean(q.get("name")) or filename, options["vendor"], options["model"],
                          clean(q.get("version")), options)


@app.post("/api/scans")
async def upload(request: Request):
    """The file is the raw request body, so large images are streamed to disk and never held in memory."""
    q = request.query_params
    filename = clean(Path(q.get("filename", "firmware.bin").replace("\\", "/")).name, 160) or "firmware.bin"
    config.ensure_dirs()
    tmp, h, size = config.UPLOADS / f".{os.urandom(8).hex()}.part", hashlib.sha256(), 0
    try:
        with open(tmp, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > config.MAX_UPLOAD:
                    raise HTTPException(413, f"The file is larger than {util.human(config.MAX_UPLOAD)}.")
                h.update(chunk)
                await asyncio.to_thread(f.write, chunk)
        if size < 1024:
            raise HTTPException(400, "The file is too small to be a firmware image.")
        dst = config.UPLOADS / h.hexdigest()
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    return {"id": start(dst, filename, h.hexdigest(), size, q)}


def sample_files():
    root, out = config.SAMPLES, []
    if not root.is_dir():
        return out
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".") and Path(base, d) != config.PROJECT and len(Path(base, d).relative_to(root).parts) < 4]
        for n in sorted(names):
            p = Path(base, n)
            if not n.startswith(".") and not p.is_symlink() and 65536 <= p.stat().st_size <= config.MAX_UPLOAD \
                    and re.search(r"\.(bin|img|zip|tar|t?gz|trx|chk|fw|rom|dav|pkg|ubi|squashfs|bz2|xz|7z)$", n, re.I):
                out.append(dict(path=str(p.relative_to(root)), name=n, size=p.stat().st_size))
    return out


@app.get("/api/samples")
def samples():
    return sample_files()


@app.post("/api/samples/scan")
def scan_sample(request: Request, path: str):
    if path not in {s["path"] for s in sample_files()}:
        raise HTTPException(404, "This file is not in the firmware folder.")
    src = config.SAMPLES / path
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    config.ensure_dirs()
    dst = config.UPLOADS / sha
    if not dst.exists():
        shutil.copyfile(src, dst)
    return {"id": start(dst, src.name, sha, src.stat().st_size, request.query_params)}


@app.get("/api/meta")
def meta():
    from .stages import PIPELINE
    from .stages.ghidra import tool
    return dict(version=__version__, owasp=catalog.OWASP, etsi=catalog.ETSI, severities=catalog.SEVERITIES, max_upload=config.MAX_UPLOAD,
                tools={"Ghidra": bool(tool()), "binwalk": bool(shutil.which("binwalk")), "sasquatch": bool(shutil.which("sasquatch")),
                       "John the Ripper": bool(shutil.which("john"))},
                stages=[dict(key=s.key, title=s.title, about=s.about, needs=s.needs) for s in PIPELINE])


@app.get("/api/scans")
def scans():
    out = db.rows("SELECT id FROM scans ORDER BY created DESC LIMIT 200")
    return [db.get_scan(s["id"]) for s in out]


@app.get("/api/scans/{scan_id}")
def scan(scan_id: str):
    s = scan_or_404(scan_id)
    s["stages"] = db.rows("SELECT key,status,started,finished,progress,message FROM stages WHERE scan_id=?", scan_id)
    s["now"] = time.time()
    return s


@app.delete("/api/scans/{scan_id}")
def delete(scan_id: str):
    s = scan_or_404(scan_id)
    if scan_id in manager.active:
        raise HTTPException(409, "Stop the scan before deleting it.")
    shutil.rmtree(config.SCANS / scan_id, ignore_errors=True)
    with db.tx() as c:
        for t in ("findings", "events", "stages"):
            c.execute(f"DELETE FROM {t} WHERE scan_id=?", (scan_id,))
        c.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    if not db.one("SELECT 1 x FROM scans WHERE sha256=?", s["sha256"]):
        (config.UPLOADS / s["sha256"]).unlink(missing_ok=True)
    return {"ok": True}


@app.post("/api/scans/{scan_id}/cancel")
def cancel(scan_id: str):
    scan_or_404(scan_id)
    return {"ok": manager.cancel(scan_id)}


@app.post("/api/scans/{scan_id}/rerun")
def rerun(scan_id: str):
    s = scan_or_404(scan_id)
    image = config.UPLOADS / s["sha256"]
    if not image.exists():
        raise HTTPException(410, "The firmware file is no longer stored.")
    return {"id": manager.create(image, s["filename"], s["sha256"], s["size"], s["name"], s["vendor"], s["model"], s["version"], s["options"])}


@app.get("/api/scans/{scan_id}/events")
async def events(scan_id: str, request: Request, after: int = 0):
    scan_or_404(scan_id)
    after = int(request.headers.get("last-event-id") or after)

    async def stream():
        seq, idle = after, 0
        while not await request.is_disconnected():
            batch = await asyncio.to_thread(db.events_after, scan_id, seq)
            for e in batch:
                seq = e["seq"]
                body = json.dumps({k: e[k] for k in ("seq", "ts", "type", "stage", "payload")})
                yield f"id: {seq}\ndata: {body}\n\n"
            if batch:
                idle = 0
                continue
            idle += 1
            if idle % 15 == 0:
                yield ": keep-alive\n\n"
            await asyncio.to_thread(db.wait_event, 1)
    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@app.get("/api/scans/{scan_id}/log")
def log(scan_id: str):
    scan_or_404(scan_id)
    return db.events_after(scan_id, 0, 5000)


@app.get("/api/scans/{scan_id}/findings")
def findings(scan_id: str):
    scan_or_404(scan_id)
    return db.findings(scan_id)


@app.patch("/api/scans/{scan_id}/findings/{fid}")
async def triage(scan_id: str, fid: int, request: Request):
    scan_or_404(scan_id)
    body = await request.json()
    state = body.get("triage", "open")
    if state not in ("open", "confirmed", "false_positive", "accepted", "fixed"):
        raise HTTPException(400, "Unknown state.")
    with db.tx() as c:
        n = c.execute("UPDATE findings SET triage=?, note=? WHERE id=? AND scan_id=?", (state, clean(body.get("note"), 2000), fid, scan_id)).rowcount
    if not n:
        raise HTTPException(404, "This finding does not exist.")
    from .stages.report import summarise
    return {"summary": await asyncio.to_thread(summarise, scan_id)}


@app.get("/api/scans/{scan_id}/results/{stage}")
def results(scan_id: str, stage: str):
    scan_or_404(scan_id)
    return db.stage_result(scan_id, stage)


@app.get("/api/scans/{scan_id}/file")
def view_file(scan_id: str, path: str, download: int = 0):
    scan_or_404(scan_id)
    try:
        p = util.safe_join(config.SCANS / scan_id / "extracted", path)
    except ValueError:
        raise HTTPException(400, "This path is outside the firmware.")
    if not p.is_file():
        raise HTTPException(404, "This file does not exist, or it is a link to a missing file.")
    if download:
        return FileResponse(p, media_type="application/octet-stream", filename=re.sub(r"[^\w.\-]", "_", p.name))
    data = util.read(p, 400_000)
    size = p.stat().st_size
    if util.is_text(data):
        return dict(kind="text", size=size, content=data.decode("utf-8", "replace"), cut=size > len(data))
    head = data[:8192]
    rows = [f"{i:08x}  {head[i:i + 16].hex(' '):<47}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in head[i:i + 16]) for i in range(0, len(head), 16)]
    return dict(kind="hex", size=size, content="\n".join(rows), cut=size > len(head), strings=[s for s in util.strings(data, 6)][:600])


@app.post("/api/scans/{scan_id}/ghidra")
def run_ghidra(scan_id: str, path: str):
    s = scan_or_404(scan_id)
    from .stages import ghidra
    if scan_id in manager.active:
        raise HTTPException(409, "Another step is still running for this firmware.")
    bins = db.stage_result(scan_id, "binaries")
    if path not in {b["path"] for b in bins.get("binaries", [])}:
        raise HTTPException(404, "This program is not in the firmware.")
    if not ghidra.tool():
        raise HTTPException(503, "Ghidra is not installed.")
    ctx = engine.Context(scan_id, config.UPLOADS / s["sha256"], config.SCANS / scan_id, s["options"], results={"binaries": bins})
    ctx._seen = {(f["rule"], f["path"], f["line"], f["title"]) for f in db.findings(scan_id)}
    manager.active[scan_id] = ctx

    def job():
        try:
            ghidra.on_demand(ctx, path)
        finally:
            manager.active.pop(scan_id, None)
    manager.pool.submit(job)
    return {"ok": True}


TYPES = {"html": "text/html; charset=utf-8", "pdf": "application/pdf", "json": "application/json", "md": "text/markdown; charset=utf-8",
         "sarif": "application/sarif+json", "sbom": "application/vnd.cyclonedx+json"}


@app.get("/api/scans/{scan_id}/report.{fmt}")
def report(scan_id: str, fmt: str, redact: int = 0, download: int = 0):
    s = scan_or_404(scan_id)
    if fmt not in TYPES:
        raise HTTPException(404, "Unknown format.")
    if not s["summary"]:
        raise HTTPException(409, "The report is not ready yet.")
    data = reporting.collect(scan_id)
    if redact:
        data = reporting.redact(data)
    make = dict(html=reporting.html, pdf=reporting.pdf, json=reporting.as_json, md=reporting.markdown, sarif=reporting.sarif, sbom=reporting.cyclonedx)[fmt]
    name = re.sub(r"[^\w.\-]+", "_", s["name"])[:60] + {"sbom": ".cdx.json", "json": "_report.json"}.get(fmt, "." + fmt)
    head = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"}
    if download or fmt != "html":
        head["Content-Disposition"] = f'attachment; filename="{name}"'
    # The preview is open: draw the PDF now, so that it is ready when someone asks for it.
    later = BackgroundTask(reporting.pdf, data) if fmt == "html" and not download else None
    return Response(make(data), media_type=TYPES[fmt], headers=head, background=later)


@app.get("/api/compare")
def compare(ids: str):
    from .compare import compare as run
    wanted = [i for i in ids.split(",") if i][:6]
    if len(wanted) < 2:
        raise HTTPException(400, "Choose at least two scans.")
    for i in wanted:
        if scan_or_404(i)["status"] != "done":
            raise HTTPException(409, "Only finished scans can be compared.")
    return run(wanted)


if config.FRONTEND.is_dir():
    app.mount("/assets", StaticFiles(directory=config.FRONTEND / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404, "Unknown address.")
    f = config.FRONTEND / "favicon.svg" if path == "favicon.svg" else config.FRONTEND / "index.html"
    if not f.exists():
        return Response("The web app is not built yet. Run scripts/install.sh.", 503)
    return FileResponse(f, headers={"Cache-Control": "no-cache"})
