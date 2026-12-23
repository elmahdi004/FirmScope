"""Command line: scan one image and fail the build when it is too risky.

  python3 -m firmscope.cli scan firmware.bin --vendor Netgear --model WNAP320 --fail-on high
"""
import argparse
import hashlib
import shutil
import sys
import threading
from pathlib import Path

from . import catalog, config, db, engine, reporting


def follow(scan_id, stop):
    seq = 0
    while True:
        last = stop.is_set()
        for e in db.events_after(scan_id, seq):
            seq, p = e["seq"], e["payload"]
            if e["type"] == "stage" and p["status"] != "running":
                print(f"[{e['stage']:<11}] {p['status']:<9} {p.get('seconds', 0):>6}s  {p.get('message') or ''}", flush=True)
            elif e["type"] == "log" and p["level"] != "info":
                print(f"[{e['stage']:<11}] {p['level']}: {p['message']}", flush=True)
        if last:
            return
        db.wait_event(1)


def main():
    a = argparse.ArgumentParser(prog="firmscope", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = a.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a firmware image")
    s.add_argument("file", type=Path)
    for o in ("name", "vendor", "model", "version"):
        s.add_argument("--" + o, default="")
    s.add_argument("--no-ghidra", action="store_true")
    s.add_argument("--no-cves", action="store_true")
    s.add_argument("--out", type=Path, help="folder for the reports")
    s.add_argument("--fail-on", choices=catalog.SEVERITIES[:4], help="exit with 2 when a finding is at least this severe")
    sub.add_parser("prefetch", help="download vulnerability data for offline use")
    args = a.parse_args()
    db.conn()
    if args.cmd == "prefetch":
        from .stages import components, cves
        for cpe in dict.fromkeys(n for s in components.signatures() for n in (s["cpe"], *s.get("also", []))):
            try:
                items, src = cves.product_cves(cpe)
                print(f"{cpe:<65} {len(items):>6}  {src}", flush=True)
            except Exception as e:
                print(f"{cpe:<65} failed: {type(e).__name__}", flush=True)
        print("KEV entries:", len(cves.kev()))
        return 0
    data = args.file.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    config.ensure_dirs()
    if not (config.UPLOADS / sha).exists():
        shutil.copyfile(args.file, config.UPLOADS / sha)
    m = engine.Manager()
    sid = m.create(config.UPLOADS / sha, args.file.name, sha, len(data), args.name or args.file.name, args.vendor, args.model, args.version,
                   dict(cves=not args.no_cves, ghidra=not args.no_ghidra, vendor=args.vendor, model=args.model))
    stop = threading.Event()
    t = threading.Thread(target=follow, args=(sid, stop))
    t.start()
    m.pool.shutdown(wait=True)
    stop.set()
    t.join()
    scan = db.get_scan(sid)
    if scan["status"] != "done":
        print("Scan", scan["status"], scan["error"] or "")
        return 1
    r = scan["summary"]
    print(f"\n{scan['name']}: score {r['score']}/100 (grade {r['grade']}), verdict {r['gate']['verdict']}  [scan {sid}]")
    print("  " + ", ".join(f"{r['severity'][k]} {k}" for k in catalog.SEVERITIES))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for f in (config.SCANS / sid / "report").iterdir():
            shutil.copy(f, args.out)
        (args.out / "report.pdf").write_bytes(reporting.pdf(reporting.collect(sid)))
        print("Reports written to", args.out)
    if args.fail_on and any(r["severity"][k] for k in catalog.SEVERITIES[:catalog.SEVERITIES.index(args.fail_on) + 1]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
