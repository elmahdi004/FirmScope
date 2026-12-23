"""Turns raw scan data into what the HTML and PDF report shows: numbered findings, first actions, charts and code excerpts."""
import re

from . import catalog

SHOWN = [s for s in catalog.SEVERITIES if s != "info"]
CLOSED = ("false_positive", "fixed")
VERDICT = {"reject": ("Reject", "Do not buy or release this firmware as it is."),
           "conditional": ("Accept with conditions", "Use it only after the open points are fixed or checked by hand."),
           "accept": ("Accept", "No check found a reason against this firmware.")}
GRADES = (("A", 0, 10), ("B", 10, 30), ("C", 30, 55), ("D", 55, 80), ("F", 80, 100))
PROTECTIONS = (("nx", "Memory for data cannot run code (NX)"), ("canary", "Stack overflow detection (canary)"),
               ("pie", "Random load address (PIE)"), ("relro", "Read-only link tables (RELRO)"), ("fortify", "Checked C functions (FORTIFY)"))
KINDS = {"squashfs": "SquashFS file system", "jffs2": "JFFS2 file system", "cramfs": "CramFS file system", "ubi": "UBI volume", "tar": "TAR archive",
         "zip": "ZIP archive", "cpio": "CPIO archive", "uimage": "Kernel (uImage)", "kernel": "Kernel", "lzma": "LZMA data", "xz": "XZ data",
         "gzip": "Gzip data", "bzip2": "Bzip2 data", "uboot": "U-Boot boot loader", "dtb": "Device tree", "config": "Saved settings"}
FILES = {"squashfs", "jffs2", "cramfs", "ubi", "tar", "zip", "cpio"}
PACKED = {"uimage", "kernel", "lzma", "xz", "gzip", "bzip2"}


def area(kind):
    return "files" if kind in FILES else "packed" if kind in PACKED else "other"


def flash_map(entropy, layout, total, width=1000, height=110, strip=26):
    """The image from start to end: entropy as a line, the recognised parts as a strip below it."""
    n = max(1, len(entropy) - 1)
    line = "".join(f"{'L' if i else 'M'}{i / n * width:.1f},{height - v / 8 * height:.1f}" for i, v in enumerate(entropy))
    parts = [dict(x=round(p["offset"] / total * width, 1), w=round(max(3.5, p["size"] / total * width), 1), area=area(p["kind"]),
                  name=KINDS.get(p["kind"], p["kind"]), offset=p["offset"], size=p["size"]) for p in layout] if total else []
    return dict(width=width, height=height, strip=strip, line=line, fill=f"{line}L{width},{height}L0,{height}Z" if line else "", parts=parts,
                areas=[a for a in ("files", "packed", "other") if any(p["area"] == a for p in parts)])


def fingerprint(entropy, width=1000, height=100, bars=125):
    """The same entropy as a row of bars. It decorates the cover, and every image has its own."""
    if not entropy:
        return []
    step, w = len(entropy) / bars, width / bars
    out = []
    for i in range(bars):
        cut = entropy[int(i * step):max(int(i * step) + 1, int((i + 1) * step))]
        h = max(1.5, sum(cut) / len(cut) / 8 * height)
        out.append(dict(x=round(i * w, 1), y=round(height - h, 1), w=round(w * 0.5, 1), h=round(h, 1)))
    return out


def excerpt(fn, before=7, after=3):
    """The lines around the dangerous calls of a decompiled function."""
    names = {c["callee"] for c in fn["calls"] if c["risky"]}
    if not names or not fn.get("code"):
        return []
    call = re.compile(r"\b(?:PTR_)?(?:%s)(?:_[0-9a-f]{6,})?\b" % "|".join(map(re.escape, names)))
    code = fn["code"].strip("\n").split("\n")
    hits = [i for i, x in enumerate(code) if call.search(x)]
    if not hits:
        return []
    start = max(0, hits[0] - before)
    stop = min(len(code), max(h for h in hits if h - hits[0] <= 12) + after + 1)
    return [dict(no=i + 1, text=code[i] if len(code[i]) < 170 else code[i][:169] + "…", hit=i in hits) for i in range(start, stop)]


def vulnerabilities(finding, results, limit=5):
    """The CVE entries behind a finding, in the order in which the finding lists them."""
    extra, cves = finding.get("extra") or {}, results.get("cves") or {}
    if finding["rule"] == "cve.device":
        known = cves.get("device", [])
    else:
        known = next((c.get("cves", []) for c in cves.get("components", []) if (c["name"], c["version"]) == (extra.get("component"), extra.get("version"))), [])
    by_id = {c["id"]: c for c in known}
    return [by_id[i] for i in extra.get("cves", []) if i in by_id][:limit]


def view(d):
    summary, results = d["summary"], d["results"]
    live = [f for f in d["findings"] if f["triage"] not in CLOSED]
    main = [f for f in live if f["severity"] != "info"]
    counts = {(c["name"], c["version"]): c.get("count", 0) for c in d["components"]}
    for i, f in enumerate(main, 1):
        f["no"] = f"F-{i:02d}"
        f["vulns"] = vulnerabilities(f, results, 3 if f["rule"] == "cve.component" else 5) if f["rule"] in ("cve.component", "cve.device") else []
        f["total"] = counts.get((f["extra"].get("component"), f["extra"].get("version")), len(f["extra"].get("cves", []))) if f["vulns"] else 0

    todo = {}
    for f in main:                                             # findings are sorted, so the worst rule comes first
        if f["severity"] in ("critical", "high"):
            a = todo.setdefault(f["rule"], dict(severity=f["severity"], title=f["title"], fix=f["fix"], refs=[]))   # one finding: its own words
            a["refs"].append(f["no"])
            if len(a["refs"]) > 1:
                a["title"] = catalog.RULES[f["rule"]]["title"]

    areas = {}
    for f in main:
        areas.setdefault(f["category"], dict.fromkeys(SHOWN, 0))[f["severity"]] += 1
    areas = sorted(((k, v, sum(v.values())) for k, v in areas.items()), key=lambda x: (-x[2], x[0]))
    checks = summary["gate"]["checks"]
    failed = [c for c in checks if c["passed"] is False]

    intake, unpack = results.get("intake") or {}, results.get("unpack") or {}
    programs = results.get("binaries") or {}
    code = []
    for t in (results.get("ghidra") or {}).get("targets", []):
        risky = [fn for fn in t["results"] if fn.get("risky")]
        shown = [dict(name=fn["name"], entry=fn["entry"], callers=fn.get("calledBy", [])[:4], lines=excerpt(fn),
                      calls=[c for c in fn["calls"] if c["risky"]][:4]) for fn in risky[:2]]
        code.append(dict(path=t["path"], functions=t["functions"], risky=t["risky"], shown=shown, more=len(risky) - len(shown)))
    comps = []
    for c in d["components"]:
        cv = c.get("cves") or []
        comps.append(dict(c, top=max([v.get("cvss") or 0 for v in cv], default=0), likely=max([v.get("epss") or 0 for v in cv], default=0),
                          kev=sum(1 for v in cv if v.get("kev"))))
    comps.sort(key=lambda c: (-c["kev"], -c.get("count", 0), c["name"].lower()))
    return dict(
        verdict=VERDICT[summary["gate"]["verdict"]], failed=len(failed), blocking=sum(c["blocking"] for c in failed),
        untested=sum(c["passed"] is None for c in checks), grades=[dict(name=g, start=a, width=b - a, on=g == summary["grade"]) for g, a, b in GRADES],
        groups=[(s, [f for f in main if f["severity"] == s]) for s in SHOWN if any(f["severity"] == s for f in main)],
        actions=list(todo.values()), areas=areas, widest=max([a[2] for a in areas], default=1),
        info=[f for f in live if f["severity"] == "info"], closed=[f for f in d["findings"] if f["triage"] in CLOSED],
        confirmed=sum(f["triage"] == "confirmed" for f in live), bars=fingerprint(intake.get("entropy") or []),
        map=flash_map(intake.get("entropy") or [], unpack.get("layout") or [], d["scan"]["size"] or 0),
        parts=[dict(p, about=KINDS.get(p["kind"], p["kind"])) for p in unpack.get("parts", [])],
        protections=[(name, programs["coverage"].get(k, 0)) for k, name in PROTECTIONS] if programs.get("programs") else [], programs=programs.get("programs", 0),
        comps=comps, code=code, shown=SHOWN)
