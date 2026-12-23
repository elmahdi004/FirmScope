"""Report formats: HTML/PDF, JSON, Markdown, SARIF (code scanning) and CycloneDX (SBOM)."""
import hashlib
import json
import re
import threading
import time
import uuid
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from . import __version__, catalog, config, db, present

env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True, trim_blocks=True, lstrip_blocks=True)


def when(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def size(n):
    from .util import human
    return human(n or 0)



def lines(text, n):
    """The first n whole lines, each cut to a readable length."""
    all_ = text.splitlines()
    out = [x if len(x) <= 230 else x[:229] + "…" for x in all_[:n]]
    return "\n".join(out + ([f"... and {len(all_) - n} more"] if len(all_) > n else []))


def clip(text, n):
    """One line of at most n characters, cut between two words."""
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0].rstrip(",.;:") + "…"


def css(text):
    """A name inside a CSS string: keep only characters that cannot end the string or the style block."""
    return re.sub(r"[^\w .,:()+/-]", " ", str(text))[:70]


env.filters.update(when=when, size=size, lines=lines, clip=clip, css=css)


def collect(scan_id):
    scan = db.get_scan(scan_id)
    stages = {r["key"]: r for r in db.rows("SELECT * FROM stages WHERE scan_id=?", scan_id)}
    res = {k: json.loads(v["result"]) if v["result"] else {} for k, v in stages.items()}
    from .engine import stages as pipeline
    steps = [dict(key=s.key, title=s.title, about=s.about, status=stages[s.key]["status"], message=stages[s.key]["message"] or "",
                  seconds=round((stages[s.key]["finished"] or 0) - (stages[s.key]["started"] or 0), 1) if stages[s.key]["finished"] else None)
             for s in pipeline() if s.key in stages]
    comps = (res.get("cves") or {}).get("components") or res.get("components", {}).get("components", [])
    return dict(scan=scan, steps=steps, findings=db.findings(scan_id), components=comps, results=res, summary=scan["summary"],
                owasp=catalog.OWASP, etsi=catalog.ETSI, version=__version__, generated=time.time())


def redact(data):
    """Hide passwords, hashes and saved device settings, for reports that leave the team."""
    data = json.loads(json.dumps(data))
    secret = {a["password"] for a in data["results"].get("credentials", {}).get("accounts", []) if a.get("password")}
    secret |= {a["hash"] for a in data["results"].get("credentials", {}).get("accounts", []) if a.get("hash")}
    secret |= {s["value"] for s in data["results"].get("credentials", {}).get("secrets", [])}
    for f in data["findings"]:
        if f["rule"].startswith("cred."):
            f["evidence"] = "(hidden)"
            for s in sorted(secret, key=len, reverse=True):
                f["title"] = f["title"].replace(f"'{s}'", "'•••'")
            f["extra"].pop("password", None)
    for c in [c for x in (data["summary"], data["scan"]["summary"]) for c in x.get("gate", {}).get("checks", [])]:   # reasons repeat finding titles
        for s in sorted(secret, key=len, reverse=True):
            c["reasons"] = [r.replace(f"'{s}'", "'•••'") for r in c["reasons"]]
    for a in data["results"].get("credentials", {}).get("accounts", []):
        a["password"] = "•••" if a.get("password") else None
        a.pop("hash", None)
    for s in data["results"].get("credentials", {}).get("secrets", []):
        s["value"] = "•••"
    hidden = sorted((s for s in secret if s and len(s) >= 4), key=len, reverse=True)
    def mask(text):                      # decompiled code and notes may repeat a value
        for s in hidden:
            text = text.replace(s, "•••")
        return text
    for f in data["findings"]:
        f["note"] = mask(f["note"] or "")
    for t in data["results"].get("ghidra", {}).get("targets", []):
        for fn in t["results"]:
            fn["code"] = mask(fn.get("code") or "")
    data["redacted"] = True
    return data


def html(data):
    return env.get_template("report.html.j2").render(**data, v=present.view(data), shown=present.SHOWN)


PDF_LOCK = threading.Lock()


def pdf(data):
    from weasyprint import HTML

    def no_fetch(url, *a, **k):          # the report is self-contained: never load anything
        raise ValueError("external resources are blocked")
    page = html(data)
    # Drawing a long report takes seconds, so an unchanged report is drawn only once.
    folder = config.SCANS / data["scan"]["id"] / "report"
    file = folder / f"{hashlib.sha256(page.encode()).hexdigest()[:20]}.pdf"
    with PDF_LOCK:                       # a click during the drawing waits for it instead of starting it again
        if file.is_file():
            return file.read_bytes()
        out = HTML(string=page, url_fetcher=no_fetch).write_pdf()
        if folder.is_dir():
            for old in sorted(folder.glob("*.pdf"), key=lambda x: x.stat().st_mtime)[:-3]:
                old.unlink(missing_ok=True)
            tmp = file.with_suffix(".tmp")
            tmp.write_bytes(out)
            tmp.replace(file)
    return out


def as_json(data):
    keep = {k: v for k, v in data.items() if k not in ("results", "owasp", "etsi")}
    r = data["results"]
    keep["image"] = {k: r.get("intake", {}).get(k) for k in ("hashes", "type", "mean_entropy")}
    keep["parts"] = r.get("unpack", {}).get("parts", [])
    keep["services"] = r.get("services", {}).get("services", [])
    keep["accounts"] = r.get("credentials", {}).get("accounts", [])
    keep["hardening"] = r.get("binaries", {}).get("coverage", {})
    keep["device_advisories"] = r.get("cves", {}).get("device", [])
    return json.dumps(keep, indent=2, ensure_ascii=False)


def _md(s):
    return re.sub(r"([|\\`*_<>\[\]])", r"\\\1", str(s)).replace("\n", " ")


def markdown(d):
    s, m = d["scan"], d["summary"]
    out = [f"# Firmware security report: {_md(s['name'])}", "",
           f"- **Risk score:** {m['score']}/100 (grade {m['grade']})", f"- **Procurement verdict:** {m['gate']['verdict']}",
           f"- **SHA-256:** `{s['sha256']}`", f"- **Scanned:** {when(s['started'])}, FirmScope {d['version']}", "",
           "| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
           "| " + " | ".join(str(m["severity"][k]) for k in catalog.SEVERITIES) + " |", "", "## Findings", ""]
    for f in d["findings"]:
        if f["triage"] in ("false_positive", "fixed"):
            continue
        out += [f"### [{f['severity'].upper()}] {_md(f['title'])}", "",
                f"- Where: `{f['path']}`" + (f" line {f['line']}" if f["line"] else ""),
                f"- {f['cwe']}, OWASP {f['owasp']} ({f['owasp_name']}), ETSI EN 303 645 {f['etsi']}, confidence {f['confidence']}",
                f"- Why it matters: {f['why']}", f"- Fix: {f['fix']}", ""]
        if f["evidence"]:
            fence = "```" if "```" not in f["evidence"] else "~~~~"
            out += [fence, f["evidence"][:1200], fence, ""]
    out += ["## Components", "", "| Component | Version | Known CVEs | Status |", "|---|---|---|---|"]
    out += [f"| {_md(c['name'])} | {_md(c['version'])} | {c.get('count', '-')} | {'outdated' if c['eol'] else 'current'} |" for c in d["components"]]
    return "\n".join(out) + "\n"


def sarif(d):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    points = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.5", "info": "0.0"}
    used = sorted({f["rule"] for f in d["findings"]})
    rules = [dict(id=r, name=re.sub(r"\W", "", catalog.RULES[r]["title"].title()), shortDescription=dict(text=catalog.RULES[r]["title"]),
                  fullDescription=dict(text=catalog.RULES[r]["why"]), help=dict(text=catalog.RULES[r]["fix"]),
                  properties={"security-severity": points[catalog.RULES[r]["severity"]], "tags": ["security", catalog.RULES[r]["cwe"]]}) for r in used]
    results = []
    for f in d["findings"]:
        loc = dict(physicalLocation=dict(artifactLocation=dict(uri=re.sub(r"[^\w/.\-]", "_", f["path"] or "image")),
                                         region=dict(startLine=max(1, f["line"] or 1))))
        results.append(dict(ruleId=f["rule"], level=level[f["severity"]], message=dict(text=f["title"]), locations=[loc]))
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [
        dict(tool=dict(driver=dict(name="FirmScope", version=d["version"], rules=rules)), results=results)]}, indent=2)


def cyclonedx(d):
    comps, vulns = [], {}
    for i, c in enumerate(d["components"]):
        ref = f"comp-{i}"
        kind = "a" if c["name"] != "Linux kernel" else "o"
        comps.append({"type": "operating-system" if kind == "o" else "library", "bom-ref": ref, "name": c["name"], "version": c["version"],
                      "cpe": f"cpe:2.3:{kind}:{c['cpe']}:{c['version']}:*:*:*:*:*:*:*",
                      "evidence": {"occurrences": [{"location": p} for p in c["paths"][:10]]}})
        for v in c.get("cves", []):
            e = vulns.setdefault(v["id"], {"id": v["id"], "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v['id']}"},
                                           "ratings": [{"score": v["cvss"], "vector": v["vector"]}] if v.get("cvss") else [], "affects": []})
            e["affects"].append({"ref": ref})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
                       "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                    "tools": {"components": [{"type": "application", "name": "FirmScope", "version": d["version"]}]},
                                    "component": {"type": "firmware", "name": d["scan"]["name"], "version": d["scan"]["version"] or "unknown",
                                                  "hashes": [{"alg": "SHA-256", "content": d["scan"]["sha256"]}]}},
                       "components": comps, "vulnerabilities": list(vulns.values())}, indent=2)
