"""Step 8: score the image, apply the procurement gate and write all report formats."""
import re
from collections import Counter

from .. import catalog, db, reporting


def summarise(scan_id):
    items = db.findings(scan_id)
    comps = (db.stage_result(scan_id, "cves") or db.stage_result(scan_id, "components")).get("components", [])
    live = [f for f in items if f["triage"] not in ("false_positive", "fixed")]
    score, grade = catalog.risk(items)
    inventory, services = db.stage_result(scan_id, "inventory"), db.stage_result(scan_id, "services").get("services", [])
    untested = [n for n, ok in (
        (catalog.WEB_CHECK, any(re.search(r"\.(php\d?|phtml)$", f["path"]) for f in inventory.get("files", []))),
        (catalog.TLS_CHECK, any(s["about"] == "Web server" and (s["started"] or s.get("by_program")) for s in services))) if not ok]
    s = dict(score=score, grade=grade, total=len(live), severity={k: 0 for k in catalog.SEVERITIES} | Counter(f["severity"] for f in live),
             category=dict(Counter(f["category"] for f in live)), owasp=dict(Counter(f["owasp"] for f in live if f["severity"] != "info")),
             gate=catalog.gate(items, comps, untested), components=len(comps), cves=sum(c.get("count", 0) for c in comps if c["name"] != "Linux kernel"),
             kernel_cves=sum(c.get("count", 0) for c in comps if c["name"] == "Linux kernel"),
             kev=len({c["id"] for x in comps for c in x.get("cves", []) if c.get("kev")}),
             arch=inventory.get("arch", ""), files=inventory.get("count", 0))
    db.set_scan(scan_id, summary=s)
    return s


def run(sc):
    s = summarise(sc.scan_id)
    sc.progress(0.4, "Writing the reports")
    out = sc.work / "report"
    out.mkdir(exist_ok=True)
    data = reporting.collect(sc.scan_id)
    (out / "report.html").write_text(reporting.html(data), encoding="utf-8")
    (out / "report.json").write_text(reporting.as_json(data), encoding="utf-8")
    (out / "report.md").write_text(reporting.markdown(data), encoding="utf-8")
    (out / "report.sarif").write_text(reporting.sarif(data), encoding="utf-8")
    (out / "sbom.cdx.json").write_text(reporting.cyclonedx(data), encoding="utf-8")
    sc.log(f"Risk score {s['score']}/100 (grade {s['grade']}), procurement verdict: {s['gate']['verdict']}")
    return dict(_message=f"Score {s['score']}/100, grade {s['grade']}, {s['total']} findings", score=s["score"])
