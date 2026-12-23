"""Compare several finished scans: scores, checks, shared secrets and shared components."""
from . import catalog, db


def finding_key(f):
    """Same problem in two images: part folders and versions differ, so compare the rule and the path inside the part."""
    return f["rule"], (f["path"] or "").split("/", 1)[-1], f["title"].split(":")[0] if f["rule"].startswith(("cve", "bin")) else ""


def compare(ids):
    cols, comps, prints, words = [], {}, {}, {}
    for i in ids:
        s, items = db.get_scan(i), db.findings(i)
        live = [f for f in items if f["triage"] not in ("false_positive", "fixed")]
        cov = db.stage_result(i, "binaries").get("coverage", {})
        cols.append(dict(id=i, name=s["name"], vendor=s["vendor"], model=s["model"], version=s["version"], size=s["size"], summary=s["summary"],
                         coverage=cov, owasp={k: sum(f["owasp"] == k and f["severity"] != "info" for f in live) for k in catalog.OWASP},
                         worst={k: min((f["rank"] for f in live if f["owasp"] == k), default=None) for k in catalog.OWASP},
                         top=[dict(title=f["title"], severity=f["severity"], path=f["path"]) for f in live[:6]],
                         keys={finding_key(f): f for f in live if f["severity"] != "info"}))
        for c in (db.stage_result(i, "cves") or db.stage_result(i, "components")).get("components", []):
            comps.setdefault(c["name"], {}).setdefault(i, []).append(dict(version=c["version"], cves=c.get("count"), eol=c["eol"]))
        for k in db.stage_result(i, "keys").get("keys", []):
            if k.get("fingerprint"):
                prints.setdefault(k["fingerprint"], []).append(dict(scan=i, path=k["path"], kind=k["kind"]))
        for a in db.stage_result(i, "credentials").get("accounts", []):
            if a.get("hash"):
                words.setdefault(a["hash"], []).append(dict(scan=i, path=a["path"], user=a["user"]))
    several = lambda d: [dict(value=k[:24], where=v) for k, v in d.items() if len({x["scan"] for x in v}) > 1]
    diff = None
    if len(cols) == 2:
        a, b = cols[0]["keys"], cols[1]["keys"]
        brief = lambda f: dict(title=f["title"], severity=f["severity"], path=f["path"], rank=f["rank"])
        diff = dict(only_first=sorted((brief(a[k]) for k in a.keys() - b.keys()), key=lambda f: f["rank"]),
                    only_second=sorted((brief(b[k]) for k in b.keys() - a.keys()), key=lambda f: f["rank"]), both=len(a.keys() & b.keys()))
    for c in cols:
        c.pop("keys")
    return dict(scans=cols, components=[dict(name=n, versions=v) for n, v in sorted(comps.items(), key=lambda x: (-len(x[1]), x[0].lower()))],
                shared_keys=several(prints), shared_hashes=several(words), diff=diff, owasp=catalog.OWASP)
