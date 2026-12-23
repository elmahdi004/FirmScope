"""Step 6: match components with public vulnerabilities (NVD), with EPSS and CISA KEV as priority signals.

Only the product name is sent to NVD, never anything from the firmware itself. Version ranges are evaluated locally
because the exact version is often missing from NVD's product dictionary."""
import json
import re
import sqlite3
import threading
import time

import requests

from .. import config, db
from .components import version_key

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
AGENT = {"User-Agent": "FirmScope/1.0"}
_gate, _last = threading.Lock(), [0.0]


def cache():
    config.ensure_dirs()
    c = sqlite3.connect(config.CVE_DB, timeout=60)
    c.execute("CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, ts REAL, body TEXT)")
    return c


def cached(key, load, ttl_days=config.CVE_TTL_DAYS):
    """Returns (value, source). Falls back to an old copy when the network is down."""
    c = cache()
    try:
        row = c.execute("SELECT ts, body FROM cache WHERE key=?", (key,)).fetchone()
        if row and time.time() - row[0] < ttl_days * 86400:
            return json.loads(row[1]), "cache"
        try:
            value = load()
        except (requests.RequestException, ValueError):
            if row:
                return json.loads(row[1]), "old cache"
            raise
        with c:
            c.execute("INSERT OR REPLACE INTO cache VALUES(?,?,?)", (key, time.time(), json.dumps(value)))
        return value, "online"
    finally:
        c.close()


def nvd(params):
    """NVD allows 5 requests per 30 s without a key (50 with one)."""
    head = {**AGENT, **({"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {})}
    pause = 0.7 if config.NVD_API_KEY else 6.2
    for attempt in range(4):
        with _gate:
            time.sleep(max(0, _last[0] + pause - time.time()))
            _last[0] = time.time()
        r = requests.get(NVD, params=params, headers=head, timeout=60)
        if r.status_code in (403, 429, 503):
            time.sleep(6 * (attempt + 1))
            continue
        r.raise_for_status()
        return r.json()
    raise requests.RequestException("NVD is busy")


def slim(item, product=None):
    c = item["cve"]
    metric = next((c["metrics"][k][0] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2") if c.get("metrics", {}).get(k)), None)
    data = metric["cvssData"] if metric else {}
    ranges = []
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                part = m["criteria"].split(":")
                if m.get("vulnerable") and (product is None or ":".join(part[3:5]) == product):
                    ranges.append([part[5], part[6], m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                                   m.get("versionEndIncluding"), m.get("versionEndExcluding"), ":".join(part[3:5])])
    refs = c.get("references", [])
    return dict(id=c["id"], cvss=data.get("baseScore"), vector=data.get("vectorString", ""), ranges=ranges,
                published=c.get("published", "")[:10], status=c.get("vulnStatus", ""),
                text=next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")[:600],
                exploit=any("Exploit" in r.get("tags", []) for r in refs), cwe=next(
                    (d["value"] for w in c.get("weaknesses", []) for d in w["description"] if d["value"].startswith("CWE-")), ""))


def product_cves(cpe):
    def load():
        out, start = [], 0
        while True:
            page = nvd(dict(virtualMatchString=f"cpe:2.3:{'o' if cpe.startswith('linux:') else 'a'}:{cpe}", resultsPerPage=2000, startIndex=start))
            out += [slim(i, cpe) for i in page["vulnerabilities"]]
            start += page["resultsPerPage"]
            if start >= page["totalResults"] or not page["resultsPerPage"]:
                return out
    return cached("cpe:" + cpe, load)


def affects(version, ranges):
    v = version_key(version)
    for exact, update, si, se, ei, ee, _ in ranges:
        if exact not in ("*", "-"):
            full = exact + (update if update not in ("*", "-", "") else "")
            if version_key(exact) == v and (update in ("*", "-", "") or version_key(full) == v):
                return True
            if version_key(full) == v:
                return True
        elif exact == "*":
            if not any((si, se, ei, ee)):
                return True
            if (not si or v >= version_key(si)) and (not se or v > version_key(se)) \
                    and (not ei or v <= version_key(ei)) and (not ee or v < version_key(ee)):
                return True
    return False


def kev():
    def load():
        r = requests.get(KEV, headers=AGENT, timeout=30)
        r.raise_for_status()
        return [v["cveID"] for v in r.json()["vulnerabilities"]]
    return set(cached("kev", load, 3)[0])


def epss(ids):
    out = {}
    for i in range(0, len(ids), 80):
        chunk = sorted(ids)[i:i + 80]

        def load(chunk=chunk):
            r = requests.get(EPSS, params={"cve": ",".join(chunk)}, headers=AGENT, timeout=30)
            r.raise_for_status()
            return {d["cve"]: float(d["epss"]) for d in r.json()["data"]}
        out.update(cached("epss:" + ",".join(chunk), load, 7)[0])
    return out


def band(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def device(sc, exploited):
    """Advisories for the product itself, when vendor and model are known."""
    s = db.get_scan(sc.scan_id)
    model = (s["model"] or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][\w\-+. ]{2,30}", model) or not re.search(r"\d", model):
        return []

    def load():
        return [slim(i) for i in nvd(dict(keywordSearch=model, resultsPerPage=200))["vulnerabilities"]]
    items, src = cached("device:" + model.lower(), load)
    token = re.sub(r"[^a-z0-9]", "", model.lower())
    items = [i for i in items if token in re.sub(r"[^a-z0-9]", "", i["text"].lower() + "".join(r[6] for r in i["ranges"]))]
    for i in items:
        i["kev"] = i["id"] in exploited
        i["exact"] = bool(s["version"]) and affects(s["version"], [r for r in i["ranges"] if token in re.sub(r"[^a-z0-9]", "", r[6])])
        i.pop("ranges")
    items.sort(key=lambda i: (not i["exact"], not i["kev"], -(i["cvss"] or 0)))
    if items:
        exact = [i for i in items if i["exact"]]
        top = exact or items
        sc.finding("cve.device", "", "\n".join(f"{i['id']} (CVSS {i['cvss']}) {i['text'][:160]}" for i in top[:12]),
                   title=f"{len(items)} published vulnerabilities for {model}" + (f", {len(exact)} for this version" if exact else ""),
                   severity=band(max(i["cvss"] or 0 for i in top)) if exact else "medium", confidence="high" if exact else "low",
                   detail="Matched by model name." + ("" if exact else " The affected versions must be checked by hand."),
                   cves=[i["id"] for i in top[:50]])
    sc.log(f"{len(items)} published vulnerabilities mention {model} ({src})")
    return items[:100]


def run(sc):
    comps = sc.results["components"]["components"]
    offline, exploited = [], set()
    try:
        exploited = kev()
    except (requests.RequestException, ValueError):
        offline.append("CISA KEV")
    cache_info = {}
    for i, c in enumerate(comps):
        sc.progress(0.75 * i / max(1, len(comps)), f"Looking up {c['name']} {c['version']}")
        try:
            items, src = product_cves(c["cpe"])
            known = {x["id"] for x in items}
            for other in c.get("also", []):                      # some products changed their name in NVD
                items = items + [x for x in product_cves(other)[0] if x["id"] not in known]
        except (requests.RequestException, ValueError) as e:
            offline.append(c["name"])
            c["cves"], c["lookup"] = [], "failed"
            sc.log(f"No vulnerability data for {c['name']}: {type(e).__name__}", "warn")
            continue
        hits = [{k: v for k, v in x.items() if k != "ranges"} for x in items
                if x["status"] != "Rejected" and affects(c["version"], x["ranges"])]
        for h in hits:
            h["kev"] = h["id"] in exploited
        c["cves"], c["lookup"] = hits, src
        cache_info[c["cpe"]] = src
        sc.log(f"{c['name']} {c['version']}: {len(hits)} of {len(items)} known vulnerabilities apply ({src})")
    ids = {h["id"] for c in comps for h in sorted(c["cves"], key=lambda h: -(h["cvss"] or 0))[:150]}
    try:
        scores = epss(ids) if ids else {}
    except (requests.RequestException, ValueError):
        scores = {}
        offline.append("EPSS")
    total = 0
    for c in comps:
        for h in c["cves"]:
            h["epss"] = scores.get(h["id"])
        c["cves"].sort(key=lambda h: (not h["kev"], -(h["epss"] or 0) if (h["epss"] or 0) > 0.1 else 0, -(h["cvss"] or 0)))
        total += len(c["cves"])
        c["count"] = len(c["cves"])
        if not c["cves"]:
            continue
        worst = max(h["cvss"] or 0 for h in c["cves"])
        k = [h["id"] for h in c["cves"] if h["kev"]]
        sev, kernel = band(worst), c["name"] == "Linux kernel"
        # Critical is kept for flaws that are attacked in practice: on the CISA list, or more likely than not by EPSS.
        attacked = k or any((h["cvss"] or 0) >= 9 and (h["epss"] or 0) >= 0.5 for h in c["cves"])
        if sev == "critical" and (kernel or not attacked):
            sev = "high"
        c["severity"] = sev
        show = c["cves"][:10]
        sc.finding("cve.component", c["paths"][0],
                   "\n".join(f"{h['id']}  CVSS {h['cvss']}  EPSS {100 * (h['epss'] or 0):.1f}%{'  KEV' if h['kev'] else ''}  {h['text'][:110]}" for h in show),
                   title=f"{c['name']} {c['version']}: {len(c['cves'])} known vulnerabilities", severity=sev,
                   confidence="medium", detail="Matched by version number. The vendor may have backported fixes or left out the affected feature."
                   + (" Most kernel entries concern drivers or features that this device may not have." if kernel else "")
                   + (f" Known to be exploited: {', '.join(k[:5])}." if k else ""),
                   component=c["name"], version=c["version"], cves=[h["id"] for h in show], kev=k)
        c["cves"] = c["cves"][:150]
    sc.progress(0.95, "Looking up the device model")
    try:
        dev = device(sc, exploited)
    except (requests.RequestException, ValueError):
        dev = []
        offline.append("device lookup")
    if offline:
        sc.log("Not available: " + ", ".join(offline), "warn")
    return dict(_message=f"{total} known vulnerabilities in {sum(bool(c['cves']) for c in comps)} components", components=comps,
                device=dev, unavailable=offline, total=total, kev=sorted({h["id"] for c in comps for h in c["cves"] if h["kev"]}))
