import json
import re
import time

import pytest
from fastapi.testclient import TestClient

from firmscope import config, db, reporting
from firmscope.api import app

H = {"X-FirmScope": "1"}
FILE = {"download": 1}          # as a download: the preview would also draw the PDF each time


@pytest.fixture(scope="module")
def web():
    with TestClient(app, base_url="http://localhost") as c:
        yield c


def finish(web, sid, limit=50):
    end = time.time() + limit
    while time.time() < end:
        s = web.get(f"/api/scans/{sid}").json()
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish: " + json.dumps(s["stages"]))


def send(web, data, **q):
    r = web.post("/api/scans", params=dict(filename="fw.bin", cves="0", ghidra="0", john="0") | q, content=data, headers=H)
    assert r.status_code == 200, r.text
    return r.json()["id"]


@pytest.fixture(scope="module")
def scan(web, image):
    s = finish(web, send(web, image.read_bytes(), name="Test device"))
    assert s["status"] == "done", s
    return s


def test_pipeline_finds_the_planted_problems(web, scan):
    assert all(x["status"] in ("done", "skipped") for x in scan["stages"]), scan["stages"]
    f = web.get(f"/api/scans/{scan['id']}/findings").json()
    got = {(x["rule"], (x["path"] or "").split("/", 1)[-1], x["line"]) for x in f}
    for want in [("cred.empty_password", "etc/shadow", 2), ("cred.cracked_hash", "etc/shadow", 1), ("svc.telnet", "etc/init.d/rcS", 4),
                 ("key.private", "etc/server.pem", 1), ("web.cmd_injection", "www/ping.php", 6), ("web.cmd_injection_var", "www/ping.php", 4)]:
        assert want in got, (want, sorted(got, key=str))
    assert not [x for x in f if x["rule"].startswith("web.cmd") and x["line"] in (2, 5)]         # comment and escaped call
    assert {x["title"] for x in f if x["rule"] == "svc.snmp_community"} == {"SNMP read community 'public'", "SNMP write community 'private'"}
    assert scan["summary"]["gate"]["verdict"] == "reject"
    comps = web.get(f"/api/scans/{scan['id']}/results/components").json()["components"]
    assert ("BusyBox", "1.19.2") in {(c["name"], c["version"]) for c in comps}


def test_layout_shows_the_file_system(web, scan):
    layout = web.get(f"/api/scans/{scan['id']}/results/unpack").json()["layout"]
    assert ("squashfs", 0x8000) in {(x["kind"], x["offset"]) for x in layout}


def test_events_tell_the_whole_story(scan):
    ev = db.events_after(scan["id"], 0, 5000)
    seq = [e["seq"] for e in ev]
    assert seq == sorted(seq) and len(set(seq)) == len(seq)
    first = {}
    for i, e in enumerate(ev):
        if e["type"] == "stage":
            first.setdefault((e["stage"], e["payload"]["status"]), i)
    assert first["unpack", "done"] < first["inventory", "running"]
    assert first["services", "done"] < first["binaries", "running"]
    assert max(i for (s, st), i in first.items() if s != "report") < first["report", "running"]


def test_reports(web, scan):
    u = f"/api/scans/{scan['id']}/report."
    assert web.get(u + "pdf").content[:5] == b"%PDF-"
    assert "Test device" in web.get(u + "html", params=FILE).text
    sarif = web.get(u + "sarif").json()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    rules = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} <= rules
    assert web.get(u + "sbom").json()["bomFormat"] == "CycloneDX"
    assert web.get(u + "exe").status_code in (404, 422)


def test_report_page_is_complete_and_loads_nothing(web, scan):
    page = web.get(f"/api/scans/{scan['id']}/report.html", params=FILE).text
    links = set(re.findall(r'href="([^"]*)"', page))
    ids = set(re.findall(r'id="([^"]*)"', page))
    assert {x[1:] for x in links if x.startswith("#")} <= ids                                # every link in the page has a target
    assert all(x.startswith(("#", "https://nvd.nist.gov/vuln/detail/CVE-")) for x in links)
    assert not re.search(r"<script|<link|<img|@import|url\(|src=", page)
    open_ = [f for f in web.get(f"/api/scans/{scan['id']}/findings").json() if f["severity"] != "info"]
    assert len(re.findall(r'<article class="f sev-', page)) == len(open_) and f"F-{len(open_):02d}" in ids


def test_report_name_cannot_break_out(scan):
    data = reporting.collect(scan["id"])
    data["scan"]["name"] = 'x"}</style><img src=x onerror=alert(1)>'
    page = reporting.html(data)
    assert "<img" not in page and page.count("</style>") == 1


def test_report_shows_reviews(web, scan):
    f = [x for x in web.get(f"/api/scans/{scan['id']}/findings").json() if x["severity"] == "critical"][0]
    url, page = f"/api/scans/{scan['id']}/findings/{f['id']}", f"/api/scans/{scan['id']}/report.html"
    before = len(re.findall(r'<article class="f sev-', web.get(page, params=FILE).text))
    web.patch(url, json={"triage": "false_positive", "note": "Looked at it by hand"}, headers=H)
    text = web.get(page, params=FILE).text
    assert "Checked and closed" in text and "Looked at it by hand" in text and len(re.findall(r'<article class="f sev-', text)) == before - 1
    web.patch(url, json={"triage": "open", "note": ""}, headers=H)
    assert "Checked and closed" not in web.get(page, params=FILE).text


def test_pdf_is_drawn_once(web, scan):
    u = f"/api/scans/{scan['id']}/report.pdf"
    web.get(u.replace(".pdf", ".html"))                       # opening the preview draws the PDF
    files = {f.name: f.stat().st_mtime_ns for f in (config.SCANS / scan["id"] / "report").glob("*.pdf")}
    assert files and web.get(u).content[:5] == b"%PDF-"
    assert files == {f.name: f.stat().st_mtime_ns for f in (config.SCANS / scan["id"] / "report").glob("*.pdf")}


@pytest.mark.parametrize("fmt", ["html", "json", "md", "sarif"])
def test_hidden_passwords_are_hidden(web, scan, fmt):
    u = f"/api/scans/{scan['id']}/report.{fmt}"
    assert "admin123" in web.get(u, params=FILE).text
    hidden = web.get(u, params=FILE | {"redact": 1}).text
    assert "admin123" not in hidden and "$1$abcdefgh$" not in hidden


def test_review_changes_the_score(web, scan):
    f = [x for x in web.get(f"/api/scans/{scan['id']}/findings").json() if x["severity"] == "critical"][0]
    url = f"/api/scans/{scan['id']}/findings/{f['id']}"
    before = scan["summary"]["severity"]["critical"]
    assert web.patch(url, json={"triage": "false_positive", "note": "checked"}, headers=H).json()["summary"]["severity"]["critical"] == before - 1
    assert web.patch(url, json={"triage": "open"}, headers=H).json()["summary"]["severity"]["critical"] == before
    assert web.patch(url, json={"triage": "nonsense"}, headers=H).status_code == 400


def test_files_stay_inside_the_firmware(web, scan):
    u = f"/api/scans/{scan['id']}/file"
    part = web.get(f"/api/scans/{scan['id']}/results/unpack").json()["parts"][0]["name"]
    assert "telnetd" in web.get(u, params={"path": f"{part}/etc/init.d/rcS"}).json()["content"]
    for bad in ("../../../../../etc/passwd", "/etc/passwd", f"{part}/../../../firmscope.db"):
        assert web.get(u, params={"path": bad}).status_code in (400, 403, 404), bad


def test_requests_from_other_sites_are_refused(web, image):
    assert web.post("/api/scans", params={"filename": "x"}, content=b"A" * 5000).status_code == 403                 # no header
    assert web.get("/api/scans", headers={"Host": "evil.example"}).status_code in (400, 403, 421)                  # DNS rebinding
    assert web.post("/api/samples/scan", params={"path": "../../etc/passwd"}, headers=H).status_code in (400, 403, 404)


def test_bad_uploads(web):
    assert web.post("/api/scans", params={"filename": "x"}, content=b"tiny", headers=H).status_code == 400
    s = finish(web, send(web, bytes(range(256)) * 40))
    assert s["status"] == "failed" and s["error"]
    assert web.get("/api/scans/doesnotexist").status_code == 404


def test_archive_cannot_write_outside(web, evil_tar):
    s = finish(web, send(web, evil_tar))
    assert not list(config.DATA.parent.glob("escape.txt")) and not (config.SCANS / "escape.txt").exists()
    assert not (config.SCANS / s["id"] / "escape.txt").exists()
    names = {p.name for p in (config.SCANS / s["id"]).rglob("*")}
    assert "ok.txt" in names and "escape.txt" not in names


def test_stop_rerun_compare_delete(web, scan, image):
    sid = web.post(f"/api/scans/{scan['id']}/rerun", headers=H).json()["id"]
    web.post(f"/api/scans/{sid}/cancel", headers=H)
    assert finish(web, sid)["status"] in ("cancelled", "done")
    other = finish(web, web.post(f"/api/scans/{scan['id']}/rerun", headers=H).json()["id"])
    c = web.get("/api/compare", params={"ids": f"{scan['id']},{other['id']}"}).json()
    assert c["diff"]["only_first"] == [] and c["diff"]["only_second"] == []
    assert c["shared_keys"]
    for i in (sid, other["id"]):
        assert web.delete(f"/api/scans/{i}", headers=H).status_code == 200
        assert web.get(f"/api/scans/{i}").status_code == 404
        assert not (config.SCANS / i).exists()
