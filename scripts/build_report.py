"""Turns docs/REPORT.md into docs/REPORT.pdf.

  python3 scripts/build_report.py             build the PDF
  python3 scripts/build_report.py --refresh   first read the numbers for the charts from the finished scans

The names on the cover are in docs/cover.json. The numbers for the charts are in docs/figures.json.
"""
import html
import json
import re
import sys
from pathlib import Path

import markdown
import weasyprint

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT / "backend"))
from firmscope import db, present  # noqa: E402

COLOR = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#84b9f3"}
MARK = {"critical": '<path fill="#dc3c3d" d="M3.6 0h4.8L12 3.6v4.8L8.4 12H3.6L0 8.4V3.6z"/>', "high": '<path fill="#f18a59" d="M6 .5 12 11.5H0z"/>',
        "medium": '<path fill="#fbb315" d="M6 0l6 6-6 6-6-6z"/>', "low": '<circle fill="#84b9f3" cx="6" cy="6" r="5.4"/>'}
STATE = {"Failed": '<circle cx="8" cy="8" r="8" fill="#dc3c3d"/><path d="M5.2 5.2l5.6 5.6M10.8 5.2l-5.6 5.6" stroke="#fff" stroke-width="1.9"/>',
         "Passed": '<circle cx="8" cy="8" r="8" fill="#0aac23"/><path d="M4.4 8.3l2.5 2.4 4.8-5" fill="none" stroke="#fff" stroke-width="1.9"/>',
         "Condition": '<circle cx="8" cy="8" r="8" fill="#fbb315"/><path d="M8 3.8v5M8 10.8v1.8" stroke="#191b1f" stroke-width="1.9"/>',
         "Not tested": '<circle cx="8" cy="8" r="7" fill="none" stroke="#8b929e" stroke-width="1.8"/><path d="M5 8h6" stroke="#5d636e" stroke-width="1.8"/>'}
LOGO = '<svg viewBox="0 0 32 32" width="22" height="22"><rect x="2" y="2" width="28" height="28" rx="6" fill="#1b64be"/><path d="M7 10h18M7 16h7M18 16h7M7 22h11" stroke="#fff" stroke-width="3" stroke-linecap="round"/></svg>'
PARTS = {"files": "#257de0", "packed": "#f47230", "other": "#00b894"}

CSS = """
@page{size:A4;margin:21mm 20mm 20mm;@top-left{content:"IoT Firmware Security Analysis";font:8pt "Adwaita Sans",sans-serif;color:#5d636e}@top-right{content:string(part);font:8pt "Adwaita Sans",sans-serif;color:#5d636e}
@bottom-right{content:counter(page) " / " counter(pages);font:8pt "Adwaita Sans",sans-serif;color:#5d636e}}
@page cover{margin:0;background:#101722;@top-left{content:none}@top-right{content:none}@bottom-right{content:none}}
*{box-sizing:border-box}body{margin:0;font:10.2pt/1.58 "Adwaita Sans",Inter,"Noto Sans",sans-serif;color:#191b1f}p{margin:0 0 7pt;orphans:3;widows:3}a{color:#1b64be}
.cover{page:cover;height:297mm;color:#fff;position:relative;break-after:page}.cover .in{padding:0 20mm}.brand{padding-top:18mm;font-size:10.5pt;font-weight:650}.brand svg{vertical-align:-5px;margin-right:7px}
.cover h1{font-size:35pt;line-height:1.1;letter-spacing:-.025em;font-weight:700;margin:30mm 0 0}.cover .sub{font-size:14.5pt;line-height:1.4;color:#c6cedb;margin:6mm 0 0;max-width:140mm}
.prints{position:absolute;left:0;right:0;top:148mm}.prints div{padding:0 20mm;margin-bottom:9mm}.prints p{margin:0 0 2mm;font-size:9pt;color:#c6cedb}.prints svg{display:block;width:100%;height:15mm}
.meta{position:absolute;left:20mm;bottom:19mm;border-top:.3mm solid #34404f;padding-top:6mm;display:table;table-layout:fixed;width:170mm}.meta div:nth-child(2){width:62mm}.meta div{display:table-cell;vertical-align:top;padding-right:5mm}.meta span{display:block;font-size:8.4pt;color:#aab4c4;margin-bottom:1mm}
.meta .blank{border-bottom:.3mm solid #aab4c4;height:4.6mm;margin:0 4mm 0 0}
.toc{break-after:page}.toc h2{margin-top:0}.toc a{display:block;color:#191b1f;text-decoration:none;padding:2.4mm 0;border-bottom:.25mm solid #e1e4e9;font-size:11pt}.toc a::after{float:right;content:target-counter(attr(href),page);color:#5d636e}.toc+h2{margin-top:0}.toc a.s{padding:1.5mm 0 1.5mm 7mm;font-size:9.6pt;color:#5d636e}
h2{font-size:18pt;line-height:1.25;letter-spacing:-.015em;font-weight:680;margin:12mm 0 3mm;break-after:avoid;string-set:part content()}h3{font-size:12pt;font-weight:650;margin:7mm 0 1.6mm;break-after:avoid}
ul,ol{margin:0 0 8pt;padding-left:5.5mm}li{margin-bottom:3.5pt}code{font:.87em Hack,"DejaVu Sans Mono",monospace;background:#f3f5f8;padding:.3mm 1mm;border-radius:.8mm}
pre{background:#f3f5f8;border-radius:2mm;padding:3.4mm 4mm;margin:2mm 0 4mm;font:8pt/1.6 Hack,"DejaVu Sans Mono",monospace;white-space:pre-wrap;break-inside:avoid}pre code{font:inherit;background:none;padding:0}
table{width:100%;border-collapse:collapse;margin:3mm 0 5mm;font-size:9pt;line-height:1.45}tr{break-inside:avoid}th{text-align:left;font-weight:500;font-size:8.4pt;color:#5d636e;padding:0 4mm 1.8mm 0;border-bottom:.3mm solid #c5cad3;vertical-align:bottom}td{padding:2mm 4mm 2mm 0;border-bottom:.25mm solid #e1e4e9;vertical-align:top}th:last-child,td:last-child{padding-right:0}td code{background:none;padding:0}
table.short{break-inside:avoid}p.lead{break-after:avoid}td .st{vertical-align:-2px;margin-right:4px}figure{margin:4mm 0 6mm;break-inside:avoid}figure img{display:block;width:100%;border:.3mm solid #e1e4e9;border-radius:2mm}figcaption{font-size:8.6pt;color:#5d636e;margin-top:2mm}
.note{border-radius:2mm;padding:3.2mm 4mm;margin:3mm 0 4mm;background:#f3f5f8;break-inside:avoid}.note.ok{background:#e4f6e6}.note.no{background:#fff4dc}
.chart{border:.3mm solid #e1e4e9;border-radius:2.4mm;padding:5mm 6mm 4mm}.dev{display:table;table-layout:fixed;width:100%;padding:2.6mm 0;border-bottom:.25mm solid #e1e4e9}.dev:last-of-type{border:0}.dev>div{display:table-cell;vertical-align:middle}.dev .name{width:42mm;font-weight:650}.dev .sc{width:27mm}.dev .sc b{font-size:19pt;font-weight:700;letter-spacing:-.02em}.dev .sc span{font-size:8.4pt;color:#5d636e}
.split{display:flex;gap:.6mm;height:3.4mm;border-radius:1.7mm;overflow:hidden}.nums{font-size:8.4pt;margin-top:1.4mm}.nums span,.key{white-space:nowrap;margin-right:4mm}.nums svg,.key svg{vertical-align:-.3px;margin-right:4px}.key{font-size:8.6pt}.key i{display:inline-block;width:2.6mm;height:2.6mm;border-radius:.6mm;margin-right:1.4mm}
.prot{margin:0;font-size:8.8pt;table-layout:fixed}.prot th:first-child{width:62mm}.prot td{vertical-align:middle;padding:1.6mm 4mm 1.6mm 0}.prot .v{display:inline-block;width:10mm;font-variant-numeric:tabular-nums}.meter{display:inline-block;width:16mm;height:2.2mm;border-radius:1.1mm;background:#dbe9fb;overflow:hidden}.meter i{display:block;height:100%;background:#257de0}
.map{margin-bottom:4mm}.map p{margin:0 0 1.4mm;font-size:9pt;font-weight:600}.map svg{display:block;width:100%;height:auto}
"""


def icon(body, box=12, size=9):
    return f'<svg viewBox="0 0 {box} {box}" width="{size}" height="{size}">{body}</svg>'


def refresh():
    """Copies the few numbers that the charts need, so that the PDF can be built without the scans."""
    out, seen = [], set()
    for s in db.rows("SELECT id, sha256 FROM scans WHERE status='done' ORDER BY created"):
        if s["sha256"] in seen:                                                # the same file again: keep the first scan
            continue
        seen.add(s["sha256"])
        scan, get = db.get_scan(s["id"]), lambda k: db.stage_result(s["id"], k)
        m = scan["summary"]
        out.append(dict(name=scan["name"], size=scan["size"], score=m["score"], grade=m["grade"], severity=m["severity"], coverage=get("binaries").get("coverage", {}),
                        entropy=get("intake").get("entropy", []), layout=get("unpack").get("layout", [])))
    out.sort(key=lambda x: -x["score"])
    (DOCS / "figures.json").write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print(len(out), "scans written to docs/figures.json")


def comparison(devices):
    rows = ""
    for d in devices:
        parts = [(k, d["severity"].get(k, 0)) for k in COLOR if d["severity"].get(k)]
        rows += (f'<div class="dev"><div class="name">{html.escape(d["name"])}</div><div class="sc"><b>{d["score"]}</b> <span>grade {d["grade"]}</span></div><div><div class="split">'
                 + "".join(f'<i style="flex-grow:{n};background:{COLOR[k]}"></i>' for k, n in parts) + '</div><div class="nums">'
                 + "".join(f"<span>{icon(MARK[k])}{n} {k}</span>" for k, n in parts) + "</div></div></div>")
    return f'<figure><div class="chart">{rows}</div><figcaption>{{n}}Risk score and open findings of the three images. 100 is the worst score.</figcaption></figure>'


def protections(devices):
    head = "".join(f"<th>{html.escape(d['name'])}</th>" for d in devices)
    rows = "".join(f'<tr><td>{name}</td>' + "".join(f'<td><span class="v">{d["coverage"].get(k, 0)}%</span><span class="meter"><i style="width:{d["coverage"].get(k, 0)}%"></i></span></td>' for d in devices) + "</tr>"
                   for k, name in present.PROTECTIONS)
    return f'<figure><div class="chart"><table class="prot"><tr><th>Protection</th>{head}</tr>{rows}</table></div><figcaption>{{n}}Share of the programs that were built with each protection. Higher is better.</figcaption></figure>'


def maps(devices):
    out = ""
    for d in devices:
        m = present.flash_map(d["entropy"], d["layout"], d["size"], height=70, strip=20)
        out += (f'<div class="map"><p>{html.escape(d["name"])}</p><svg viewBox="0 0 1000 98"><path d="{m["fill"]}" fill="#eef0f3"/><path d="{m["line"]}" fill="none" stroke="#5d636e" stroke-width="1.8"/><rect y="78" width="1000" height="20" rx="3" fill="#e3e7ed"/>'
                + "".join(f'<rect x="{p["x"]}" y="78" width="{p["w"]}" height="20" fill="{PARTS[p["area"]]}" stroke="#fff" stroke-width="1.5"/>' for p in m["parts"]) + "</svg></div>")
    key = "".join(f'<span class="key"><i style="background:{PARTS[k]}"></i>{t}</span>' for k, t in (("files", "File system or archive"), ("packed", "Kernel or compressed data"), ("other", "Boot loader, settings, hardware description")))
    return f'<figure><div class="chart">{out}{key}</div><figcaption>{{n}}The images from start to end. The line shows how random the bytes are: high values mean compressed data.</figcaption></figure>'


def build():
    devices = json.loads((DOCS / "figures.json").read_text(encoding="utf-8"))
    cover = json.loads((DOCS / "cover.json").read_text(encoding="utf-8"))
    text = (DOCS / "REPORT.md").read_text(encoding="utf-8")
    title = re.match(r"# (.+)\n", text)[1]
    text = text[text.index("\n## "):]                                       # the cover replaces the lines above the first heading
    body = markdown.markdown(text, extensions=["tables", "fenced_code", "toc"])
    for name, make in (("comparison", comparison), ("protections", protections), ("maps", maps)):
        body = body.replace(f"<!-- chart: {name} -->", make(devices))
    body = re.sub(r'<p><img alt="([^"]*)" src="([^"]*)" ?/?></p>', r'<figure><img src="\2" alt="\1"><figcaption>{n}\1.</figcaption></figure>', body)
    count = iter(range(1, 99))
    body = re.sub(r"\{n\}", lambda _: f"<b>Figure {next(count)}.</b> ", body)
    body = re.sub(r"<td>(Failed|Passed|Condition|Not tested)</td>", lambda m: f'<td><svg class="st" viewBox="0 0 16 16" width="12" height="12">{STATE[m[1]]}</svg>{m[1]}</td>', body)
    body = body.replace("<p><strong>Result: confirmed.", '<p class="note ok"><strong>Result: confirmed.').replace("<p><strong>Result: false alarm.", '<p class="note no"><strong>Result: false alarm.')
    body = re.sub(r"<table>(?:(?!</table>).)*</table>", lambda m: m[0].replace("<table>", '<table class="short">') if m[0].count("<tr>") <= 7 else m[0], body, flags=re.S)
    body = re.sub(r"<p>((?:(?!</p>).)*:)</p>(?=\s*<(?:pre|table|ul))", r'<p class="lead">\1</p>', body, flags=re.S)      # stays with what it announces
    heads = re.findall(r'<h([23]) id="([^"]+)">(.*?)</h[23]>', body)
    toc = "".join(f'<a href="#{i}" class="{"s" if lv == "3" else ""}">{t}</a>' for lv, i, t in heads)
    prints = "".join(f'<div><p>{html.escape(d["name"])}</p><svg viewBox="0 0 1000 100" preserveAspectRatio="none">'
                     + "".join(f'<rect x="{b["x"]}" y="{b["y"]}" width="{b["w"]}" height="{b["h"]}" fill="#3a78c9"/>' for b in present.fingerprint(d["entropy"])) + "</svg></div>" for d in devices)
    head, _, sub = title.partition(": ")
    meta = "".join(f'<div><span>{html.escape(k)}</span>{html.escape(v) if v else "<p class=blank></p>"}</div>' for k, v in cover.items())
    page = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title><style>{CSS}</style></head><body>'
            f'<div class="cover"><div class="in"><div class="brand">{LOGO}FirmScope</div><h1>{html.escape(head)}</h1><p class="sub">{html.escape(sub[:1].upper() + sub[1:])}</p></div><div class="prints">{prints}</div><div class="meta">{meta}</div></div>'
            f'<div class="toc"><h2>Contents</h2>{toc}</div>{body}</body></html>')
    weasyprint.HTML(string=page, base_url=str(DOCS)).write_pdf(DOCS / "REPORT.pdf")
    print("docs/REPORT.pdf written")


if "--refresh" in sys.argv:
    refresh()
build()
