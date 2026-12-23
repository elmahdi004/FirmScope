"""Takes the pictures for README.md and docs/REPORT.md. Start the app first and finish the scans, then run: python3 scripts/screenshots.py"""
import asyncio
import base64
import json
import subprocess
import tempfile
import urllib.request
from pathlib import Path

import websockets

APP, PORT = "http://localhost:8600", 9333
OUT = Path(__file__).resolve().parents[1] / "docs/images"


async def shot(name, path, height, ready):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}/json/new?about:blank", method="PUT")
    page = json.load(urllib.request.urlopen(r))
    async with websockets.connect(page["webSocketDebuggerUrl"], max_size=1 << 26) as ws:
        n = 0

        async def call(method, **params):
            nonlocal n
            n += 1
            await ws.send(json.dumps(dict(id=n, method=method, params=params)))
            while (m := json.loads(await ws.recv())).get("id") != n:
                pass
            return m.get("result", {})
        await call("Emulation.setDeviceMetricsOverride", width=1360, height=height, deviceScaleFactor=1.5, mobile=False)
        await call("Emulation.setEmulatedMedia", features=[dict(name="prefers-color-scheme", value="light")])
        await call("Page.navigate", url=APP + path)
        for _ in range(60):                                   # wait until the page shows the text we need
            await asyncio.sleep(0.25)
            v = await call("Runtime.evaluate", expression=f"document.body && document.body.innerText.includes({json.dumps(ready)})", returnByValue=True)
            if v.get("result", {}).get("value"):
                break
        else:
            print(name, "did not load")
        for _ in range(2):                                    # the first capture makes the browser paint every part
            await asyncio.sleep(1.2)
            await call("Page.captureScreenshot", format="png")
        (OUT / f"{name}.png").write_bytes(base64.b64decode((await call("Page.captureScreenshot", format="png"))["data"]))
        await call("Page.close")


async def main():
    scans = [s for s in json.load(urllib.request.urlopen(APP + "/api/scans")) if s["status"] == "done"]
    find = lambda word: [s["id"] for s in scans if word.lower() in s["name"].lower()][-1]          # the oldest scan with this name
    n, t, c = find("netgear"), find("tp-link"), find("camera")
    for group in ((
        shot("01-scans", "/", 720, "Finished"), shot("02-pipeline", f"/scan/{c}/pipeline", 815, "Starting Ghidra"),
        ), (shot("03-overview", f"/scan/{n}/overview", 860, "Look at these first"), shot("04-code", f"/scan/{n}/code", 1080, "cal_cksum_n_wr"),
        ), (shot("05-compare", f"/compare?ids={n},{t},{c}", 900, "Risk score"), shot("06-components", f"/scan/{n}/components", 860, "Net-SNMP")), (
        shot("07-report", f"/api/scans/{n}/report.html", 900, "Fix these first"), shot("08-report-page", f"/scan/{n}/report", 1000, "Download PDF"))):
        await asyncio.gather(*group)


OUT.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
    b = subprocess.Popen(["chromium", "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={d}", f"--remote-debugging-port={PORT}", "about:blank"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/version")
                break
            except OSError:
                __import__("time").sleep(0.25)
        asyncio.run(main())
    finally:
        b.terminate()
        b.wait(10)
print("pictures written to", OUT)
