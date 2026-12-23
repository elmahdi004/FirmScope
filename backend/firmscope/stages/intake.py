"""Step 1: identify the upload, hash it and measure its entropy."""
import hashlib
import re
from collections import Counter

from .. import db, util

VENDORS = {"TP-Link": r"tp-?link", "Netgear": r"netgear", "D-Link": r"d-?link", "ASUS": r"asus(wrt|tek)?\b",
           "Linksys": r"linksys", "Tenda": r"tenda", "Zyxel": r"zyxel", "Hikvision": r"hikvision", "Dahua": r"dahua",
           "Xiaomi": r"xiaomi|miwifi", "Ubiquiti": r"ubnt|ubiquiti", "OpenWrt": r"openwrt", "Anyka": r"anyka|ak39",
           "Foscam": r"foscam", "Belkin": r"belkin", "TRENDnet": r"trendnet", "MikroTik": r"mikrotik"}


def run(sc):
    data = util.read(sc.image, 1 << 30)
    size = len(data)
    hashes = {h: hashlib.new(h, data).hexdigest() for h in ("md5", "sha1", "sha256")}
    sc.log(f"SHA-256 {hashes['sha256']}")
    points = min(256, max(16, size // 1024))
    step = max(1, size // points)
    curve = []
    for i in range(0, size, step):
        curve.append(round(util.entropy(data[i:i + step]), 3))
        if len(curve) % 32 == 0:
            sc.progress(i / size, "Measuring entropy")
    mean = sum(curve) / len(curve)
    erased = data.count(b"\xff") / size
    _, kind, _ = sc.run(["file", "-b", sc.image], timeout=20)
    scan = db.get_scan(sc.scan_id)
    votes = Counter()
    for vendor, pat in VENDORS.items():
        n = len(re.findall(pat.encode(), data[:8 << 20], re.I)) + 25 * bool(re.search(pat, scan["filename"], re.I))
        if n:
            votes[vendor] = n
    guess = votes.most_common(1)[0][0] if votes else ""
    if guess and not scan["vendor"]:
        sc.log(f"Vendor guess from the file: {guess}")
    # High entropy everywhere and no erased flash usually means encryption.
    encrypted = mean > 7.95 and min(curve) > 7.8
    if encrypted:
        sc.log("Entropy is very high everywhere: the image may be encrypted.", "warn")
    same = db.rows("SELECT id,name FROM scans WHERE sha256=? AND id<>? AND status='done'", hashes["sha256"], sc.scan_id)
    if same:
        sc.log(f"The same file was already scanned as '{same[0]['name']}'.")
    return dict(_message=f"{util.human(size)}, mean entropy {mean:.2f}", size=size, hashes=hashes, type=kind[:300],
                entropy=curve, block=step, mean_entropy=round(mean, 3), erased=round(erased, 4),
                vendor_guess=guess, maybe_encrypted=encrypted, same_file=[s["id"] for s in same])
