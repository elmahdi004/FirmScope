"""Step 4f: YARA rules, firmwalker-style file groups, and hard-coded addresses."""
import re
from collections import Counter

from .. import config, util

URL = re.compile(rb"\b(?:https?|ftp|rtsp|mqtts?|wss?)://[A-Za-z0-9.\-]{4,}(?::\d+)?(?:/[\w./%\-?=&]*)?")
MAIL = re.compile(rb"\b[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9\-]{2,}\.(?:com|net|org|cn|io|de|fr|tw|jp|kr|co\.uk)\b")
BUILD = re.compile(rb"/(?:home|Users|root|build|work|data\d?|opt)/[\w.\-]+/[\w.\-/]{6,120}")
BORING = re.compile(r"w3\.org|schemas\.|xmlsoap\.org|example\.(com|org)|purl\.org|openssl\.org|gnu\.org|apache\.org|php\.net|"
                    r"busybox\.net|ietf\.org|localhost|mozilla\.org|jquery|sourceforge|github\.com|adobe\.com|netfilter\.org|ibm\.com/xmlns")


def run(sc):
    import yara
    rules = yara.compile(str(config.RULES / "iot.yar"))
    files = [f for f in sc.files if f["type"] != "link" and f["type"] != "picture" and f["size"]]
    urls, mails, builds, matches = {}, Counter(), Counter(), []
    for i, f in enumerate(files):
        if i % 30 == 0:
            sc.progress(0.8 * i / len(files), f"{i} of {len(files)} files")
        data = util.read(sc.root / f["path"])
        for m in rules.match(data=data, timeout=20):
            meta = m.meta
            hit = [(s.identifier, x.offset, x.matched_data[:60]) for s in m.strings for x in s.instances[:2]][:5]
            matches.append(dict(rule=m.rule, path=f["path"], about=meta.get("about", ""), severity=meta.get("severity", "info")))
            if meta.get("severity", "info") != "info":
                sc.finding("yara.match", f["path"], "\n".join(f"{o:#x}: {d.decode('latin-1')!r}" for _, o, d in hit),
                           title=meta["about"], severity=meta["severity"], confidence=meta.get("confidence", "medium"), yara=m.rule)
        for u in set(URL.findall(data)):
            u = u.decode()
            if not BORING.search(u):
                urls.setdefault(u, f["path"])
        mails.update(x.decode() for x in set(MAIL.findall(data)))
        if f["type"] in ("program", "library", "kernel module", "data"):
            builds.update(x.decode("latin-1") for x in set(BUILD.findall(data)))
    plain = sorted(u for u in urls if u.startswith(("http://", "ftp://", "mqtt://", "ws://")) and not re.search(r"//(192\.168|127\.|10\.|0\.0)", u))
    if plain:
        sc.finding("exp.url", urls[plain[0]], "\n".join(plain[:40]), title=f"{len(plain)} remote addresses without encryption",
                   severity="low", confidence="medium")
    if builds:
        top = [p for p, _ in builds.most_common(25)]
        sc.finding("exp.build_path", "", "\n".join(top), title=f"{len(builds)} build machine paths in binaries", confidence="confirmed")
    return dict(_message=f"{len(matches)} YARA matches, {len(urls)} addresses", yara=matches,
                urls=[dict(url=u, path=p) for u, p in sorted(urls.items())][:400], emails=[m for m, _ in mails.most_common(60)],
                build_paths=[p for p, _ in builds.most_common(60)], walk=walk(sc))


# The file groups that the firmwalker script looks for. Rebuilt here because its original repository is offline.
WALK = [("Password files", r"(^|/)(passwd|shadow|\w*\.psk|htpasswd|\.htpasswd)[^/]*$"), ("SSL and certificate files", r"\.(crt|pem|cer|p7b|p12|key|pfx|der|csr)$"),
        ("SSH files", r"(^|/)(authorized_keys|host_key|id_rsa|id_dsa|known_hosts|sshd?_config|dropbear_\w+_host_key|\w*_host_key)[^/]*$"),
        ("Configuration files", r"\.(conf|cfg|ini)$|default-config"), ("Database files", r"\.(db|sqlite\d?|sqlitedb|mdb)$"),
        ("Shell scripts", r"\.sh$|/init\.d/|(^|/)rc[SK.][^/]*$"), ("Other firmware images", r"\.(bin|img|trx|squashfs|uImage)$"),
        ("Web servers", r"(^|/)(apache|lighttpd|alphapd|httpd|uhttpd|mini_httpd|boa|goahead|nginx)$"),
        ("Remote access programs", r"(^|/)(ssh|sshd|scp|sftp|tftp|tftpd|dropbear\w*|busybox|telnet|telnetd|openssl|ftpd|nc|netcat|socat)$"),
        ("Admin and debug names", r"(^|/)[^/]*(upgrade|admin|root|debug|backdoor|factory|telnet)[^/]*$")]


def walk(sc):
    out = []
    for name, pat in WALK:
        rx = re.compile(pat, re.I)
        hits = [f["path"] for f in sc.files if rx.search(f["path"]) and not re.search(r"\.(gif|png|jpg|css)$", f["path"], re.I)]
        if hits:
            out.append(dict(name=name, count=len(hits), files=hits[:120]))
    return out
