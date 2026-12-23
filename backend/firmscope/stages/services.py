"""Step 4c: what starts at boot, and which network services are risky."""
import re

from .. import util

RISKY = {  # name: (rule when started, severity, note)
    "telnetd": ("svc.telnet", "critical", "Telnet server"), "utelnetd": ("svc.telnet", "critical", "Telnet server"),
    "ftpd": ("svc.insecure_boot", "high", "FTP server"), "vsftpd": ("svc.insecure_boot", "high", "FTP server"),
    "tcpsvd": ("svc.insecure_boot", "high", "Generic TCP server"), "tftpd": ("svc.insecure_boot", "high", "TFTP server"),
    "rshd": ("svc.insecure_boot", "critical", "Remote shell"), "rlogind": ("svc.insecure_boot", "critical", "Remote login"),
    "snmpd": ("svc.insecure_boot", "medium", "SNMP agent"), "upnpd": ("svc.insecure_boot", "medium", "UPnP service"),
    "miniupnpd": ("svc.insecure_boot", "medium", "UPnP service"), "gdbserver": ("svc.insecure_boot", "critical", "Remote debugger"),
    "smbd": ("svc.insecure_boot", "medium", "Windows file sharing")}
OTHER = {"httpd": "Web server", "uhttpd": "Web server", "lighttpd": "Web server", "nginx": "Web server", "boa": "Web server",
         "goahead": "Web server", "mini_httpd": "Web server", "thttpd": "Web server", "dropbear": "SSH server",
         "sshd": "SSH server", "dnsmasq": "DNS and DHCP server", "udhcpd": "DHCP server", "hostapd": "Wi-Fi access point",
         "wpa_supplicant": "Wi-Fi client", "pppd": "PPP client", "cwmp": "TR-069 remote management",
         "ntpd": "Time service", "crond": "Task scheduler", "zebra": "Routing"}
ALL = RISKY.keys() | OTHER.keys()
START = re.compile(r"(?:^|[\s;&|(/])(" + "|".join(map(re.escape, sorted(ALL, key=len, reverse=True))) + r")(?=\s|$|;|&)")
NOT_START = re.compile(r"\b(killall|kill|pidof|grep|ps|echo|rm|cp|mv|ln|chmod|mkdir|touch|cat|test)\b|\bif\s+\[|start-stop-daemon.*\s-K\b|^\[|^(export\s+)?\w+=\S*$")
VAR = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)=[\"']?([^\s\"';$`]+)")
WHICH = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)=[`\"$(]+[^`)]*which\b\}?\s+([\w.\-]+)", re.I)
IN_PROGRAM = re.compile(r"^\s*(?:\S*start-stop-daemon\s+-S\b.*?|/\S*/)?(" + "|".join(sorted(ALL, key=len, reverse=True)) + r")(?:\s+[-&/].*|&)?$")
COPY = re.compile(r"(^|/)(bak|backup|old|reset|default)s?/")
BOOT = re.compile(r"(^|/)(rcS|rc\.\w+|rc\.local|inittab|init\.d/[^/]+|rcS\.d/[^/]+|rc\d\.d/[^/]+|init|preinit|profile|[^/]*start[^/]*\.sh|startup\w*)$")


def run(sc):
    present, started, notes = {}, {}, []
    for f in sc.files:
        name = f["path"].rsplit("/", 1)[-1]
        if name in ALL and f["type"] in ("link", "program", "script") and re.search(r"/(s?bin|usr|opt|apps|app)/", "/" + f["path"]):
            present.setdefault(name, f["path"])
    snmp, downloads = {}, {}
    scripts = [f for f in sc.files if f["type"] in ("script", "config", "text") and f["size"] < 1 << 20]
    texts = {f["path"]: util.read(sc.root / f["path"], 1 << 20).decode("latin-1") for f in scripts}
    names = {}
    for f in scripts:
        if f["type"] == "script":
            for line in texts[f["path"]].splitlines():
                if m := VAR.match(line) or WHICH.match(line):
                    names[m[1]] = m[2]
    expand = lambda s: re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: names.get(m[1], m[0]), s) if "$" in s else s
    for i, f in enumerate(scripts):
        if i % 25 == 0:
            sc.progress(0.8 * i / len(scripts), f"Reading {f['path']}")
        path, boot = f["path"], bool(BOOT.search(f["path"])) and not COPY.search(f["path"])
        text = texts[path]
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line[0] in "#;" and not line.startswith("#!"):
                continue
            if path.endswith("inittab") and re.search(r":(respawn|askfirst|once|sysinit):-?/bin/(a?sh|bash)\s*(-l)?\s*$", line):
                sc.finding("svc.serial_shell", path, line, n, confidence="confirmed")
            if f["type"] == "script" and not NOT_START.search(line):
                for m in START.finditer(expand(line)):
                    rank = (not COPY.search(path), boot, m[1] in present)
                    if m[1] not in started or rank > started[m[1]]["rank"]:
                        started[m[1]] = dict(path=path, line=n, text=line, boot=boot, rank=rank)
            if m := re.match(r"\s*(ro|rw)(community|user)\s+(\S+)", raw):
                if m[2] == "community":
                    snmp.setdefault(("write" if m[1] == "rw" else "read", m[3]), []).append((path, n, line))
            elif m := re.match(r"\S*(read|write)-?(?:only)?Community\w*[\s=:]+(public|private)\b", line, re.I):
                snmp.setdefault((m[1].lower(), m[2]), []).append((path, n, line))
            if f["type"] == "script" and (m := re.search(r"\b(wget|curl|ftpget|tftp)\b[^#]*?(http://\S+|ftp://\S+|-g\b.*)", line)):
                downloads.setdefault(m[1], []).append((path, n, line))
    show = lambda hits: "\n".join(f"{p}:{n}  {t[:200]}" for p, n, t in hits[:12])
    for (mode, word), hits in snmp.items():
        sc.finding("svc.snmp_community", hits[0][0], show(hits), hits[0][1], title=f"SNMP {mode} community '{word}'",
                   severity="critical" if mode == "write" else "high", confidence="confirmed" if any(p.endswith(".conf") for p, _, _ in hits) else "high")
    for name, hits in downloads.items():
        sc.finding("svc.plain_update", hits[0][0], show(hits), hits[0][1], title=f"{name} downloads over an unprotected channel", confidence="medium")
    launched = {}
    for f in sc.files:                              # vendor daemons often start services themselves
        if f["type"] != "program" or f["path"].endswith("busybox") or f["size"] > 8 << 20:
            continue
        for s in util.strings(util.read(sc.root / f["path"])):
            if (m := IN_PROGRAM.match(s)) and m[1] != f["path"].rsplit("/", 1)[-1]:
                if m[1] not in launched or len(s) > len(launched[m[1]][1]):   # a full command says more than a bare name
                    launched[m[1]] = (f["path"], s.strip())
    services = []
    for name in sorted(present.keys() | started.keys()):
        run_, rule = started.get(name), RISKY.get(name)
        spare = bool(run_ and COPY.search(run_["path"]))
        if spare and name in launched:              # a real program says more than an unused copy of a script
            run_, spare = None, False
        services.append(dict(name=name, about=rule[2] if rule else OTHER[name], path=present.get(name, ""),
                             started=bool(run_), boot=bool(run_ and run_["boot"]), risky=bool(rule),
                             where=f"{run_['path']}:{run_['line']}" if run_ else launched.get(name, ("",))[0],
                             command=run_["text"][:200] if run_ else launched.get(name, ("", ""))[1][:200], by_program=not run_ and name in launched))
        if not rule:
            continue
        if run_:
            sc.finding(rule[0], run_["path"], run_["text"], run_["line"], f"{rule[2]} started by {run_['path'].rsplit('/', 1)[-1]}",
                       severity="medium" if spare else rule[1], detail="This script is a backup copy, so check whether the device uses it." if spare else "",
                       confidence="confirmed" if run_["boot"] and name in present else "medium", service=name)
        elif name in present and name in launched:
            by, text = launched[name]
            sc.finding(rule[0], by, text, title=f"{rule[2]} can be started by the program {by.rsplit('/', 1)[-1]}",
                       severity="high" if rule[1] == "critical" else "medium", confidence="medium", service=name)
        elif name in present:
            sc.finding("svc.present", present[name], title=f"{rule[2]} present ({name})", confidence="high",
                       severity="low", service=name)
    web(sc, services, scripts)
    up = [s["name"] for s in services if s["started"]]
    sc.log("Started by scripts: " + (", ".join(up) or "none found"))
    return dict(_message=f"{len(services)} services, {len(up)} started by scripts", services=services)


def web(sc, services, scripts):
    servers = [s for s in services if s["about"] == "Web server"]
    conf = [f for f in scripts if re.search(r"(lighttpd|nginx|boa|httpd|mini_httpd)\.conf$", f["path"])]
    for b in sc.results["inventory"]["binaries"]:
        name = b["path"].rsplit("/", 1)[-1]
        if not conf and b["kind"] == "program" and any(s["name"] == name for s in servers):
            if not re.search(rb"SSL_|ssl_|TLSv1|mbedtls", util.read(sc.root / b["path"])) and not any(re.search("ssl|tls|crypto", x) for x in b["libs"]):
                sc.finding("svc.plain_http", b["path"], "Libraries: " + ", ".join(b["libs"]), confidence="medium", title=f"Web server {name} has no TLS support")
    for f in scripts:
        if re.search(r"(lighttpd|nginx|boa|httpd|mini_httpd)\.conf$", f["path"]):
            text = util.read(sc.root / f["path"], 1 << 20).decode("latin-1")
            live = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))
            TLS = r"ssl\.engine\s*=\s*\"enable\"|listen\s+443|ssl_certificate"
            # lighttpd: TLS inside a $SERVER["socket"] block protects that port only, the main port stays open
            main = re.sub(r"\$SERVER\[\"socket\"\][^{]*\{[^}]*\}", "", live)
            tls, part = re.search(TLS, main), re.search(TLS, live)
            port = re.search(r"server\.port\s*=\s*(\d+)|^\s*(?:Port|listen)\s+(\d+)", live, re.M)
            if servers and not tls:
                sc.finding("svc.plain_http", f["path"], "TLS is only set for: " + re.search(r"\$SERVER\[\"socket\"\][^{\n]*", live)[0].strip()
                           if part and "$SERVER" in live else port[0].strip() if port else "no TLS option is set in this file",
                           confidence="medium", title="Admin pages are also served without TLS" if part else None)
