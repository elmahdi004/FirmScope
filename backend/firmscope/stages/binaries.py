"""Step 4e: exploit protections, unsafe functions, and a ranking of which programs to look at first."""
import re

NETWORK_NAME = re.compile(r"(httpd|upnpd|telnetd|dropbear|sshd|ftpd|snmpd|cgi|cwmp|tr069|onvif|rtsp|dnsmasq|hostapd|pppd|ipc|cloud|mqtt|p2p|lighttpd|goahead|boa)", re.I)

# Common open-source programs. Their flaws are covered by the version check, so vendor code comes first.
KNOWN = re.compile(r"^(busybox|dropbear\w*|hostapd\w*|wpa_\w+|openssl|lighttpd|php\w*|dnsmasq|pppd|iptables\S*|ip6?tables\S*|ebtables\S*|brctl|iw\w*|tc|ip|"
                   r"ntp\w*|dhcp\w*|udhcp\w*|snmp\w*|tcpdump|curl|wget|sqlite3|gdbserver|strace|mtd\w*|ld-\S+|lib(c|crypto|ssl|z|m|pthread|curl|ncurses|netsnmp)\w*[-.]\S*)$", re.I)


def score(b, started, web=()):
    from ..elf import UNSAFE
    name, p = b["path"].rsplit("/", 1)[-1], b["protections"]
    s, why = 0, []
    unsafe = sum(UNSAFE.get(u, 4) for u in b["unsafe"])
    if unsafe:
        s += min(unsafe * 2, 30)
        why.append(f"{len(b['unsafe'])} unsafe functions")
    if b["network"]:
        s += 25
        why.append("handles network data")
    elif NETWORK_NAME.search(name):
        s += 12
        why.append("name suggests a network service")
    if name in web:
        s += 40
        why.append("a web page passes request data to it")
    if name in started:
        s += 15
        why.append("started by a script")
    missing = [k for k in ("nx", "canary", "pie") if p[k] is False] + (["relro"] if p["relro"] == "none" else [])
    s += 6 * len(missing)
    if missing:
        why.append("missing " + ", ".join(m.upper() if m in ("nx", "pie", "relro") else m for m in missing))
    if {"system", "popen"} & set(b["unsafe"]) and b["network"]:
        s += 6
        why.append("network input and shell commands in one program")
    if KNOWN.match(name):
        s *= 0.6
        why.append("common open-source program")
    return round(min(s, 100)), why


def run(sc):
    inv = sc.results["inventory"]
    started = {s["name"] for s in sc.results.get("services", {}).get("services", []) if s["started"]}
    web = set(sc.results.get("webcode", {}).get("programs", []))
    rows, seen = [], {}
    for b in inv["binaries"]:
        if b["kind"] == "kernel module":
            continue
        if b["sha256"] in seen:
            seen[b["sha256"]]["copies"] += 1
            continue
        s, why = score(b, started, web)
        r = {k: b[k] for k in ("path", "size", "sha256", "arch", "kind", "protections", "unsafe", "network", "libs", "stripped", "rpath")}
        r.update(score=s, why=why, copies=1)
        seen[b["sha256"]] = r
        rows.append(r)
    rows.sort(key=lambda r: (-r["score"], r["path"]))
    progs = [r for r in rows if r["kind"] == "program"]
    n = max(1, len(progs))
    cover = {k: round(100 * sum(bool(r["protections"][k]) for r in progs) / n) for k in ("nx", "canary", "pie", "fortify")}
    cover["relro"] = round(100 * sum(r["protections"]["relro"] != "none" for r in progs) / n)
    exposed = [r for r in rows if r["kind"] == "program" and r["network"]]
    def missing(r):
        p = r["protections"]
        return [k.upper() for k in ("nx", "canary", "pie") if not p[k]] + (["RELRO"] if p["relro"] == "none" else [])
    weak = [r for r in exposed if len(missing(r)) >= 2]
    if weak:
        sc.finding("bin.no_hardening", weak[0]["path"], "\n".join(f"{r['path']}: missing {', '.join(missing(r))}" for r in weak[:40]),
                   title=f"{len(weak)} of {len(exposed)} network programs lack exploit protections", confidence="confirmed",
                   detail="Share of all programs with protection: " + ", ".join(f"{k.upper()} {v}%" for k, v in cover.items()) + ".",
                   files=[r["path"] for r in weak])
    # Only the programs worth opening first. The full ranking is in the binaries table.
    first = [r for r in exposed if set(r["unsafe"]) & {"system", "popen", "gets", "strcpy", "doSystemCmd", "util_execSystem"}
             and not KNOWN.match(r["path"].rsplit("/", 1)[-1])]
    for r in first[:5]:
        sc.finding("bin.dangerous", r["path"], "Imports: " + ", ".join(r["unsafe"]) + "\nReasons: " + "; ".join(r["why"]),
                   title=f"{r['path'].rsplit('/', 1)[-1]}: unsafe C functions on network data", confidence="medium", functions=r["unsafe"])
    if rows:
        sc.log(f"Most interesting program: {rows[0]['path']} (score {rows[0]['score']})")
    return dict(_message=f"{len(progs)} programs, {len(exposed)} handle network data", binaries=rows, coverage=cover, programs=len(progs))
