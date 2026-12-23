"""Step 5: recognise third-party software and versions. This is the SBOM."""
import json
import re

from .. import config, util


def version_key(v):
    """Sortable version: numbers compare as numbers, OpenSSL letters come after the bare version (1.0.1 < 1.0.1a)."""
    out = []
    for part in re.findall(r"\d+|[a-z]+", v.lower()):
        out.append((1, int(part), "") if part.isdigit() else (0 if part in ("rc", "beta", "alpha", "pre") else 2, 0, part))
    return tuple(out) + ((1, -1, ""),)


def signatures():
    out = json.loads((config.RULES / "components.json").read_text())
    for s in out:
        s["rx"] = re.compile(s["re"].encode(), re.M) if "re" in s and not s["re"].startswith("^") else None
        s["line"] = re.compile(s["re"]) if s.get("re", "").startswith("^") else None
        s["frx"] = re.compile(s["file"]) if "file" in s else None
        s["prx"] = re.compile(s["path"]) if "path" in s else None
    return out


def run(sc):
    sigs, found = signatures(), {}

    def add(s, version, path, how, conf):
        c = found.setdefault((s["name"], version), dict(name=s["name"], version=version, cpe=s["cpe"], also=s.get("also", []), paths=[], how=how,
                                                        confidence=conf, eol=version_key(version) < version_key(s["eol"])))
        if path not in c["paths"]:
            c["paths"].append(path)

    targets = [f for f in sc.files if f["type"] in ("program", "library", "data", "web script", "kernel module") and f["size"]]
    blobs = [("image", util.read(sc.image, 1 << 30))]
    for i in range(len(targets) + 1):
        if i % 20 == 0:
            sc.progress(i / (len(targets) + 1), f"{i} of {len(targets)} files")
        if i < len(blobs):
            path, data, web = "(raw image)", blobs[i][1], False
        else:
            f = targets[i - 1]
            path, data, web = f["path"], util.read(sc.root / f["path"], 64 << 20), f["type"] == "web script"
        lines = None
        for s in sigs:
            if s["prx"]:
                continue
            if bool(s.get("web")) != web or (s["frx"] and not s["frx"].search(path)):
                continue
            if s["rx"]:
                for v in {m[1].decode() for m in s["rx"].finditer(data)}:
                    add(s, v, path, "version string", "high")
            elif s["line"]:
                lines = lines if lines is not None else set(util.strings(data))
                for v in {m[1] for l in lines if (m := s["line"].match(l.strip()))}:
                    add(s, v, path, "bare version string", "medium")
    for f in sc.files:
        for s in sigs:
            if s["prx"] and (m := s["prx"].search(f["path"])):
                add(s, m[1], f["path"], "file name", "high")
    comps = sorted(found.values(), key=lambda c: (c["name"].lower(), version_key(c["version"])))
    # A client string such as "OpenSSL 0.9.8l" may show up in several programs: keep one entry, list all places.
    for c in comps:
        sc.log(f"{c['name']} {c['version']} in {c['paths'][0]}" + (f" and {len(c['paths']) - 1} more" if len(c["paths"]) > 1 else ""))
    old = [c for c in comps if c["eol"]]
    if old:
        sc.finding("cve.eol", old[0]["paths"][0], "\n".join(f"{c['name']} {c['version']}  ({c['paths'][0]})" for c in old),
                   title=f"{len(old)} of {len(comps)} components are outdated", confidence="high",
                   severity="high" if any(c["name"] == "Linux kernel" for c in old) else "medium", components=[c["name"] for c in old])
    return dict(_message=f"{len(comps)} components, {len(old)} outdated", components=comps)
