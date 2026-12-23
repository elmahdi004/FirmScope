"""Step 3: list every file, detect its type and read all program headers."""
import hashlib
import os
import re
import stat
from collections import Counter
from pathlib import Path

from .. import elf, util

EXT = {"php": "web page", "phtml": "web page", "htm": "web page", "html": "web page", "asp": "web page",
       "cgi": "web page", "tpl": "web page", "js": "web script", "css": "style", "lua": "script", "sh": "script", "py": "script",
       "conf": "config", "cfg": "config", "ini": "config", "xml": "config", "json": "config", "dat": "data",
       "ko": "kernel module", "gif": "picture", "png": "picture", "jpg": "picture", "svg": "picture", "ico": "picture",
       "pem": "key or certificate", "crt": "key or certificate", "key": "key or certificate", "cer": "key or certificate"}
LEFTOVER = re.compile(r"(^|/)(\.git|\.svn|CVS)(/|$)|\.(bak|orig|old|swp|rej|pcap|core)$|~$|(^|/)(gdb|gdbserver|strace|tcpdump|"
                      r"core\.\d+|Makefile|\.bash_history)$")


def classify(rel, head):
    ext = rel.rsplit(".", 1)[-1].lower() if "." in rel.rsplit("/", 1)[-1] else ""
    if head[:4] == b"\x7fELF":
        return "program"
    if head[:2] == b"#!":
        return "script"
    if ext in EXT:
        return EXT[ext]
    if head[:4] in (b"\x89PNG", b"GIF8") or head[:3] == b"\xff\xd8\xff":
        return "picture"
    if b"-----BEGIN " in head[:200]:
        return "key or certificate"
    if util.is_text(head):
        if re.search(r"(^|/)etc/(init\.d/|rc|inittab)", rel):
            return "script"
        return "config" if "/etc/" in "/" + rel else "text"
    return "data"


def run(sc):
    modes = sc.ctx.results.get("modes", {})
    files, binaries, kinds, links, total = [], [], Counter(), 0, 0
    entries = []
    for base, _, names in os.walk(sc.root):
        entries += [Path(base, n) for n in names]
    entries.sort()
    writable, suid, leftovers = [], [], []
    for i, p in enumerate(entries):
        if i % 100 == 0:
            sc.progress(i / max(1, len(entries)), f"{i} of {len(entries)} files")
        rel = str(p.relative_to(sc.root))
        st = p.lstat()
        mode = modes.get(rel)
        if stat.S_ISLNK(st.st_mode):
            links += 1
            files.append(dict(path=rel, type="link", size=0, target=os.fsdecode(os.readlink(p))))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        data = util.read(p, 64 << 20)
        kind = classify(rel, data[:4096])
        rec = dict(path=rel, type=kind, size=st.st_size, sha256=hashlib.sha256(data).hexdigest())
        if mode is not None:
            rec["mode"] = f"{mode:o}"
        if kind == "program":
            try:
                info = elf.parse(data)
                rec["type"] = info["kind"]
                binaries.append(dict(path=rel, size=st.st_size, sha256=rec["sha256"], **info))
            except elf.NotElf:
                pass
        if mode is not None and mode & 0o002:
            writable.append(rel)
        if mode is not None and mode & 0o4000:
            suid.append(rel)
        if LEFTOVER.search(rel):
            leftovers.append(rel)
        kinds[rec["type"]] += 1
        total += st.st_size
        files.append(rec)
    sc.ctx.files = files
    arch = Counter(f"{b['arch']} {b['bits']}-bit {b['endian']} endian" for b in binaries).most_common(1)
    arch = arch[0][0] if arch else "unknown"
    if writable:
        sc.finding("fs.world_writable", writable[0], "\n".join(writable[:40]), title=f"{len(writable)} world-writable file{'s' * (len(writable) != 1)}",
                   severity="medium" if any(re.search(r"/(etc|s?bin|init\.d)/", w) for w in writable) else "low",
                   files=writable[:200])
    if suid:
        sc.finding("fs.suid", suid[0], "\n".join(suid[:40]), title=f"{len(suid)} set-UID programs", files=suid[:200])
    if leftovers:
        sc.finding("fs.dev_leftover", leftovers[0], "\n".join(leftovers[:40]),
                   title=f"{len(leftovers)} development or backup file{'s' * (len(leftovers) != 1)}", confidence="medium", files=leftovers[:200])
    sc.log(f"Architecture: {arch}. {len(binaries)} binaries, {links} links")
    return dict(_message=f"{len(files)} entries, {len(binaries)} binaries, {arch}", arch=arch, kinds=dict(kinds.most_common()),
                total=total, links=links, count=len(files), binaries=binaries, files=files)
