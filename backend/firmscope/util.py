"""Shared helpers: subprocess control, safe paths, strings, entropy."""
import math
import os
import re
import resource
import signal
import subprocess
import threading
from collections import Counter
from pathlib import Path


class Cancelled(Exception):
    pass


def _limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024**3, 4 * 1024**3))


def run(cmd, timeout=60, cwd=None, cancel: threading.Event | None = None, env=None, on_line=None):
    """Run a tool without a shell. Kills the whole process group on timeout or cancel."""
    p = subprocess.Popen([str(c) for c in cmd], cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, preexec_fn=_limits, env={**os.environ, "LC_ALL": "C", **(env or {})})
    out, state = [], {"timeout": False}

    def reader():
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            out.append(line)
            if on_line:
                on_line(line)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    waited = 0.0
    while True:
        try:
            p.wait(0.25)
            break
        except subprocess.TimeoutExpired:
            waited += 0.25
            if waited >= timeout or (cancel and cancel.is_set()):
                state["timeout"] = waited >= timeout
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
                break
    t.join(5)
    if cancel and cancel.is_set():
        raise Cancelled()
    return p.returncode, "\n".join(out), state["timeout"]


def safe_join(root: Path, rel: str) -> Path:
    """Resolve rel inside root. Symlinks that lead outside root are refused."""
    root = root.resolve()
    p = (root / rel.lstrip("/")).resolve()
    if p != root and root not in p.parents:
        raise ValueError("path leaves the extraction folder")
    return p


def clean_member(name: str) -> str | None:
    """Turn an archive member name into a safe relative path (None if nothing usable is left)."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return "/".join(p.replace("\0", "")[:200] for p in parts) or None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


_PRINT = re.compile(rb"[\x20-\x7e\t]{4,}")


def strings(data: bytes, minimum=4):
    pat = _PRINT if minimum == 4 else re.compile(rb"[\x20-\x7e\t]{%d,}" % minimum)
    for m in pat.finditer(data):
        yield m.group().decode("ascii")


def is_text(data: bytes) -> bool:
    head = data[:4096]
    if not head or b"\0" in head:
        return False
    odd = sum(1 for b in head if b < 9 or 13 < b < 32)
    return odd / len(head) < 0.02


def read(path: Path, limit=32 * 1024**2) -> bytes:
    with open(path, "rb") as f:
        return f.read(limit)


def human(n: float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return str(n)
