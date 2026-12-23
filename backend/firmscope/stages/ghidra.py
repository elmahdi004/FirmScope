"""Step 7: decompile the most interesting program with Ghidra and look at every dangerous call."""
import json
import os
import re
import shutil
from pathlib import Path

from .. import config, db
from .binaries import KNOWN

SHELL = {"system", "popen", "doSystemCmd", "twsystem", "util_execSystem", "do_system", "CsteSystem", "execl", "execlp",
         "execv", "execvp", "execve"}


def tool():
    for p in (os.environ.get("GHIDRA_HOME", ""), "/usr/share/ghidra", "/opt/ghidra"):
        exe = Path(p, "support", "analyzeHeadless")
        if p and exe.exists():
            return exe
    return shutil.which("analyzeHeadless")


def judge(call):
    """Explain one call. Returns (is it worth a look, short reason)."""
    name, args = call["callee"], call["args"]
    kind = lambda i: args[i]["kind"] if i < len(args) else "variable"
    if name == "gets":
        return True, "gets never checks the buffer size"
    if name in SHELL:
        if kind(0) in ("string", "number"):
            return False, "constant command"
        return True, f"the command is a {kind(0)}"
    if name in ("strcpy", "strcat", "stpcpy"):
        if kind(1) == "string":
            return False, "constant text"
        return True, f"unbounded copy from a {kind(1)}" + (" into a stack buffer" if kind(0) == "stack buffer" else "")
    if name in ("sprintf", "vsprintf", "sscanf"):
        fmt = args[1]["value"] if len(args) > 1 and args[1]["kind"] == "string" else None
        if fmt is None:
            return True, "the format text is not a constant"
        if name != "sscanf" and all(a["kind"] in ("string", "number") for a in args[2:]):
            return False, "all values are constant"
        if re.search(r"%\d*l?s", fmt) and not re.search(r"%\.\d+s|%\d+s", fmt):
            return True, f"unbounded %s in '{fmt[:60]}'" + (" into a stack buffer" if kind(0) == "stack buffer" else "")
        return False, "bounded format"
    return False, ""


def analyse(sc, rel, limit=40):
    exe = tool()
    if not exe:
        sc.log("Ghidra is not installed, so this step is skipped.", "warn")
        return None
    out_dir = sc.work / "ghidra"
    out_dir.mkdir(exist_ok=True)
    rec = next((b for b in sc.results["binaries"]["binaries"] if b["path"] == rel), None)
    tag = (rec or {}).get("sha256", re.sub(r"\W", "_", rel))[:16]
    out, project = out_dir / f"{tag}.json", out_dir / f"proj-{tag}"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir()
    steps = {"n": 0}

    def line(text):
        if m := re.search(r"FIRMSCOPE (\d+)/(\d+) (\S+)", text):
            steps["n"] = int(m[1])
            sc.progress(0.5 + 0.5 * int(m[1]) / max(1, int(m[2])), f"Decompiling {m[3]}")
        elif "ANALYZING all memory" in text or "Loading" in text and "Library" not in text:
            sc.progress(0.15, "Ghidra is analysing the program")
        elif "ERROR" in text and "REPORT" not in text:
            sc.log(text[-300:], "warn")
    sc.log(f"Starting Ghidra on {rel}")
    env = {"HOME": str(out_dir), "XDG_CONFIG_HOME": str(out_dir / "config"), "XDG_CACHE_HOME": str(out_dir / "cache")}
    code, log, late = sc.run(
        [exe, project, "fs", "-import", sc.root / rel, "-scriptPath", config.GHIDRA_SCRIPTS, "-postScript", "FirmScopeTriage.java",
         out, limit, "-deleteProject", "-analysisTimeoutPerFile", config.GHIDRA_TIMEOUT - 120, "-max-cpu", 4],
        timeout=config.GHIDRA_TIMEOUT, env=env, on_line=line)
    shutil.rmtree(project, ignore_errors=True)
    if not out.exists():
        sc.log("Ghidra finished without a result. " + ("It ran out of time." if late else log[-400:]), "error")
        return None
    data = json.loads(out.read_text())
    out.unlink()
    risky, groups = 0, {"shell": [], "stack": []}
    for fn in data["results"]:
        for c in fn["calls"]:
            c["risky"], c["reason"] = judge(c)
        bad = [c for c in fn["calls"] if c["risky"]]
        fn["risky"] = len(bad)
        risky += len(bad)
        shell = [c for c in bad if c["callee"] in SHELL]
        stack = [c for c in bad if "stack buffer" in c["reason"]]
        for kind, calls in (("shell", shell), ("stack", stack)):
            if calls:
                groups[kind].append((fn, calls))
    for kind, hits in groups.items():
        if not hits:
            continue
        hits.sort(key=lambda h: (not h[0]["sources"], -len(h[1])))
        fn, both = hits[0][0], bool(hits[0][0]["sources"])
        sc.finding("ghidra.sink", rel, "\n".join(f"{f['name']}, {c['at']}: {c['callee']}(): {c['reason']}" for f, calls in hits for c in calls[:3])[:2500],
                   title=f"{rel.rsplit('/', 1)[-1]}: {'shell commands built from variable data' if kind == 'shell' else 'variable data copied into stack buffers'}"
                         + (f" in {len(hits)} functions" if len(hits) > 1 else f" in {fn['name']}"),
                   severity="high" if both and kind == "shell" else "medium", confidence="medium" if both else "low",
                   detail=f"{fn['name']} also reads input with {', '.join(fn['sources'])}, so look at it first." if both else "",
                   function=fn["name"], entry=fn["entry"], binary=rel)
    data.update(path=rel, risky=risky)
    sc.log(f"{len(data['results'])} functions decompiled, {risky} calls need a manual look")
    return data


def pick(rows):
    good = [r for r in rows if r["kind"] == "program" and r["unsafe"] and r["size"] < 6 << 20
            and not KNOWN.match(r["path"].rsplit("/", 1)[-1])]
    return good[0]["path"] if good else None


def run(sc):
    rel = sc.options.get("ghidra_target") or pick(sc.results["binaries"]["binaries"])
    if not rel:
        return dict(_message="No suitable program", _status="skipped", targets=[])
    if not tool():
        return dict(_message="Ghidra is not installed", _status="skipped", targets=[])
    data = analyse(sc, rel)
    if not data:
        return dict(_message="Ghidra gave no result", _status="failed", targets=[])
    return dict(_message=f"{rel.rsplit('/', 1)[-1]}: {data['risky']} call{'' if data['risky'] == 1 else 's'} to review", targets=[data])


def on_demand(ctx, rel):
    """Analyse one more program after the scan, from the app."""
    sc = ctx.bind("ghidra")
    db.set_stage(ctx.scan_id, "ghidra", status="running", progress=0)
    db.event(ctx.scan_id, "stage", "ghidra", status="running")
    old = db.stage_result(ctx.scan_id, "ghidra") or {}
    targets = [t for t in old.get("targets", []) if t["path"] != rel]
    status, message = "done", ""
    try:
        data = analyse(sc, rel)
        if data:
            targets.insert(0, data)
            message = f"{rel.rsplit('/', 1)[-1]}: {data['risky']} calls to review"
        else:
            status, message = "failed", f"No result for {rel.rsplit('/', 1)[-1]}"
    except Exception as e:
        status, message = "failed", str(e) or type(e).__name__
    db.set_stage(ctx.scan_id, "ghidra", status=status, progress=1, message=message, result=dict(targets=targets))
    from .report import summarise
    summarise(ctx.scan_id)
    db.event(ctx.scan_id, "stage", "ghidra", status=status, message=message, findings=sc.count, seconds=0)
