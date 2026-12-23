"""Step 4d: light taint analysis of PHP, CGI, Lua and shell code in the web root."""
import re

from .. import util

SOURCE = re.compile(r"\$_(?:REQUEST|GET|POST|COOKIE|SERVER|FILES)\b(?:\s*\[\s*['\"]?([\w\-]+))?|\$HTTP_(?:GET|POST)_VARS\b|\$\{?QUERY_STRING\b")
EXEC = re.compile(r"(?<![\w>$])(exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(")
FILEF = re.compile(r"(?<![\w>$])(include|include_once|require|require_once|fopen|readfile|file_get_contents|unlink|file_put_contents|move_uploaded_file)\b\s*\(?")
ASSIGN = re.compile(r"(\$[A-Za-z_]\w*(?:->\w+)?)\s*(?:\[[^\]]*\]\s*)?\.?=(?!=)\s*(.+)")
SAFE = re.compile(r"escapeshell(arg|cmd)|intval|\(int\)|basename\s*\(")
AUTH = re.compile(r"session_start|\$_SESSION|sessionEnabled|check_?(login|session|auth)|is_?logged|authenticate|require_once.*(auth|session|login)", re.I)


def strip_comments(text):
    """Blank out comments but keep line numbers. Strings are respected."""
    out, i, n, quote = list(text), 0, len(text), None
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        elif text.startswith("//", i) and (i == 0 or text[i - 1] != ":"):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        elif c == "\n":
            quote = None
        i += 1
    return "".join(out)


def php_only(text):
    """Keep only the code between <?php and ?>, on the original lines."""
    out, on = [], False
    for part in re.split(r"(<\?(?:php|=)?|\?>)", text):
        if part.startswith("<?"):
            on = True
        elif part == "?>":
            on = False
        out.append(part if on and not part.startswith("<?") else re.sub(r"[^\n]", " ", part))
    return "".join(out)


def argument(line, start):
    depth = 0
    for i in range(start, len(line)):
        depth += (line[i] == "(") - (line[i] == ")")
        if depth == 0 and line[i] == ")":
            return line[start:i + 1]
    return line[start:]


def php(sc, f, text, stats):
    code = strip_comments(php_only(text))
    lines, original, tainted = code.splitlines(), text.splitlines(), {}
    auth = bool(AUTH.search(code))
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        for m in EXEC.finditer(line):
            stats["exec"] += 1
            arg, src = argument(line, m.end() - 1), None
            if SAFE.search(arg) or "tmp_name" in arg:
                continue
            show = original[n - 1].strip()[:400]
            if src := SOURCE.search(arg):
                names = sorted({s[1] for s in SOURCE.finditer(arg) if s[1]})
                if (p := re.match(r"\(\s*['\"](?:sudo\s+)?([\w./\-]+)\s", arg)) and p[1].rsplit("/", 1)[-1] not in stats["programs"]:
                    stats["programs"].append(p[1].rsplit("/", 1)[-1])
                sc.finding("web.cmd_injection", f["path"], show, n,
                           f"{m[1]}() runs request data ({', '.join(names) or src[0]})" + ("" if auth else ", no login check"), confidence="high",
                           detail="No session or login check was found in this file, so it may work without login." if not auth else "",
                           parameters=names, authenticated=auth)
            else:
                used = [v for v in re.findall(r"\$[A-Za-z_]\w*(?:->\w+)?", arg) if v in tainted]
                if used:
                    v = used[0]
                    sc.finding("web.cmd_injection_var", f["path"], f"{tainted[v]}: {original[tainted[v] - 1].strip()[:200]}\n{n}: {show}",
                               n, f"{m[1]}() uses {v}, filled from the request", confidence="medium", variable=v)
        for m in FILEF.finditer(line):
            arg = line[m.end() - 1:]
            if SOURCE.search(arg) and not SAFE.search(arg) and "tmp_name" not in arg:
                sc.finding("web.file_access", f["path"], original[n - 1].strip()[:400], n,
                           f"{m[1]} uses request data", confidence="medium")
        if re.search(r"(?<![\w>$])eval\s*\(\s*(?!['\"])", line):
            sc.finding("web.eval", f["path"], original[n - 1].strip()[:400], n, confidence="medium",
                       severity="high" if SOURCE.search(line) else "medium")
        if m := ASSIGN.search(line):
            rhs = m[2]
            if not SAFE.search(rhs) and "tmp_name" not in rhs and (SOURCE.search(rhs) or any(v in tainted for v in re.findall(r"\$[A-Za-z_]\w*(?:->\w+)?", rhs))):
                tainted.setdefault(m[1], n)
            elif m[1] in tainted and not re.search(r"\.=", line):
                tainted.pop(m[1], None)


def shell(sc, f, text, stats):
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if re.search(r"\beval\b.*(\$\{?QUERY_STRING|\$\{?REQUEST|\$\{?HTTP_|\$\(\s*cat\s*\)|`cat`)", s):
            sc.finding("web.cmd_injection", f["path"], s[:400], n, "eval on data from the web request", confidence="high")
        elif re.search(r"\beval\s+.*\$", s):
            stats["eval"] += 1


def run(sc):
    pages = [f for f in sc.files if f["type"] in ("web page", "script") and 0 < f["size"] < 4 << 20]
    stats, scanned = {"exec": 0, "eval": 0, "programs": []}, 0
    for i, f in enumerate(pages):
        if i % 10 == 0:
            sc.progress(i / len(pages), f"Reading {f['path']}")
        text = util.read(sc.root / f["path"], 4 << 20).decode("latin-1")
        if "<?" in text and re.search(r"\.(php\d?|phtml|tpl|inc)$|\.php$", f["path"]):
            php(sc, f, text, stats)
            scanned += 1
        elif f["type"] == "script" or text.startswith("#!"):
            shell(sc, f, text, stats)
            scanned += 1
    return dict(_message=f"{scanned} files read, {stats['exec']} system calls in web code", pages=len(pages), scanned=scanned, **stats)
