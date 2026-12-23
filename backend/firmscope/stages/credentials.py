"""Step 4a: accounts, password hashes (tested against a small public word list) and default passwords."""
import ctypes
import ctypes.util
import re
import shutil
import threading
from pathlib import Path

from .. import config, util

HASH = {"1": "MD5-crypt", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "5": "SHA-256-crypt", "6": "SHA-512-crypt",
        "y": "yescrypt"}
LINE = re.compile(r"^([A-Za-z_][\w.\-]{0,31}):([^:\s]{0,200}):(.*)$")
KEYS = r"[\w:.\-]*(?:passwor[dt]|passwd|passphrase|adminpwd|_pwd|\bpwd|psk|presharedkey|secret(?:key)?|wep_?key\d?)"
# key = value / key: value / key value (config files) and quoted literals (code)
CONFIG_KV = re.compile(rf"^\s*(?:set\s+|option\s+)?['\"]?({KEYS})['\"]?\s*(?:=|:\s|\s)\s*['\"]?([^\s'\"<>;,]{{1,64}})['\"]?\s*;?\s*$", re.I)
XML_KV = re.compile(rf"<({KEYS}|\w*Password|\w*PreSharedKey|\w*KeyPassphrase|X_TP_PreSharedKey|\w*Pwd)(?:\s+val=\"?([^\"\s/>]{{1,64}})\"?|>([^<]{{1,64}})<)", re.I)
CODE_KV = re.compile(rf"\b({KEYS})\s*(?:=|=>|:)\s*(['\"])([^'\"$\s<>{{}}]{{3,48}})\2", re.I)
JUNK = re.compile(r"^(?:\$|%|\{|<|\*+$|x+$|none$|null$|nil$|true$|false$|yes$|no$|0$|1$|disabled?$|enabled?$|text$|password_?$|string$|"
                  r"files$|compat$|required$|sufficient$|optional$|undefined$|this\b|document\b|function\b|pass(word|wd)?field)", re.I)
TOKENS = [("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
          ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36}\b"), ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,60}\b"),
          ("JSON web token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
          ("Stripe key", r"\bsk_live_[0-9A-Za-z]{24,}\b")]
_lock, _lib = threading.Lock(), None


def crypt(password: str, salt: str) -> str | None:
    """libcrypt through ctypes: Python 3.13 removed the crypt module."""
    global _lib
    with _lock:
        if _lib is None:
            _lib = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
            _lib.crypt.restype = ctypes.c_char_p
        out = _lib.crypt(password.encode(), salt.encode())
        return out.decode() if out and not out.startswith(b"*") else None


def hash_type(h):
    if m := re.match(r"^\$(\w+)\$", h):
        return HASH.get(m[1], f"type {m[1]}")
    if h.startswith("_") and len(h) == 20:
        return "BSDi DES"
    return "DES-crypt" if re.fullmatch(r"[./0-9A-Za-z]{13}", h) else None


def wordlist(extra=()):
    words = [w for w in (config.RULES / "passwords.txt").read_text().splitlines() if not w.startswith("#")]
    return list(dict.fromkeys([*extra, *words]))


def crack(h, words, check=lambda: None):
    for i, w in enumerate(words):
        if i % 50 == 0:
            check()
        if crypt(w, h) == h:
            return w
    return None


def john(sc, hashes, seconds=25):
    """Second try with John the Ripper and rockyou, when both are installed."""
    rock = next((p for p in map(Path, ("/usr/share/wordlists/rockyou.txt", "/usr/share/wordlists/rockyou.txt.gz"))
                 if p.exists()), None)
    if not shutil.which("john") or not rock or rock.suffix == ".gz":
        return {}
    f, pot = sc.work / "hashes.txt", sc.work / "john.pot"
    f.write_text("\n".join(f"u{i}:{h}" for i, h in enumerate(hashes)))
    env = {"HOME": str(sc.work)}
    sc.log(f"Trying rockyou with John the Ripper for up to {seconds} s")
    sc.run(["john", f"--wordlist={rock}", f"--max-run-time={seconds}", f"--pot={pot}", f"--session={sc.work / 'john'}",
            "--verbosity=1", f], timeout=seconds + 15, env=env)
    found = {}
    if pot.exists():
        for line in pot.read_text(errors="replace").splitlines():
            h, _, plain = line.partition(":")
            found[h] = plain
    return found


def run(sc):
    accounts, secrets, unknown = [], [], {}
    lang = re.compile(r"(^|/)(lang\w*|i18n|locales?|translations?)[/.]|language\.", re.I)      # translated words are not passwords
    texts = [f for f in sc.files if f["type"] in ("config", "script", "web page", "web script", "text", "key or certificate")
             and f["size"] < 2 << 20
             and not lang.search(f["path"])]
    names = re.compile(r"(^|/)(passwd|shadow)[^/]*$")
    vendor_words = [w for s in (sc.options.get("vendor", ""), sc.options.get("model", "")) if s
                    for w in (s, s.lower(), s.lower() + "123")]
    words = wordlist(vendor_words)
    accounts_files = [f for f in sc.files if names.search(f["path"]) and f["type"] not in ("link", "program", "library")]
    for f in accounts_files:
        for n, line in enumerate(util.read(sc.root / f["path"], 1 << 20).decode("latin-1").splitlines(), 1):
            if not (m := LINE.match(line)):
                continue
            user, h, rest = m.groups()
            is_passwd = rest.count(":") >= 4 and re.match(r"^\d+:\d+:", rest)
            uid = rest.split(":")[0] if is_passwd and rest.count(":") <= 5 else ""
            acc = dict(user=user, path=f["path"], line=n, uid=uid, type=hash_type(h), state="locked", password=None)
            if h == "" and (is_passwd or "shadow" in f["path"]):
                acc["state"] = "empty"
                sc.finding("cred.empty_password", f["path"], line, n, f"Account '{user}' has an empty password",
                           confidence="confirmed", user=user)
            elif acc["type"]:
                acc["state"] = "hash"
                acc["hash"] = h
                sc.log(f"Testing the {acc['type']} hash of '{user}' with {len(words)} common passwords")
                acc["password"] = crack(h, words, sc.check)
                if acc["password"] is None:
                    unknown.setdefault(h, []).append((acc, line))
                else:
                    cracked(sc, acc, line, "a list of common device passwords")
            elif h == "x":
                acc["state"] = "shadow"
            accounts.append(acc)
    sc.progress(0.4, "Password hashes tested")
    if unknown:
        extra = john(sc, list(unknown)) if sc.options.get("john", True) else {}
        for h, items in unknown.items():
            for acc, line in items:
                if h in extra:
                    acc["password"] = extra[h]
                    cracked(sc, acc, line, "the rockyou word list")
                else:
                    sc.finding("cred.hash", acc["path"], line, acc["line"],
                               f"Hard-coded {acc['type']} hash for '{acc['user']}'",
                               severity="high" if acc["type"] in ("MD5-crypt", "DES-crypt") else "medium",
                               confidence="confirmed", user=acc["user"])
    groups = {}
    for i, f in enumerate(texts):
        if i % 40 == 0:
            sc.progress(0.6 + 0.4 * i / len(texts), "Searching for stored passwords and tokens")
        text = util.read(sc.root / f["path"], 2 << 20).decode("latin-1")
        saved = "-config/" in "/" + f["path"] and "device-config" in f["path"]
        hits = {}
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 6000:                 # minified code and translations
                continue
            for name, pat in TOKENS:
                if t := re.search(pat, line):
                    sc.finding("cred.api_token", f["path"], t[0], n, f"{name} in the image", confidence="medium")
            found = []
            if f["type"] in ("config", "text") and not names.search(f["path"]):
                if m := CONFIG_KV.match(line):
                    found.append((m[1], m[2]))
                found += [(m[1], m[2] or m[3]) for m in XML_KV.finditer(line)]
            elif f["type"] in ("script", "web page", "web script"):
                if not line.lstrip().startswith(("//", "#", "*")):
                    found += [(m[1], m[3]) for m in CODE_KV.finditer(line)]
            for key, value in found:
                default = f["type"] == "config" and value.lower() in ("password", "passwd") and re.search(r"admin|user|login|system", key, re.I) and key.lower() != value.lower()
                if value and value.isascii() and (default or not JUNK.match(value) and value.lower() != key.lower()):
                    hits.setdefault((bool(re.search(r"psk|preshared|passphrase|secret|wep", key, re.I)), value), []).append((key, n, line.strip()))
        for (shared, value), where in hits.items():
            code = f["type"] in ("web page", "web script", "script")
            g = groups.setdefault((shared, value), dict(places=[], code=True, saved=False))
            g["code"], g["saved"] = g["code"] and code, g["saved"] or saved
            g["places"] += [(f["path"], n, key, line) for key, n, line in where]
            key, n, line = where[0]
            secrets.append(dict(path=f["path"], line=n, key=key, value=value, count=len(where), shared=shared, known=value in words, saved=saved))
    report_secrets(sc, groups, words)
    bad = sum(a["state"] == "empty" or bool(a["password"]) for a in accounts)
    return dict(_message=f"{len(accounts)} accounts, {bad} open or cracked, {len(secrets)} stored secrets",
                accounts=accounts, secrets=secrets, words=len(words))


def cracked(sc, acc, line, source):
    sc.finding("cred.cracked_hash", acc["path"], line, acc["line"],
               f"Password of '{acc['user']}' is '{acc['password']}'", confidence="confirmed",
               detail=f"The {acc['type']} hash was matched with {source}.", user=acc["user"], password=acc["password"])


def report_secrets(sc, groups, words):
    """One finding per password. Random per-field defaults (such as four WEP keys) become one finding together."""
    for shared, value in [k for k in groups if k[0] and (False, k[1]) in groups]:      # same value stored under two kinds of name
        groups[False, value]["places"] += groups.pop((shared, value))["places"]
    rest = []
    for (shared, value), g in groups.items():
        known, (path, n, _, _) = value in words, g["places"][0]
        if shared and not known and not g["saved"]:
            rest.append((value, g))
            continue
        files = sorted({p[0] for p in g["places"]})
        sc.finding("cred.config_secret" if shared else "cred.config_password", path,
                   "\n".join(f"{p}:{ln}  {text[:200]}" for p, ln, _, text in g["places"][:12]), n,
                   ("Default Wi-Fi key or shared secret" if shared else "Stored password") + f" '{value}'",
                   severity=("medium" if known else "low") if g["code"] or shared else ("high" if known else "medium"),
                   confidence="low" if g["code"] else "high" if known else "medium",
                   detail="This comes from the saved settings of a used device, so it may be a personal password." if g["saved"] else
                   f"Found {len(g['places'])} times in {len(files)} files." if len(g["places"]) > 1 else "", key=g["places"][0][2])
    if rest:
        path, n, _, _ = rest[0][1]["places"][0]
        sc.finding("cred.config_secret", path, "\n".join(f"{p}:{ln}  {text[:160]}" for _, g in rest for p, ln, _, text in g["places"][:1])[:3000],
                   n, f"{len(rest)} more keys or secrets in configuration files", severity="low", confidence="medium")
