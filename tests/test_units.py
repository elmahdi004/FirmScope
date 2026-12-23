import json
import os
import shutil
from pathlib import Path

import pytest

from firmscope import catalog, compare, elf, util
from firmscope.stages import binaries, credentials, cves, ghidra, inventory, services, webcode


def test_paths_cannot_leave_the_folder(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in/link").symlink_to("/etc")
    assert util.safe_join(tmp_path / "in", "/a/b") == (tmp_path / "in/a/b").resolve()
    for bad in ("../x", "a/../../x", "link/passwd"):
        with pytest.raises(ValueError):
            util.safe_join(tmp_path / "in", bad)
    assert util.clean_member("../../etc/passwd") == "etc/passwd"
    assert util.clean_member("..\\..\\x") == "x"
    assert util.clean_member("..") is None


def test_entropy():
    assert util.entropy(b"\0" * 1000) == 0
    assert util.entropy(os.urandom(100_000)) > 7.9


@pytest.mark.parametrize("salt", ["$1$abcdefgh$", "$6$rounds=1000$abcdefgh$", "ab"])
def test_password_hashes_are_cracked(salt):
    h = credentials.crypt("admin123", salt)
    assert credentials.hash_type(h)
    assert credentials.crack(h, ["x", "admin123"]) == "admin123"
    assert credentials.crack(h, ["x", "y"]) is None


@pytest.mark.parametrize("line,value", [("system:basicSettings:adminPasswd password", "password"), ("wpa_passphrase=12345678", "12345678"),
                                        ("password = 'hunter2'", "hunter2"), ("option key_mgmt WPA", None)])
def test_config_passwords(line, value):
    m = credentials.CONFIG_KV.match(line)
    assert (m[2] if m else None) == value


@pytest.mark.parametrize("version,ranges,hit", [
    ("1.19.2", [["*", "*", "", "", "", "1.35.0", ""]], True),
    ("1.35.0", [["*", "*", "", "", "", "1.35.0", ""]], False),
    ("1.35.0", [["*", "*", "", "", "1.35.0", "", ""]], True),
    ("1.9", [["*", "*", "1.10", "", "", "2.0", ""]], False),          # 1.9 is older than 1.10
    ("0.9.8l", [["*", "*", "", "", "0.9.8k", "", ""]], False),
    ("0.9.8l", [["0.9.8l", "*", "", "", "", "", ""]], True),
    ("2.6.23", [["2.6.24", "*", "", "", "", "", ""]], False),
])
def test_version_ranges(version, ranges, hit):
    assert cves.affects(version, ranges) is hit


def test_start_commands():
    hit = lambda s: [m[1] for m in services.START.finditer(s)] if not services.NOT_START.search(s) else []
    assert hit("telnetd -l /bin/sh &") == ["telnetd"]
    assert hit("start-stop-daemon -S -q -b -x /usr/sbin/lighttpd -- -f x") == ["lighttpd"]
    assert hit("killall telnetd") == [] and hit("DROPBEAR_DIR=/etc/dropbear") == []
    assert hit("start-stop-daemon -K -x /usr/sbin/telnetd") == []
    assert services.WHICH.match("LIGHTTPD=`${WHICH} lighttpd`")[2] == "lighttpd"
    assert services.IN_PROGRAM.match("/sbin/start-stop-daemon  -S -x /usr/sbin/telnetd")[1] == "telnetd"
    assert services.IN_PROGRAM.match("telnetd &") and not services.IN_PROGRAM.match("/tmp/dropbear-%.8x")


@pytest.mark.parametrize("conf,titles", [
    ('server.port = 80\n', [None]),
    ('ssl.engine = "enable"\n', []),
    ('$SERVER["socket"] == "0.0.0.0:443" {\nssl.engine = "enable"\n}\n', ["Admin pages are also served without TLS"]),
])
def test_web_server_encryption(tmp_path, conf, titles):
    (tmp_path / "lighttpd.conf").write_text(conf)
    sc = Collector()
    sc.root, sc.results = tmp_path, {"inventory": {"binaries": []}}
    services.web(sc, [{"about": "Web server", "name": "lighttpd"}], [{"path": "lighttpd.conf", "type": "config"}])
    assert sc.titles == titles


class Collector:
    def __init__(self):
        self.found, self.titles = [], []

    def finding(self, rule, path="", evidence="", line=None, title=None, **kw):
        self.found.append((rule, line))
        self.titles.append(title)


@pytest.mark.parametrize("code,expected", [
    ("exec('ping '.$_GET['h']);", [("web.cmd_injection", 2)]),
    ("exec('ping '.escapeshellarg($_GET['h']));", []),
    ("// exec($_GET['h']);", []),
    ("/* exec($_GET['h']); */", []),
    ("$a = $_POST['x'];\n$b = \"ls $a\";\nsystem($b);", [("web.cmd_injection_var", 4)]),
    ("$a = $_POST['x'];\n$a = 'fixed';\nsystem($a);", []),
    ("exec('tar '.$_FILES['f']['tmp_name']);", []),
    ("$db->exec($_GET['q']);", []),
])
def test_php_injection(code, expected):
    c = Collector()
    webcode.php(c, {"path": "a.php"}, "<?php\n" + code + "\n?>", {"exec": 0, "eval": 0, "programs": []})
    assert c.found == expected


def call(name, *args):
    return ghidra.judge({"callee": name, "args": [{"kind": k, "value": v} for k, v in args]})[0]


def test_ghidra_calls():
    assert not call("system", ("string", "reboot"))
    assert call("system", ("stack buffer", ""))
    assert call("strcpy", ("stack buffer", ""), ("return value", "getenv()"))
    assert not call("strcpy", ("stack buffer", ""), ("string", "abc"))
    assert not call("sprintf", ("stack buffer", ""), ("string", "%d"), ("variable", "i"))
    assert call("sprintf", ("stack buffer", ""), ("string", "rm %s"), ("variable", "s"))
    assert not call("sprintf", ("stack buffer", ""), ("string", "/usr/bin/%s %s"), ("string", "flash_erase"), ("string", "/dev/mtd5"))


def test_risk_score_and_gate():
    f = lambda sev, triage="open", rule="web.cmd_injection": dict(severity=sev, confidence="confirmed", triage=triage, rule=rule, title="t", path="p")
    assert catalog.risk([]) == (0, "A")
    one, two = catalog.risk([f("critical")])[0], catalog.risk([f("critical")] * 2)[0]
    assert 0 < one < two < 100
    assert catalog.risk([f("critical", "false_positive")])[0] == 0
    assert catalog.gate([], [])["verdict"] == "accept"
    assert catalog.gate([f("critical")], [])["verdict"] == "reject"
    assert catalog.gate([f("critical", "fixed")], [])["verdict"] == "accept"
    assert catalog.gate([f("medium", rule="svc.serial_shell")], [])["verdict"] == "conditional"
    open_point = catalog.gate([], [], [catalog.WEB_CHECK])                      # not tested is never shown as passed
    assert open_point["verdict"] == "conditional" and [c["passed"] for c in open_point["checks"] if c["name"] == catalog.WEB_CHECK] == [None]
    assert catalog.gate([f("critical")], [], [catalog.WEB_CHECK])["verdict"] == "reject"


def test_every_rule_is_complete():
    for name, r in catalog.RULES.items():
        assert r["severity"] in catalog.SEVERITIES and r["cwe"].startswith("CWE-") and r["why"] and r["fix"], name


def test_rules_used_in_code_exist():
    import re
    src = "".join(p.read_text(encoding="utf-8") for p in (Path(catalog.__file__).parent / "stages").glob("*.py"))
    used = set(re.findall(r'"((?:cred|key|svc|web|bin|cve|fs|exp|yara|ghidra|img)\.[a-z_]+)"', src))
    assert used and used <= set(catalog.RULES), used - set(catalog.RULES)


def test_known_programs():
    assert binaries.KNOWN.match("busybox") and binaries.KNOWN.match("libcrypto.so.0.9.8") and binaries.KNOWN.match("hostapd_tr")
    assert not binaries.KNOWN.match("cos") and not binaries.KNOWN.match("wr_mfg_data") and not binaries.KNOWN.match("ipcam")


def test_bad_elf_is_refused():
    good = Path(shutil.which("true")).read_bytes()
    for bad in (b"", b"\x7fELF", good[:60], b"MZ" + good[2:]):
        with pytest.raises(elf.NotElf):
            elf.parse(bad)
    for cut in range(64, 4000, 301):                       # damaged files must not crash the scan
        try:
            elf.parse(good[:cut] + b"\xff" * 500)
        except elf.NotElf:
            pass


@pytest.mark.parametrize("name", ["true", "python3", "openssl", "bash"])
def test_elf_reader_agrees_with_pyelftools(name):
    E = pytest.importorskip("elftools.elf.elffile")
    path = shutil.which(name)
    if not path:
        pytest.skip("not installed")
    path = os.path.realpath(path)
    mine = elf.parse(Path(path).read_bytes())
    with open(path, "rb") as f:
        e = E.ELFFile(f)
        dyn = e.get_section_by_name(".dynamic")
        needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
        imports = {s.name for s in e.get_section_by_name(".dynsym").iter_symbols() if s["st_shndx"] == "SHN_UNDEF" and s.name}
        stack = [s for s in e.iter_segments() if s["p_type"] == "PT_GNU_STACK"]
        assert mine["libs"] == needed
        assert set(mine["imports"]) == imports
        assert mine["bits"] == e.elfclass
        assert mine["protections"]["nx"] == bool(stack and not stack[0]["p_flags"] & 1)
        assert mine["protections"]["pie"] == (e["e_type"] == "ET_DYN")
        assert (mine["protections"]["relro"] != "none") == any(s["p_type"] == "PT_GNU_RELRO" for s in e.iter_segments())
        assert mine["protections"]["canary"] == ("__stack_chk_fail" in imports)


def test_file_types():
    assert inventory.classify("bin/x", b"\x7fELF") == "program"
    assert inventory.classify("a/run", b"#!/bin/sh\n") == "script"
    assert inventory.classify("www/a.php", b"<?php") == "web page"


def test_report_code_excerpt_marks_the_dangerous_line():
    from firmscope import present
    code = "\n".join(["void f(void)", "{"] + [f"  step({i});" for i in range(20)] + ["  (*(code *)PTR_system_004120c8)(buf);", "  systematic();", "}"])
    fn = dict(code=code, calls=[dict(callee="system", risky=True), dict(callee="step", risky=False)])
    lines = present.excerpt(fn)
    assert [x["text"].strip() for x in lines if x["hit"]] == ["(*(code *)PTR_system_004120c8)(buf);"]
    assert lines[0]["no"] == 16 and len(lines) <= 12
    assert present.excerpt(dict(code=code, calls=[dict(callee="step", risky=False)])) == []


def test_report_map_follows_the_offsets():
    from firmscope import present
    m = present.flash_map([0.0, 8.0], [dict(kind="squashfs", offset=500, size=250), dict(kind="uboot", offset=0, size=1)], 1000)
    assert [(p["x"], p["w"], p["area"]) for p in m["parts"]] == [(500.0, 250.0, "files"), (0.0, 3.5, "other")]
    assert m["line"] == "M0.0,110.0L1000.0,0.0" and present.flash_map([], [], 0)["parts"] == [] and present.fingerprint([]) == []
