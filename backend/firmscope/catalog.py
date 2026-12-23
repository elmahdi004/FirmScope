"""Every rule the pipeline can raise, with its weakness class, standards mapping and advice."""

SEVERITIES = ["critical", "high", "medium", "low", "info"]
OWASP = {
    "I1": "Weak, guessable, or hardcoded passwords", "I2": "Insecure network services",
    "I3": "Insecure ecosystem interfaces", "I4": "Lack of secure update mechanism",
    "I5": "Use of insecure or outdated components", "I6": "Insufficient privacy protection",
    "I7": "Insecure data transfer and storage", "I8": "Lack of device management",
    "I9": "Insecure default settings", "I10": "Lack of physical hardening"}
ETSI = {
    "5.1": "No universal default passwords", "5.3": "Keep software updated",
    "5.4": "Securely store sensitive security parameters", "5.5": "Communicate securely",
    "5.6": "Minimize exposed attack surfaces", "5.7": "Ensure software integrity",
    "5.13": "Validate input data"}


def _r(title, severity, cwe, owasp, etsi, category, why, fix):
    return dict(title=title, severity=severity, cwe=cwe, owasp=owasp, etsi=etsi, category=category, why=why, fix=fix)


C, K, S, B, W, V, F, X = ("Credentials", "Keys and certificates", "Services", "Binary hardening", "Web and scripts",
                          "Outdated components", "File system", "Exposure")
RULES = {
    "cred.empty_password": _r(
        "Account with an empty password", "critical", "CWE-258", "I1", "5.1", C,
        "Anyone who reaches a login prompt (telnet, SSH, serial) gets in without a password.",
        "Lock the account ('*' in the shadow file) or force a unique password at first boot."),
    "cred.cracked_hash": _r(
        "Hard-coded password recovered from its hash", "critical", "CWE-798", "I1", "5.1", C,
        "The hash is identical on every device with this firmware, and the password is in a short public word list.",
        "Remove the static account. Set a unique password per device, stored as a salted yescrypt or bcrypt hash."),
    "cred.hash": _r(
        "Hard-coded password hash", "high", "CWE-798", "I1", "5.1", C,
        "Every device shares this hash, so cracking it once gives access to all of them.",
        "Do not ship account hashes in the image. Provision a unique password per device."),
    "cred.config_password": _r(
        "Default password stored in a configuration file", "high", "CWE-1392", "I1", "5.1", C,
        "A default password that is the same on every device is the most common way IoT devices are taken over.",
        "Generate a unique default per device, or force the user to choose a password during setup."),
    "cred.config_secret": _r(
        "Shared secret or key in a configuration file", "medium", "CWE-312", "I1", "5.4", C,
        "Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.",
        "Leave the secret empty and make the feature unusable until the owner sets one."),
    "cred.api_token": _r(
        "API key or cloud token in the image", "high", "CWE-798", "I1", "5.4", C,
        "The token can be used by anyone who unpacks the firmware, often against the vendor's cloud.",
        "Revoke the token. Give each device its own short-lived credential."),
    "key.private": _r(
        "Private key shipped in the firmware", "high", "CWE-321", "I7", "5.4", K,
        "All devices share the key. An attacker can impersonate a device or decrypt recorded traffic.",
        "Generate keys on the device at first boot. Revoke certificates that used this key."),
    "key.ssh_host": _r(
        "Fixed SSH host key", "high", "CWE-321", "I7", "5.4", K,
        "Every device presents the same SSH identity, so man-in-the-middle attacks go unnoticed.",
        "Delete host keys from the image and generate them at first boot."),
    "key.authorized": _r(
        "Pre-installed SSH authorized key", "critical", "CWE-506", "I1", "5.1", K,
        "Whoever holds the matching private key can log in to every device.",
        "Remove authorized_keys from production images."),
    "key.weak_cert": _r(
        "Weak or expired certificate", "medium", "CWE-295", "I7", "5.5", K,
        "Short keys, MD5/SHA-1 signatures and expired certificates undermine TLS.",
        "Issue per-device certificates with RSA 2048+ or ECDSA P-256 and SHA-256."),
    "svc.telnet": _r(
        "Telnet server started at boot", "critical", "CWE-319", "I2", "5.6", S,
        "Telnet sends passwords in clear text and is the main target of IoT botnets such as Mirai.",
        "Remove telnetd from the image. Use SSH with keys, disabled by default."),
    "svc.insecure_boot": _r(
        "Insecure service started at boot", "high", "CWE-319", "I2", "5.6", S,
        "The service has no encryption or authentication and is reachable from the network.",
        "Disable it by default, or replace it with an encrypted alternative."),
    "svc.present": _r(
        "Insecure service program present", "low", "CWE-1188", "I2", "5.6", S,
        "The program is in the image. No start command was found, but another component may launch it.",
        "Remove programs that the product does not need."),
    "svc.serial_shell": _r(
        "Serial console opens a shell without login", "high", "CWE-306", "I10", "5.6", S,
        "Anyone with physical access to the UART pins gets a root shell.",
        "Remove the console entry from inittab in production builds, or require a login."),
    "svc.snmp_community": _r(
        "Default SNMP community string", "high", "CWE-1392", "I2", "5.1", S,
        "'public' and 'private' let anyone on the network read or change the configuration.",
        "Disable SNMP v1/v2c or require SNMPv3 with unique credentials."),
    "svc.plain_http": _r(
        "Admin web server without TLS", "medium", "CWE-319", "I7", "5.5", S,
        "Admin passwords and session cookies cross the network in clear text.",
        "Serve the admin interface over HTTPS with a per-device certificate."),
    "svc.plain_update": _r(
        "Download over an unprotected channel", "medium", "CWE-494", "I4", "5.7", S,
        "Files fetched over HTTP, FTP or TFTP can be replaced in transit.",
        "Use HTTPS and verify a signature before installing anything."),
    "bin.no_hardening": _r(
        "Network program without exploit protections", "medium", "CWE-1395", "I5", "5.6", B,
        "Without NX, stack canaries, PIE and RELRO, a memory bug is much easier to turn into code execution.",
        "Build with -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack."),
    "bin.dangerous": _r(
        "Network program uses unsafe C functions", "medium", "CWE-676", "I3", "5.13", B,
        "strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.",
        "Replace them with bounded functions and use execve with an argument list instead of system."),
    "web.cmd_injection": _r(
        "Web request data reaches a system command", "critical", "CWE-78", "I3", "5.13", W,
        "A crafted request can run commands on the device, usually as root.",
        "Do not build shell commands from request data. Use allow-lists and escapeshellarg, or avoid the shell."),
    "web.cmd_injection_var": _r(
        "Variable from a web request used in a system command", "high", "CWE-78", "I3", "5.13", W,
        "The variable was filled from the request earlier in the file. Check whether it is validated in between.",
        "Validate against an allow-list and escape the value before use."),
    "web.file_access": _r(
        "Web request data used as a file path", "high", "CWE-22", "I3", "5.13", W,
        "An attacker may read or include files outside the intended folder.",
        "Map request values to a fixed list of files."),
    "web.eval": _r(
        "Dynamic code evaluation", "medium", "CWE-95", "I3", "5.13", W,
        "eval turns any input that reaches it into code.", "Replace eval with explicit logic."),
    "cve.component": _r(
        "Component with known vulnerabilities", "high", "CWE-1395", "I5", "5.3", V,
        "Public vulnerabilities, often with public exploits, exist for this version.",
        "Update to a maintained version, and track components with an SBOM."),
    "cve.eol": _r(
        "Outdated components", "medium", "CWE-1104", "I5", "5.3", V,
        "These versions are older than the oldest release that a new product should ship, so fixes are missing.",
        "Move to a supported release and plan regular updates."),
    "cve.device": _r(
        "Published vulnerabilities for this device model", "high", "CWE-1395", "I5", "5.3", V,
        "Public advisories exist for this model. Check which versions each one affects.",
        "Install the newest vendor firmware, or replace the device if it is no longer supported."),
    "fs.world_writable": _r(
        "World-writable system files", "low", "CWE-732", "I9", "5.6", F,
        "Any process can change these files, which helps an attacker to stay on the device.",
        "Remove write permission for others and mount the root file system read-only."),
    "fs.suid": _r(
        "Set-UID programs", "low", "CWE-250", "I9", "5.6", F,
        "These programs run as root for every user and are targets for privilege escalation.",
        "Remove the set-UID bit where it is not needed."),
    "fs.dev_leftover": _r(
        "Development files left in the image", "low", "CWE-489", "I9", "5.6", F,
        "Backups, debug tools and source control data give attackers information and tools.",
        "Strip development files in the release build."),
    "exp.build_path": _r(
        "Build machine details exposed", "info", "CWE-200", "I6", "5.4", X,
        "User names, host names and paths of the build machine are visible in the binaries.",
        "Use reproducible builds with path remapping (-ffile-prefix-map)."),
    "exp.url": _r(
        "Hard-coded remote address", "info", "CWE-200", "I6", "5.5", X,
        "Useful to learn which servers the device contacts.",
        "Document every remote endpoint and use HTTPS for all of them."),
    "yara.match": _r(
        "Suspicious pattern", "medium", "CWE-506", "I9", "5.6", X,
        "The file matches a pattern seen in backdoors, malware or debug builds.", "Review the file by hand."),
    "ghidra.sink": _r(
        "Decompiled code passes variable data to a dangerous function", "medium", "CWE-78", "I3", "5.13", B,
        "Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.",
        "Trace the argument back to its source, then validate or bound it."),
}


def enrich(f):
    meta = RULES[f["rule"]]
    f.update({k: meta[k] for k in ("cwe", "owasp", "etsi", "category", "why", "fix")})
    f["owasp_name"], f["etsi_name"] = OWASP[meta["owasp"]], ETSI[meta["etsi"]]
    f["rank"] = SEVERITIES.index(f["severity"])
    return f


WEIGHT = {"critical": 0.35, "high": 0.14, "medium": 0.05, "low": 0.01, "info": 0}
CONFIDENCE = {"confirmed": 1.0, "high": 0.9, "medium": 0.6, "low": 0.3}


WEB_CHECK, TLS_CHECK = "No command injection in web scripts", "Admin interface protected by TLS"


def risk(findings):
    """0-100. Each open finding removes part of the remaining safety, so the score saturates instead of overflowing."""
    safe = 1.0
    for f in findings:
        if f.get("triage") not in ("false_positive", "fixed"):
            safe *= 1 - WEIGHT[f["severity"]] * CONFIDENCE.get(f["confidence"], 0.6)
    score = round(100 * (1 - safe))
    grade = next(g for limit, g in ((10, "A"), (30, "B"), (55, "C"), (80, "D"), (101, "F")) if score < limit)
    return score, grade


def gate(findings, components, untested=()):
    """Procurement gate: simple yes/no rules a buyer or release manager can enforce."""
    live = [f for f in findings if f.get("triage") not in ("false_positive", "fixed")]
    has = lambda *rules, least="info": [f["title"] + (f" ({f['path']})" if f["path"] else "") for f in live
                                        if f["rule"] in rules and SEVERITIES.index(f["severity"]) <= SEVERITIES.index(least)]
    kev = sorted({c["id"] for comp in components for c in comp.get("cves", []) if c.get("kev")})
    eol = [f"{c['name']} {c['version']}" for c in components if c.get("eol")]
    checks = [
        ("No default, empty or hard-coded passwords", "5.1", True,
         has("cred.empty_password", "cred.cracked_hash", "cred.hash", "cred.config_password", "key.authorized")),
        ("No private keys shared between devices", "5.4", True, has("key.private", "key.ssh_host", least="medium")),
        ("No telnet or other unprotected remote access", "5.6", True, has("svc.telnet", "svc.insecure_boot", least="high")),
        (WEB_CHECK, "5.13", True, has("web.cmd_injection", "web.cmd_injection_var")),
        ("No vulnerability known to be exploited (CISA KEV)", "5.3", True, kev),
        ("All components up to date", "5.3", False, eol),
        (TLS_CHECK, "5.5", False, has("svc.plain_http")),
        ("No open serial shell", "5.6", False, has("svc.serial_shell")),
        ("Network programs built with protections", "5.6", False, has("bin.no_hardening")),
    ]
    # passed is None when the image has nothing that this check can read. That is not the same as passed.
    out = [dict(name=n, etsi=e, blocking=b, passed=False if hit else None if n in untested else True, reasons=hit[:6]) for n, e, b, hit in checks]
    blocked = any(c["blocking"] and c["passed"] is False for c in out)
    verdict = "reject" if blocked else "conditional" if any(not c["passed"] for c in out) else "accept"
    return dict(verdict=verdict, checks=out)
