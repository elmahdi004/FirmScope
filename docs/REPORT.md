# IoT Firmware Security Analysis: an Automated Vulnerability-Discovery Pipeline

Ethical Hacking and Pentesting, course project. December 2026.

## 1. Summary

This project builds FirmScope, a pipeline that takes an IoT firmware image, unpacks it, inspects its files and programs, and writes a report with severity ratings. A web app shows each step while it runs.

Three images were tested: a Netgear access point, a TP-Link router and an Anyka IP camera. All three would be rejected for purchase.

<!-- chart: comparison -->

| | Netgear WNAP320 | TP-Link TL-WR840N | Anyka IP camera |
|---|---|---|---|
| Risk score (100 is worst) | 100 | 88 | 71 |
| Critical / high / medium / low | 10 / 16 / 14 / 3 | 2 / 10 / 15 / 4 | 0 / 8 / 10 / 5 |
| Worst problem | Commands can be run through a web page, without a login check in the page | Admin password `1234`, found by testing the hash | Fixed root password hash, and a program that can start telnet |

The pipeline found the Netgear web problem without help. It was then confirmed by hand and matches CVE-2016-1555, which is on the CISA list of vulnerabilities used in real attacks.

## 2. Goal and scope

The goal is to find common weaknesses automatically: hard-coded passwords, outdated libraries, insecure services and exposed keys. The analysis is static, which means that nothing from the images is run and no device is needed.

## 3. Design

![Pipeline view in the web app](images/02-pipeline.png)

The pipeline is a graph of 13 steps. A step starts as soon as the steps it needs are finished, so independent checks run at the same time.

| Step | What it does | Tools |
|---|---|---|
| Identify | Hashes, entropy, vendor hints | Python |
| Unpack | Finds and unpacks file systems, kernels and archives, also inside each other | own code, sasquatch, binwalk |
| Inventory | Lists files, permissions and program headers | own ELF reader |
| Credentials | Accounts, password hashes, stored passwords | libcrypt, John the Ripper |
| Keys | Private keys, certificates, SSH host keys | cryptography, OpenSSL |
| Services | Which services start, and how | own code |
| Web code | Follows request data to system commands in PHP | own code |
| Patterns | Known bad patterns, notable files, addresses | YARA |
| Components | Software and versions (SBOM) | own signatures |
| Binaries | Exploit protections, unsafe functions, ranking | own code |
| Vulnerabilities | Matches versions with known vulnerabilities | NVD, EPSS, CISA KEV |
| Ghidra | Decompiles the top program and checks dangerous calls | Ghidra 12.2, own script |
| Report | Score, procurement verdict, six export formats | Jinja2, WeasyPrint |

The backend is written in Python with FastAPI and SQLite. The web app is written with Vue 3. Progress reaches the browser through server-sent events.

### Steps that help each other

The steps share results. For example, the web code step noticed that a Netgear page passes request data to the program `wr_mfg_data`. The binaries step therefore ranked this small program first, and Ghidra decompiled it. Without this link, a larger but less relevant program would have been chosen.

### Severity and score

Each rule has a severity, a CWE number, an OWASP IoT Top 10 category and a section of ETSI EN 303 645. For outdated components, "critical" is used only when a flaw is on the CISA list or has a CVSS score of at least 9 and an EPSS value of at least 50%. Otherwise almost every old component would be critical and the rating would not help. Kernel entries are limited to "high", because most of them concern drivers that the device may not have.

The score starts at 0. Each finding removes part of the remaining safety: 35% for critical, 14% for high, 5% for medium, 1% for low, and less when the finding is uncertain. The score ranks images. It is not a probability of attack.

### Differences from the suggested tools

- **EMBA and FACT** were not used. They install many extra tools and need a lot of disk space, and the virtual machine had about 11 GB free. The pipeline covers the same kinds of checks with its own steps, but it was not compared with their results.
- **firmwalker:** the original repository was offline. Its idea, a list of file groups worth reading, was built into the Patterns step.

### The report

The report starts with one page that a manager can read alone: the verdict, the score and what to fix first. After that come charts, the procurement checks, every finding with its evidence and its fix, the component list and the decompiled code. It is one file without outside content. As a web page it can filter findings by severity, and as a PDF it has page numbers in its lists.

![First page of a scan report](images/07-report.png)

## 4. Images

| Image | Type | Size | SHA-256 (start) |
|---|---|---|---|
| Netgear WNAP320 2.1.1 | Vendor update file | 5.3 MB | `9524aa1fa74cdf03` |
| TP-Link TL-WR840N | Copy of the flash chip | 4.0 MB | `256c7c8e274bb302` |
| Anyka IP camera | Copy of the flash chip | 8.0 MB | `1d771c966bf6a6d9` |

The second TP-Link file in the folder is identical to the first, so it was scanned once. The TP-Link image also contains the saved settings of a used device. Those values may be personal, so they are not repeated here. Reports can be exported with passwords hidden.

<!-- chart: maps -->

## 5. Results

![Comparison of the three images](images/05-compare.png)

### Comparison

| Check | Netgear | TP-Link | Camera |
|---|---|---|---|
| Default, empty or hard-coded passwords | Failed | Failed | Failed |
| Private keys shared between devices | Failed | Passed | Passed |
| Telnet or other unprotected remote access | Failed | Passed | Failed |
| Command injection in web scripts | Failed | Not tested | Not tested |
| Vulnerability on the CISA KEV list | Failed | Failed | Failed |
| Components up to date | 0 of 13 | 0 of 7 | 1 of 5 |
| Admin interface protected by TLS | Condition | Condition | Not tested |
| Serial shell closed | Passed | Condition | Passed |
| Programs with NX / stack canary / PIE | 0 / 0 / 13% | 0 / 0 / 19% | 96 / 0 / 4% |
| Known CVEs, without the kernel | 573 | 108 | 39 |

"Not tested" means that the image has nothing this check can read. TP-Link and the camera have their web interface inside compiled programs, which needs a manual test.

<!-- chart: protections -->

### Netgear WNAP320

- `root` and `admin` have empty passwords in `/etc/shadow`, and the web admin password is `password`.
- SNMP can be read with the name `public` and changed with `private`.
- The image contains a private TLS key and two SSH host keys. Every device with this firmware would share them.
- PHP 5.2.3 is affected by CVE-2012-1823, which is on the CISA list.
- The admin pages are served on port 443 with TLS, but also on the normal port without it.

### TP-Link TL-WR840N

- The hash in `/etc/passwd.bak` belongs to the password `1234`.
- `/etc/inittab` opens a shell on the serial port without a login.
- The web server has no TLS support.
- `wscd` uses version 1.3.1 of the Portable UPnP SDK, which has flaws with high EPSS values, such as CVE-2012-5958.
- 18 published vulnerabilities name this model. The firmware version is unknown, so they must be checked by hand.

### Anyka IP camera

- `root` has a fixed MD5-crypt hash. The password was not found with the available word lists.
- The default settings contain the password `admin` and the Wi-Fi key `12345678`.
- The main program `recorder` contains the command `telnetd &`. An old start script in the backup folder also starts telnet, but the active script does not. The reason why `recorder` starts telnet was not traced.
- 96% of the programs have NX, but none has stack canaries.
- `libmbedtls` contains 15 private keys. They look like the public test keys of the library, so the pipeline rates them low.

## 6. Manual deep-dive: from a finding to a proof

The pipeline reported two related leads in the Netgear image. One was confirmed and one was rejected.

### Lead 1: the web page `boardDataWW.php`

Line 8 checks the input and line 11 uses it:

```php
if (... && ereg("[0-9a-fA-F]{12,12}", $_REQUEST['macAddress'], $regs) !== false) {
    exec("wr_mfg_data -m ".$_REQUEST['macAddress']." -c ".$_REQUEST['reginfo'], $dummy, $res);
```

The check asks whether the text *contains* 12 hexadecimal digits. It does not use `^` and `$`, so any text may follow them. The browser checks the format correctly, but an attacker does not need the browser.

The script `scripts/confirm-netgear.sh` runs only the page's own PHP lines, with a harmless replacement for `wr_mfg_data`:

| Value of `macAddress` | Result |
|---|---|
| `001122334455` | Normal call |
| `hello` | Refused by the check |
| `001122334455;id -un > proof;#` | Accepted, and the second command ran |

The page has no login check. The web server configuration loads no login module and sets no separate user, so commands would probably run as root. This was not tested on a real device.

**Result: confirmed.** NVD describes this page in CVE-2016-1555 (CVSS 9.8). WNAP320 is affected before version 3.5.5.0.

**Fix:** match the whole value, pass it with `escapeshellarg`, and require a login. This factory page should not be in a released image.

### Lead 2: `system()` in the program `wr_mfg_data`

![Decompiled function in the web app](images/04-code.png)

The pipeline ranked this program first and reported that `cal_cksum_n_wr` runs a command from a stack buffer. The function fills the buffer like this:

```c
sprintf(buffer, "/usr/bin/%s %s %d %d\n", "flash_erase", "/dev/mtd5", 0, 1);
system(buffer);
```

Ghidra first showed these texts only as addresses, `PTR___DT_MIPS_BASE_ADDRESS + 0x1c84`. The Ghidra script was extended to resolve this form, which is common in MIPS programs.

**Result: false alarm.** All values are constant, so an attacker cannot change the command. The finding is marked as a false positive in the app, with the reason, and no longer counts in the score.

This shows why both parts are needed. The pipeline reduces 1,217 files to a few leads, and a person decides which are real.

## 7. Quality checks

- 59 automated tests cover unpacking, password checks, version matching, PHP analysis, the reports and the security of the web app. All pass.
- The ELF reader was compared with `pyelftools` on 317 programs from the three images. There were no differences.
- A test found that "Hide passwords" still left one password in the JSON export. This was fixed, and the exports of all three images were checked again.

## 8. Use in secure development and procurement

**In development,** the command-line version can run on every build and stop a release that is too risky. Findings go to the code platform as SARIF. The SBOM is stored with each release, so when a new vulnerability is published, the team can see at once which products contain the component. For these three devices, that would have caught the empty passwords, shared keys and old libraries before release.

**In procurement,** the checks become a yes or no decision based on ETSI EN 303 645:

- **Reject** when there are default passwords, shared private keys, open remote access, command injection or a flaw on the CISA list.
- **Accept with conditions** for other gaps. The contract then names what must be fixed and by when.
- **Compare** two products, or two versions of one product, to see whether the supplier fixed the reported problems.

The buyer should also ask the supplier for an SBOM, a contact for security reports and the length of update support. An image scan cannot show those.

## 9. Limits

- **Static analysis** does not show how the device behaves when it runs, or which services the network can reach.
- **Version matching** can be wrong when a vendor fixes a flaw without changing the version, or removes the affected feature.
- **Compiled web interfaces** are not analysed like PHP pages. Their dangerous calls are listed, but not traced from the request.
- **Encrypted images** cannot be unpacked without the key.
- **Only three images** were tested, and two of them are copies of flash chips, not public downloads.

## 10. Possible next steps

- Scan Netgear version 3.5.5.0 or later and compare it with 2.1.1 to see what was fixed.
- Trace request data through compiled web servers, such as the TP-Link `httpd`.
- Run EMBA on a machine with more disk space and compare the findings.

## References

- OWASP Internet of Things Top 10, 2018
- ETSI EN 303 645, Cyber Security for Consumer Internet of Things: Baseline Requirements
- NIST National Vulnerability Database, nvd.nist.gov
- FIRST Exploit Prediction Scoring System (EPSS), first.org/epss
- CISA Known Exploited Vulnerabilities Catalog, cisa.gov
- Ghidra, binwalk, YARA and sasquatch project documentation
