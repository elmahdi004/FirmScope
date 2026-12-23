# FirmScope

**Find security problems in IoT firmware.** Upload a firmware image, watch the pipeline take it apart live, and get a report that says what is wrong and how to fix it.

![First page of a FirmScope report](docs/images/07-report.png)

FirmScope looks for hard-coded passwords, private keys, insecure services, risky web code and outdated software. It runs on one laptop and needs no device: nothing from the firmware is ever run.

- **[Start](#start)**: open the app in one minute
- **[Use](#use)**: scan a firmware and read the results
- **[How it works](#how-it-works)**: the 13 steps and their tools
- **[Project report](docs/REPORT.md)**: three firmwares compared, with a manual check in Ghidra ([PDF](docs/REPORT.pdf))

## What you get

- **Live pipeline.** Each step shows its progress, its log and what it found.
- **Findings you can act on.** Each one has a severity, the proof, the reason it matters and the fix. Each one is linked to CWE, the OWASP IoT Top 10 and ETSI EN 303 645.
- **Known vulnerabilities.** The software list is matched with NVD, with the chance of attacks (EPSS) and the CISA list of flaws used in real attacks.
- **Decompiled code.** Ghidra opens the most interesting program and marks dangerous calls.
- **A decision for buyers.** Nine checks give a verdict: reject, accept with conditions, or accept.
- **Your own review.** Mark a finding as confirmed or as a false alarm. The score and the report follow.
- **Reports in six formats.** PDF, web page, Markdown, JSON, SARIF and CycloneDX. Passwords can be hidden.
- **Comparison.** Put up to six firmwares side by side.
- **Command line.** Stop a build when a firmware is too risky.

## Start

FirmScope is made for Kali Linux.

```bash
cd ~/Desktop/ex-project/firmscope
scripts/start.sh
```

Open <http://localhost:8600>. Stop the app with Ctrl+C.

**On a new machine,** run this once before the first start. It installs the Kali packages with `sudo` and builds the web app.

```bash
scripts/install.sh
```

**From the Windows host of a virtual machine,** start the app with `scripts/start.sh --lan` and open the address that it prints. The app has no login, so use this only on a private network.

## Use

1. Drop a firmware file on the start page, or pick one under **Firmware on this machine**. That list shows the files in the folder that contains `firmscope`.
2. Fill in vendor, model and version if you know them. FirmScope uses them to find published vulnerabilities for the device.
3. Press **Start scan** and watch the steps. A scan of the example images takes between 30 seconds and 2 minutes. Click a step to see only its log.
4. Read the results, review the findings, and download the report.

![The pipeline of a finished scan](docs/images/02-pipeline.png)

| Page | What it shows |
|---|---|
| Overview | Score, number of findings, buyer checks, map of the image |
| Findings | Every finding with proof, reason and fix, and your review |
| Components | Software list with known vulnerabilities |
| Programs | Protection against exploits, and which program to look at first |
| Decompiled code | Dangerous calls found by Ghidra. You can decompile more programs. |
| Files | The unpacked file system |
| Pipeline | The steps with time, result and log |
| Report | Preview and downloads |

## How it works

A step starts as soon as the steps it needs are finished, so independent checks run at the same time.

```mermaid
flowchart LR
  A[Identify] --> B[Unpack] --> C[Inventory]
  C --> D[Credentials] & E[Keys] & F[Services] & G[Web code] & H[Patterns] & I[Components]
  F & G --> J[Binaries] --> K[Ghidra]
  I --> L[Vulnerabilities]
  D & E & H & K & L --> M[Report]
```

| Step | What it does | Tools |
|---|---|---|
| Identify | Hashes, entropy, vendor hints | Python |
| Unpack | File systems, kernels and archives, also inside each other | own code, sasquatch, binwalk |
| Inventory | Files, permissions and program headers | own ELF reader |
| Credentials | Accounts, password hashes, stored passwords | John the Ripper, libcrypt |
| Keys | Private keys, certificates, SSH host keys | OpenSSL, cryptography |
| Services | Which services start, and how | own code |
| Web code | Follows request data to system commands in PHP | own code |
| Patterns | Known bad patterns, notable files, addresses | YARA |
| Components | Software and versions | own signatures |
| Binaries | Protections, unsafe functions, ranking | own code |
| Vulnerabilities | Known flaws for each version | NVD, EPSS, CISA KEV |
| Ghidra | Decompiles the top program and checks dangerous calls | Ghidra, own script |
| Report | Score, verdict and all report formats | Jinja2, WeasyPrint |

The backend is written in Python with FastAPI and SQLite, and the web app with Vue 3.

**The score** goes from 0 to 100, and 100 is worst. Each open finding removes part of the remaining safety: 35% for critical, 14% for high, 5% for medium and 1% for low, and less when the finding is uncertain. The score ranks images. It is not the chance of an attack.

## Results on three firmwares

| Firmware | Score | Critical | High | Verdict | Main problem |
|---|---|---|---|---|---|
| Netgear WNAP320 2.1.1 | 100 | 10 | 16 | Reject | A web page runs commands from the request (CVE-2016-1555) |
| TP-Link TL-WR840N | 88 | 2 | 10 | Reject | The admin password is `1234` |
| Anyka IP camera | 71 | 0 | 8 | Reject | Fixed root password hash |

You can repeat the proof for the Netgear problem. It runs only the page's own PHP lines, with a harmless stand-in for the device program:

```bash
scripts/confirm-netgear.sh
```

## Command line

```bash
cd backend
python3 -m firmscope.cli scan firmware.bin --vendor Netgear --model WNAP320 --version 2.1.1 --out reports --fail-on high
```

The command ends with code 2 when a finding is at least as severe as `--fail-on`, so a build server can stop a release. Add `--no-ghidra` for a faster scan.

To scan without internet later, download the vulnerability data once:

```bash
python3 -m firmscope.cli prefetch
```

## Settings

Set these as environment variables before you start the app.

| Name | Meaning | Default |
|---|---|---|
| `PORT` | Port of the web app | 8600 |
| `FIRMSCOPE_DATA` | Folder for uploads, unpacked files and results | `data` |
| `FIRMSCOPE_SAMPLES` | Folder shown as "Firmware on this machine" | folder above `firmscope` |
| `FIRMSCOPE_MAX_UPLOAD_MB` | Largest upload | 512 |
| `FIRMSCOPE_MAX_EXTRACT_MB` | Largest unpacked size | 2048 |
| `FIRMSCOPE_GHIDRA_TIMEOUT` | Seconds for one Ghidra run | 420 |
| `NVD_API_KEY` | Faster vulnerability downloads | not set |

## Problems and answers

| Problem | Answer |
|---|---|
| "FirmScope is already running" | Open the address it shows. To stop the old copy: `pkill -f firmscope.api:app` |
| The page does not open | Check that the terminal with `scripts/start.sh` is still open. |
| "The web app is not built" | Run `scripts/install.sh`. |
| The PDF takes a while | A long report needs about 10 seconds the first time. After that it is saved. |
| Nothing was unpacked | The image may be encrypted. The Unpack log says what was found. |
| The disk is getting full | Delete old scans on the start page. |

## Folders

| Folder | Content |
|---|---|
| `backend/firmscope` | Pipeline, API, reports. `stages` has one file per step. |
| `backend/firmscope/data` | YARA rules, component signatures, default passwords |
| `ghidra_scripts` | Script that finds and explains dangerous calls |
| `frontend/src` | Web app |
| `docs` | Project report and pictures |
| `scripts` | Install, start, build the project report, repeat the Netgear proof |
| `tests` | Automated tests |
| `data` | Your uploads and results. Do not share this folder: it can hold passwords from the firmware. |

## Tests and project report

```bash
python3 -m pytest tests
```

59 tests check unpacking, password checks, version matching, PHP analysis, the reports and the security of the app.

The project report is written in `docs/REPORT.md`. Put your name in `docs/cover.json`, then build the PDF:

```bash
scripts/build-report.sh
```

## Safety and limits

- Nothing from an image is run. Files are only read.
- Unpacking is limited in size, number of files and depth, and files cannot be written outside the scan folder.
- The app answers only on this machine by default, and refuses requests from other websites.
- Only component names, the device model and CVE numbers are sent to NVD and EPSS. The firmware never leaves the machine.
- Vulnerabilities are matched by version number. A fix that the vendor made without a new version number is not visible.
- Compiled web interfaces are listed, but not followed from the request to the command.

Scan only firmware that you own or that is public. Test real devices only with permission.
