"""The pipeline as a graph. Steps with their inputs ready run at the same time."""
from ..engine import Stage
from . import (binaries, components, credentials, cves, ghidra, intake, inventory, keys, patterns, report, services,
               unpack, webcode)

PIPELINE = [
    Stage("intake", "Identify", "Hashes, file type and entropy", intake.run, critical=True),
    Stage("unpack", "Unpack", "Find and extract file systems", unpack.run, ("intake",), critical=True),
    Stage("inventory", "Inventory", "List files and read program headers", inventory.run, ("unpack",), critical=True),
    Stage("credentials", "Credentials", "Accounts, password hashes, default passwords", credentials.run, ("inventory",)),
    Stage("keys", "Keys", "Private keys and certificates", keys.run, ("inventory",)),
    Stage("services", "Services", "Boot scripts and network services", services.run, ("inventory",)),
    Stage("webcode", "Web code", "Command injection in web pages", webcode.run, ("inventory",)),
    Stage("patterns", "Patterns", "YARA rules, notable files, addresses", patterns.run, ("inventory",)),
    Stage("components", "Components", "Software and versions (SBOM)", components.run, ("inventory",)),
    Stage("binaries", "Binaries", "Exploit protections and unsafe functions", binaries.run, ("services", "webcode")),
    Stage("cves", "Vulnerabilities", "NVD, EPSS and CISA KEV lookup", cves.run, ("components",),
          enabled=lambda o: o.get("cves", True)),
    Stage("ghidra", "Ghidra", "Decompile the riskiest program", ghidra.run, ("binaries",),
          enabled=lambda o: o.get("ghidra", True)),
    Stage("report", "Report", "Score, verdict and exports", report.run,
          ("credentials", "keys", "services", "webcode", "patterns", "binaries", "cves", "components", "ghidra")),
]
