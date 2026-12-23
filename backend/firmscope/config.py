"""Settings. Everything can be overridden with environment variables."""
import os
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get("FIRMSCOPE_DATA", PROJECT / "data"))
UPLOADS, SCANS = DATA / "uploads", DATA / "scans"
DB_PATH = DATA / "firmscope.db"
CVE_DB = DATA / "cve_cache.db"
FRONTEND = PROJECT / "frontend" / "dist"
RULES = Path(__file__).parent / "data"
GHIDRA_SCRIPTS = PROJECT / "ghidra_scripts"
# Folder offered in the app as "firmware already on this machine".
SAMPLES = Path(os.environ.get("FIRMSCOPE_SAMPLES", PROJECT.parent))

MAX_UPLOAD = int(os.environ.get("FIRMSCOPE_MAX_UPLOAD_MB", 512)) * 1024**2
# Unpacking limits: an uploaded image is untrusted and may be a decompression bomb.
MAX_EXTRACT_BYTES = int(os.environ.get("FIRMSCOPE_MAX_EXTRACT_MB", 2048)) * 1024**2
MAX_EXTRACT_FILES = 80_000
MAX_DEPTH = 6

STAGE_WORKERS = int(os.environ.get("FIRMSCOPE_STAGE_WORKERS", 4))
SCAN_WORKERS = int(os.environ.get("FIRMSCOPE_SCAN_WORKERS", 2))
GHIDRA_TIMEOUT = int(os.environ.get("FIRMSCOPE_GHIDRA_TIMEOUT", 420))
CVE_TTL_DAYS = 14
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")


def ensure_dirs():
    for d in (UPLOADS, SCANS):
        d.mkdir(parents=True, exist_ok=True)
