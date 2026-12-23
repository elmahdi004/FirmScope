#!/bin/bash
# Installs what FirmScope needs on Kali Linux and builds the web app.
set -e
cd "$(dirname "$0")/.."
need=""
for p in binwalk sasquatch squashfs-tools p7zip-full john openssl ghidra nodejs npm python3-fastapi uvicorn python3-yara python3-jinja2 \
         python3-cryptography python3-requests weasyprint python3-pyelftools python3-pytest python3-httpx checksec; do
  dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"
done
if [ -n "$need" ]; then
  echo "Installing:$need"
  sudo apt-get update && sudo apt-get install -y --no-install-recommends $need
fi
(cd frontend && npm install --no-fund --no-audit && npm run build)
[ -f data/cve_cache.db ] || echo "Optional: (cd backend && python3 -m firmscope.cli prefetch) downloads vulnerability data for offline use."
echo "Ready. Start with scripts/start.sh"
