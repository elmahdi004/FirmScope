#!/bin/bash
# Starts FirmScope. By default only this machine can open it.
#   scripts/start.sh             http://localhost:8600
#   scripts/start.sh --lan       also reachable from the VMware host
set -e
cd "$(dirname "$0")/.."
host=127.0.0.1
if [ "$1" = "--lan" ]; then
  host=0.0.0.0
  export FIRMSCOPE_HOSTS="$(hostname -I | xargs | tr ' ' ',')${FIRMSCOPE_HOSTS:+,$FIRMSCOPE_HOSTS}"
  echo "Open http://$(hostname -I | awk '{print $1}'):${PORT:-8600} on the host. There is no login: use this only on a private network."
fi
[ -f frontend/dist/index.html ] || { echo "The web app is not built. Run scripts/install.sh first."; exit 1; }
if curl -s -m 3 "http://127.0.0.1:${PORT:-8600}/" | grep -q "<title>FirmScope"; then
  echo "FirmScope is already running: http://localhost:${PORT:-8600}"
  echo "To stop that copy: pkill -f firmscope.api:app"
  exit 0
fi
echo "FirmScope: http://localhost:${PORT:-8600}  (stop with Ctrl+C)"
cd backend && exec python3 -m uvicorn firmscope.api:app --host "$host" --port "${PORT:-8600}" --no-access-log --timeout-graceful-shutdown 3
