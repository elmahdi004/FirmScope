#!/bin/bash
# Confirms the finding "exec() runs request data" in the Netgear WNAP320 page boardDataWW.php.
# Nothing from the device's programs is run and no device is contacted: only the page's own PHP lines
# are used, in a temporary folder, with a harmless stand-in for the program wr_mfg_data.
#   scripts/confirm-netgear.sh [extracted root file system]
set -e
cd "$(dirname "$0")/.."
root="${1:-$(dirname "$(find data/scans -path '*/home/www/boardDataWW.php' | head -1)")/../..}"
page="$root/home/www/boardDataWW.php"
[ -f "$page" ] || { echo "Scan the Netgear firmware first, or give the path of its root file system."; exit 1; }
command -v php >/dev/null || { echo "This check needs PHP (sudo apt install php-cli)."; exit 1; }
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/bin"
printf '#!/bin/sh\necho "wr_mfg_data was called with: $*" >> "%s/calls"\n' "$t" > "$t/bin/wr_mfg_data"
chmod +x "$t/bin/wr_mfg_data"
{ echo '<?php
// Stand-ins for functions of the device. ereg() was removed in PHP 7: preg_match does the same for this pattern.
function conf_get($k) { return "x WNAP320"; }
function conf_set_buffer($t) {}
function conf_save() {}
function ereg($p, $s, &$r = null) { return preg_match("/$p/", $s, $r) ? strlen($r[0]) : false; }
$_REQUEST = ["writeData" => "Submit", "reginfo" => "0", "antenna" => "", "macAddress" => $argv[1]];
?>'; sed -n '1,/^?>/p' "$page" | tr -d '\r'; } > "$t/page.php"
try() {
  rm -f "$t/calls" "$t/proof"
  echo "macAddress = $1"
  (cd "$t" && PATH="$t/bin:$PATH" php -d display_errors=0 page.php "$1" >/dev/null) || true
  sed 's/^/   /' "$t/calls" 2>/dev/null || echo "   the page refused the value"
  if [ -f "$t/proof" ]; then echo "   INJECTED: a second command ran and wrote: $(cat "$t/proof")"; else echo "   no second command ran"; fi
}
echo "Line 11 of the page: $(sed -n 11p "$page" | xargs -0 | sed 's/^\s*//')"
echo
try "001122334455"
try "hello"
try "001122334455;id -un > proof;#"
