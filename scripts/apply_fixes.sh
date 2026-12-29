#!/usr/bin/env bash
# Встановлює виправлення у дерево DVWA (замінює вразливі source-файли й ставить бібліотеку).
# Використання: scripts/apply_fixes.sh /шлях/до/DVWA
set -euo pipefail
DVWA="${1:?Вкажіть шлях до каталогу DVWA}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

cp -r "$REPO/lib" "$DVWA/bpz_lib"
for lvl in low medium high; do
  cp "$REPO/fixes/fi_fixed.php"     "$DVWA/vulnerabilities/fi/source/$lvl.php"
  cp "$REPO/fixes/upload_fixed.php" "$DVWA/vulnerabilities/upload/source/$lvl.php"
done
echo "Виправлення застосовано до $DVWA (fi + upload, рівні low/medium/high; бібліотека -> bpz_lib/)."
