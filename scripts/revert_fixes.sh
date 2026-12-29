#!/usr/bin/env bash
# Повертає дерево DVWA до вразливого стану (відновлює оригінальні source-файли з git DVWA).
# Використання: scripts/revert_fixes.sh /шлях/до/DVWA
set -euo pipefail
DVWA="${1:?Вкажіть шлях до каталогу DVWA}"
git -C "$DVWA" checkout -- vulnerabilities/fi/source vulnerabilities/upload/source
rm -rf "$DVWA/bpz_lib"
echo "Дерево DVWA повернуто до вихідного (вразливого) стану."
