#!/usr/bin/env bash
# Розгортання цілі аудиту DVWA в ізольованому середовищі (лише 127.0.0.1).
# Відтворює середовище, у якому виконано аудит. Потрібні: git, php (mysqli,gd,curl), mariadb.
set -euo pipefail

DVWA_DIR="${DVWA_DIR:-/opt/dvwa/DVWA}"
DVWA_COMMIT="${DVWA_COMMIT:-5c41a21910ff71d9aabfa356193c2fb9af035661}"  # зафіксована версія
PORT="${PORT:-8000}"

# 1) Вихідний код цілі (зафіксований коміт для відтворюваності)
git clone https://github.com/digininja/DVWA "$DVWA_DIR"
git -C "$DVWA_DIR" checkout "$DVWA_COMMIT"

# 2) База даних (MariaDB)
mysql <<'SQL'
CREATE DATABASE IF NOT EXISTS dvwa;
CREATE USER IF NOT EXISTS 'dvwa'@'127.0.0.1' IDENTIFIED BY 'p@ssw0rd';
GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

# 3) Конфігурація DVWA
cp "$DVWA_DIR/config/config.inc.php.dist" "$DVWA_DIR/config/config.inc.php"
chown -R www-data:www-data "$DVWA_DIR/hackable/uploads" "$DVWA_DIR/config" "$DVWA_DIR/external" 2>/dev/null || true

# 4) Запуск від імені www-data лише на loopback; allow_url_include для повного діапазону FI
echo "Запуск DVWA на http://127.0.0.1:$PORT (користувач www-data)"
runuser -u www-data -- php -d allow_url_include=On -d allow_url_fopen=On \
  -S 127.0.0.1:"$PORT" -t "$DVWA_DIR" &

echo "Далі: відкрити /setup.php і натиснути «Create / Reset Database», увійти admin/password."
