# РГР «Безпека програмного забезпечення» — варіант 8

**Ціль аудиту:** DVWA (Damn Vulnerable Web Application), PHP
**Профіль:** завантаження файлів і обхід каталогів (CWE-22, CWE-98, CWE-434, CWE-646)

Аудит виконано над **реальним DVWA**, розгорнутим в ізольованому середовищі (лише
`127.0.0.1`, процес від `www-data`). Репозиторій містить виправлення коду DVWA,
регресійні тести (реальні HTTP-атаки), конфігурації інструментів, звіти перевірок,
скрипти розгортання та сирі журнали атак. Код самого DVWA **не** входить у репозиторій —
його підтягує скрипт розгортання на зафіксованому коміті `5c41a219`.

## Структура

```
├── scripts/
│   ├── deploy_dvwa.sh      # розгортання DVWA (clone@pinned, MariaDB, www-data, 127.0.0.1)
│   ├── apply_fixes.sh      # встановлення виправлень у дерево DVWA
│   └── revert_fixes.sh     # повернення DVWA до вразливого стану
├── lib/
│   ├── path_guard.php      # контрзахід CWE-22/98 (канонізація + білий список)
│   └── upload_validator.php# контрзахід CWE-434/646 (вміст + ext↔тип + випадкове ім'я)
├── fixes/
│   ├── fi_fixed.php        # заміна vulnerabilities/fi/source/*.php
│   └── upload_fixed.php    # заміна vulnerabilities/upload/source/*.php
├── tests/attack_test.php   # регресія: реальні HTTP-атаки проти DVWA
├── tools/{sast,sca,secrets}/ # конфігурації та звіти (semgrep, detect-secrets)
├── evidence/               # сирі запити/відповіді атак (до і після)
└── docs/                   # звіт (PDF)
```

## Відтворення

```bash
# 1. Розгорнути ціль
sudo DVWA_DIR=/opt/dvwa/DVWA bash scripts/deploy_dvwa.sh
#    відкрити http://127.0.0.1:8000/setup.php -> Create/Reset Database; увійти admin/password

# 2. Регресія проти НЕвиправленого DVWA (атаки проходять -> тести падають)
BASE=http://127.0.0.1:8000 php tests/attack_test.php

# 3. Застосувати виправлення і повторити (усі тести проходять)
bash scripts/apply_fixes.sh /opt/dvwa/DVWA
BASE=http://127.0.0.1:8000 php tests/attack_test.php

# 4. Статичний аналіз (власні + стандартні правила)
semgrep --config tools/sast/php-security.yml /opt/dvwa/DVWA/vulnerabilities/{fi,upload}
```

## Результат «до/після»

| Перевірка | До | Після |
|-----------|----|-------|
| Регресійні HTTP-тести | атаки успішні | 9/9 заблоковано, функція збережена |
| SAST (власні + спільнота) | 8 знахідок (6 істинних) | 0 |

Докладно — у звіті в каталозі `docs/`.
