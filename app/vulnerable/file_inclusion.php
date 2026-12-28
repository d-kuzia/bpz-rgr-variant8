<?php
/**
 * Вразливий модуль підключення/читання файлів (відтворює рівні low/medium/high DVWA).
 * Призначення: НАВЧАЛЬНИЙ стенд. Запускати лише в ізольованому середовищі.
 *
 * CWE-22:  Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
 * CWE-98:  Improper Control of Filename for Include/Require (PHP Remote/Local File Inclusion)
 */

define('PAGES_DIR', __DIR__ . '/../../hackable/pages/');

/**
 * Рівень LOW: параметр page використовується без жодної перевірки.
 * Дозволяє ../../../../etc/passwd, php://filter, http:// (RFI за allow_url_include).
 */
function vuln_include_low(string $page): string
{
    $path = PAGES_DIR . $page;
    // Небезпечно: конкатенація контрольованого користувачем шляху.
    if (!@is_file($path) && !preg_match('#^(php|https?|data|file)://#', $page)) {
        // у стенді повертаємо вміст замість include, щоб тест був детермінованим
        $path = $page;
    }
    $content = @file_get_contents($path);
    return $content === false ? "ERROR: cannot open {$page}" : $content;
}

/**
 * Рівень MEDIUM: наївна чорна фільтрація підрядків.
 * Обходиться вкладеними послідовностями (....//) та абсолютними шляхами.
 */
function vuln_include_medium(string $page): string
{
    $page = str_replace(['http://', 'https://'], '', $page);
    $page = str_replace(['../', '..\\'], '', $page);
    $path = PAGES_DIR . $page;
    $content = @file_get_contents($path);
    return $content === false ? "ERROR: cannot open {$page}" : $content;
}

// Точка входу HTTP (для стенда).
if (php_sapi_name() !== 'cli' && isset($_GET['page'])) {
    $level = $_GET['level'] ?? 'low';
    echo $level === 'medium'
        ? htmlspecialchars(vuln_include_medium($_GET['page']))
        : htmlspecialchars(vuln_include_low($_GET['page']));
}
