<?php
/**
 * Виправлений модуль читання сторінок.
 * Усуває CWE-22 / CWE-98 через PathGuard (канонізація + білий список).
 */
require_once __DIR__ . '/../lib/path_guard.php';

define('SAFE_PAGES_DIR', __DIR__ . '/../../hackable/pages/');

/**
 * Повертає вміст дозволеної сторінки або безпечне повідомлення про помилку.
 */
function secure_include(string $page): string
{
    static $guard = null;
    if ($guard === null) {
        // Білий список робить обхід неможливим навіть за хибної канонізації.
        $guard = new PathGuard(SAFE_PAGES_DIR, ['file1.php', 'file2.php', 'file3.php', 'include.php']);
    }
    try {
        return $guard->read($page);
    } catch (Throwable $e) {
        // Деталі — лише в журнал, користувачеві — узагальнене повідомлення.
        error_log('file_inclusion blocked: ' . $e->getMessage());
        return 'ERROR: page is not available';
    }
}

if (php_sapi_name() !== 'cli' && !defined('BPZ_LIB') && isset($_GET['page'])) {
    echo htmlspecialchars(secure_include((string) $_GET['page']));
}
