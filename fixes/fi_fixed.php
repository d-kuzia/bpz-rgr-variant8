<?php
/**
 * Виправлений модуль File Inclusion для DVWA.
 * Встановлюється замість vulnerabilities/fi/source/{low,medium,high}.php.
 * Усуває CWE-22 (Path Traversal) та CWE-98 (File Inclusion) через PathGuard
 * (канонізація realpath + білий список дозволених сторінок + заборона обгорток).
 *
 * Виконується перед include($file) у vulnerabilities/fi/index.php:
 * у разі недозволеного введення обробник завершує роботу до include().
 */
require_once DVWA_WEB_PAGE_TO_ROOT . 'bpz_lib/path_guard.php';

$file = $_GET[ 'page' ];

// Базовий каталог — vulnerabilities/fi/ (де лежать легітимні сторінки).
$pagesDir  = realpath( __DIR__ . '/..' );
$allowlist = [ 'include.php', 'file1.php', 'file2.php', 'file3.php' ];

try {
    $guard = new PathGuard( $pagesDir, $allowlist );
    $guard->resolve( $file );          // кидає виняток на обгортку/обхід/поза списком
    $file = basename( $file );          // лишаємо лише дозволене ім'я для include()
} catch ( Throwable $e ) {
    // Деталі — у журнал, користувачу — узагальнене повідомлення (як у DVWA).
    error_log( 'FI blocked: ' . $e->getMessage() );
    echo "ERROR: File not found!";
    exit;
}
?>
