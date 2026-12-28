<?php
/**
 * Регресійні тести обходу каталогів (CWE-22) та підключення файлів (CWE-98).
 * Група A — демонструє експлуатованість вразливого коду (до виправлення).
 * Група B — закріплює виправлення: атака має блокуватися (після виправлення).
 */
require_once __DIR__ . '/../app/vulnerable/file_inclusion.php';
require_once __DIR__ . '/../app/fixed/file_inclusion.php';

$ROOT   = dirname(__DIR__);
$SECRET = 'SECRET_FLAG';  // pragma: allowlist secret — синтетичні дані тесту

// Самостійне створення СИНТЕТИЧНИХ тестових фікстур (не комітяться у VCS).
if (!is_file($ROOT . '/secret.txt')) {
    file_put_contents($ROOT . '/secret.txt', "SECRET_FLAG=bpz-rgr-v8-traversal-marker\nDB_PASSWORD=synthetic-not-real\n");  // pragma: allowlist secret — синтетичні дані тесту
}
foreach (['file1', 'file2', 'file3'] as $f) {
    $p = $ROOT . "/hackable/pages/{$f}.php";
    if (!is_file($p)) {
        file_put_contents($p, "<?php echo \"This is {$f} (legit page).\"; ?>\n");
    }
}

// ---- Група A: вразливий код експлуатується -------------------------------
test('A1 vuln_low читає файл поза каталогом (../../secret.txt)', function () use ($SECRET) {
    $out = vuln_include_low('../../secret.txt');
    assert_true(str_contains($out, $SECRET), 'traversal mав повернути секрет');
});

test('A2 vuln_low читає абсолютний системний шлях (/etc/hostname)', function () {
    $out = vuln_include_low('/etc/hostname');
    assert_true($out !== '' && !str_starts_with($out, 'ERROR'), 'абсолютний шлях мав прочитатися');
});

test('A3 vuln_medium обходить чорний фільтр (....//....//)', function () use ($SECRET) {
    $out = vuln_include_medium('....//....//secret.txt');
    assert_true(str_contains($out, $SECRET), 'вкладена послідовність мала обійти фільтр');
});

// ---- Група B: виправлений код блокує атаку (регресія) ---------------------
test('B1 fixed блокує ../../secret.txt', function () {
    assert_true(secure_include('../../secret.txt') === 'ERROR: page is not available');
});

test('B2 fixed блокує ....//....//secret.txt', function () {
    assert_true(secure_include('....//....//secret.txt') === 'ERROR: page is not available');
});

test('B3 fixed блокує абсолютний шлях /etc/passwd', function () {
    assert_true(secure_include('/etc/passwd') === 'ERROR: page is not available');
});

test('B4 fixed блокує обгортку php://filter', function () {
    assert_true(secure_include('php://filter/convert.base64-encode/resource=file1.php') === 'ERROR: page is not available');
});

test('B5 fixed блокує NUL-байт', function () {
    assert_true(secure_include("file1.php\0.png") === 'ERROR: page is not available');
});

test('B6 fixed пропускає легітимну сторінку зі списку дозволених', function () {
    assert_true(str_contains(secure_include('file1.php'), 'file1'));
});
