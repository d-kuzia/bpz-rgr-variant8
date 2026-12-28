<?php
/**
 * Регресійні тести завантаження файлів (CWE-434, CWE-646).
 * Група A — демонструє прийом небезпечних файлів вразливим кодом.
 * Група B — закріплює виправлення: небезпечні файли відхиляються.
 */
require_once __DIR__ . '/../app/vulnerable/file_upload.php';
require_once __DIR__ . '/../app/lib/upload_validator.php';

// 1x1 PNG (справжній вміст зображення) для позитивного сценарію
$PNG = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');

function make_tmp(string $bytes): string
{
    $p = tempnam(sys_get_temp_dir(), 'upl');
    file_put_contents($p, $bytes);
    return $p;
}

// ---- Група A: вразливий код приймає небезпечне -----------------------------
test('A4 vuln_low приймає shell.php', function () {
    assert_true(vuln_low_accepts(['name' => 'shell.php', 'type' => 'application/x-php', 'size' => 120]));
});

test('A5 vuln_medium приймає shell.php з підробленим Content-Type', function () {
    // Зловмисник надсилає PHP-код, але заявляє image/jpeg у заголовку.
    assert_true(vuln_medium_accepts(['name' => 'shell.php', 'type' => 'image/jpeg', 'size' => 500]));
});

// ---- Група B: виправлений валідатор відхиляє атаки -------------------------
$v = new UploadValidator(100000);

test('B7 fixed відхиляє shell.php (розширення поза списком)', function () use ($v) {
    assert_false($v->validate(['name' => 'shell.php', 'type' => 'image/jpeg', 'size' => 500, 'tmp_name' => '', 'error' => 0])['ok']);
});

test('B8 fixed відхиляє подвійне розширення shell.php.jpg', function () use ($v) {
    assert_false($v->validate(['name' => 'shell.php.jpg', 'type' => 'image/jpeg', 'size' => 500, 'tmp_name' => '', 'error' => 0])['ok']);
});

test('B9 fixed відхиляє .jpg із PHP-вмістом (підробка Content-Type)', function () use ($v) {
    $tmp = make_tmp("<?php system(\$_GET['c']); ?>");
    $r = $v->validate(['name' => 'evil.jpg', 'type' => 'image/jpeg', 'size' => 30, 'tmp_name' => $tmp, 'error' => 0]);
    @unlink($tmp);
    assert_false($r['ok'], 'вміст не є зображенням — має бути відхилено');
});

test('B10 fixed відхиляє завеликий файл', function () use ($v) {
    assert_false($v->validate(['name' => 'big.png', 'type' => 'image/png', 'size' => 999999, 'tmp_name' => '', 'error' => 0])['ok']);
});

test('B11 fixed приймає справжній PNG і дає безпечне серверне ім\'я', function () use ($v, $PNG) {
    $tmp = make_tmp($PNG);
    $r = $v->validate(['name' => 'avatar.png', 'type' => 'image/png', 'size' => strlen($PNG), 'tmp_name' => $tmp, 'error' => 0]);
    @unlink($tmp);
    assert_true($r['ok'], 'справжній PNG має прийматися');
    assert_true((bool) preg_match('/^[0-9a-f]{32}\.png$/', $r['stored_name']), 'серверне ім\'я має бути випадковим');
});
