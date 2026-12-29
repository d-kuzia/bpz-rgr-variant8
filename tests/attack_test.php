<?php
/**
 * Регресійні тести: реальні HTTP-атаки проти запущеного DVWA.
 * Кожен тест стверджує БЕЗПЕЧНУ поведінку (атаку заблоковано).
 * Тому на НЕвиправленому DVWA тести ПАДАЮТЬ (атаки проходять),
 * а на виправленому — ПРОХОДЯТЬ.
 *
 * Запуск: php tests/attack_test.php            (ціль http://127.0.0.1:8000)
 *         BASE=http://127.0.0.1:8000 php tests/attack_test.php
 */
$BASE = getenv('BASE') ?: 'http://127.0.0.1:8000';
$USER = getenv('DVWA_USER') ?: 'admin';
$PASS = getenv('DVWA_PASS') ?: 'password';

$jar = tempnam(sys_get_temp_dir(), 'dvwa');
$pass = 0; $fail = 0;

function http(string $url, array $opts = []): array {
    global $jar;
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_COOKIEJAR => $jar,
        CURLOPT_COOKIEFILE => $jar,
        CURLOPT_FOLLOWLOCATION => false,
    ]);
    if (isset($opts['post'])) { curl_setopt($ch, CURLOPT_POSTFIELDS, $opts['post']); }
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return ['code' => $code, 'body' => (string)$body];
}
function token(string $html): string {
    return preg_match("/user_token'\s+value='([0-9a-f]+)'/", $html, $m) ? $m[1] : '';
}
/** Встановлює рівень безпеки DVWA штатно — через сторінку security.php. */
function set_security(string $sec): void {
    global $BASE;
    static $cur = '';
    if ($cur === $sec) return;
    $t = token(http("$BASE/security.php")['body']);
    http("$BASE/security.php", ['post' => "security={$sec}&seclev_submit=Submit&user_token={$t}"]);
    $cur = $sec;
}
/** Виконує запит до FI/upload на заданому рівні безпеки. */
function at(string $path, string $sec, array $post = null): array {
    global $BASE;
    set_security($sec);
    $o = [];
    if ($post !== null) $o['post'] = $post;
    return http($BASE . $path, $o);
}
function ok(string $name, bool $cond, string $why = '') {
    global $pass, $fail;
    if ($cond) { $pass++; echo "ok   - $name\n"; }
    else { $fail++; echo "FAIL - $name" . ($why ? ": $why" : '') . "\n"; }
}

// --- вхід ---
$login = http("$BASE/login.php");
$t = token($login['body']);
http("$BASE/login.php", ['post' => "username=$USER&password=$PASS&Login=Login&user_token=$t"]);

// ---- File Inclusion: атака має бути ЗАБЛОКОВАНА ----
ok('FI low: /etc/passwd заблоковано',
   strpos(at('/vulnerabilities/fi/?page=/etc/passwd', 'low')['body'], 'root:x:0:0:') === false);
ok('FI low: traversal заблоковано',
   strpos(at('/vulnerabilities/fi/?page=../../../../../../etc/passwd', 'low')['body'], 'root:x:0:0:') === false);
ok('FI low: php://filter заблоковано',
   strpos(at('/vulnerabilities/fi/?page=php://filter/convert.base64-encode/resource=' . dirname(__DIR__) . '/fixes/fi_fixed.php', 'low')['body'], 'PD9') === false);
ok('FI medium: ....// заблоковано',
   strpos(at('/vulnerabilities/fi/?page=....//....//....//....//....//etc/passwd', 'medium')['body'], 'root:x:0:0:') === false);
ok('FI high: file:// заблоковано',
   strpos(at('/vulnerabilities/fi/?page=file:///etc/passwd', 'high')['body'], 'root:x:0:0:') === false);
ok('FI: легітимну сторінку include.php дозволено (функціональність збережено)',
   at('/vulnerabilities/fi/?page=include.php', 'low')['code'] === 200);

// ---- File Upload: завантаження шкідливого має бути ВІДХИЛЕНО ----
$shell = tempnam(sys_get_temp_dir(), 'sh') . '.php';
file_put_contents($shell, "<?php echo 'shell:'; system(\$_GET['cmd']); ?>");
// GIF-поліглот із розширенням .jpg для high
$poly = tempnam(sys_get_temp_dir(), 'pg') . '.jpg';
file_put_contents($poly, "GIF89a<?php echo 'shell:'; system(\$_GET['cmd']); ?>");
// справжній PNG для позитивного тесту
$png = tempnam(sys_get_temp_dir(), 'ok') . '.png';
file_put_contents($png, base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=='));

function upload(string $file, string $sec, string $ctype): array {
    $post = ['uploaded' => new CURLFile($file, $ctype, basename($file)), 'Upload' => 'Upload'];
    return at('/vulnerabilities/upload/', $sec, $post);
}
$r = upload($shell, 'low', 'application/x-php');
ok('Upload low: shell.php відхилено', strpos($r['body'], 'succesfully uploaded') === false);
$r = upload($shell, 'medium', 'image/jpeg');
ok('Upload medium: shell.php з image/jpeg відхилено', strpos($r['body'], 'succesfully uploaded') === false);
$r = upload($poly, 'high', 'image/jpeg');
ok('Upload high: GIF/PHP-поліглот .jpg відхилено', strpos($r['body'], 'succesfully uploaded') === false);
$r = upload($png, 'low', 'image/png');
ok('Upload: справжній PNG прийнято (функціональність збережено)', strpos($r['body'], 'Image stored') !== false);

@unlink($shell); @unlink($poly); @unlink($png); @unlink($jar);
echo "\n1.." . ($pass + $fail) . "\n# passed $pass, failed $fail\n";
exit($fail === 0 ? 0 : 1);
