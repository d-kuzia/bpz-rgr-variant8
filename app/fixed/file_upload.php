<?php
/**
 * Виправлений модуль завантаження файлів.
 * Усуває CWE-434 / CWE-646 через UploadValidator та безпечне серверне іменування.
 */
require_once __DIR__ . '/../lib/upload_validator.php';

define('SAFE_UPLOAD_DIR', __DIR__ . '/../../storage/uploads/'); // поза webroot, без виконання PHP

/**
 * @param array $file запис із $_FILES
 * @return array{ok:bool, message:string, path?:string}
 */
function secure_upload(array $file): array
{
    $validator = new UploadValidator(100000);
    $check = $validator->validate($file);
    if (!$check['ok']) {
        return ['ok' => false, 'message' => $check['message']];
    }

    if (!is_dir(SAFE_UPLOAD_DIR)) {
        @mkdir(SAFE_UPLOAD_DIR, 0750, true);
    }
    $target = SAFE_UPLOAD_DIR . $check['stored_name'];

    $moved = isset($file['tmp_name']) && is_uploaded_file($file['tmp_name'])
        ? move_uploaded_file($file['tmp_name'], $target)
        : @rename($file['tmp_name'], $target); // шлях для CLI-тестів

    if (!$moved) {
        return ['ok' => false, 'message' => 'Storage error'];
    }
    @chmod($target, 0640);
    return ['ok' => true, 'message' => 'Image stored', 'path' => $target];
}

if (php_sapi_name() !== 'cli' && !defined('BPZ_LIB') && isset($_POST['Upload'])) {
    $r = secure_upload($_FILES['uploaded']);
    echo '<pre>' . htmlspecialchars($r['message']) . '</pre>';
}
