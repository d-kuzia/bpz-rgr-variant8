<?php
/**
 * Вразливий модуль завантаження файлів (відтворює рівні low/medium DVWA).
 * Призначення: НАВЧАЛЬНИЙ стенд. Запускати лише в ізольованому середовищі.
 *
 * CWE-434: Unrestricted Upload of File with Dangerous Type
 * CWE-646: Reliance on File Name or Extension of Externally-Supplied File
 */

// Корінь каталогу, доступного з вебсервера (у реальному DVWA — DVWA_WEB_PAGE_TO_ROOT).
define('UPLOAD_DIR', __DIR__ . '/../../hackable/uploads/');

/**
 * Рівень LOW: жодної перевірки типу, розміру чи імені.
 * Ім'я файлу береться як є (лише basename), файл потрапляє у webroot.
 */
function vuln_upload_low(array $file): array
{
    $target_path = UPLOAD_DIR . basename($file['name']);

    if (!@move_uploaded_file($file['tmp_name'], $target_path)) {
        return ['ok' => false, 'message' => 'Your image was not uploaded.'];
    }
    return ['ok' => true, 'message' => "{$target_path} succesfully uploaded!", 'path' => $target_path];
}

/**
 * Рівень MEDIUM: перевірка покладається на заголовок Content-Type та розмір.
 * $_FILES['...']['type'] повністю контролюється клієнтом, тому перевірка обходиться.
 */
function vuln_upload_medium(array $file): array
{
    $uploaded_name = $file['name'];
    $uploaded_type = $file['type'];   // контролюється зловмисником
    $uploaded_size = $file['size'];

    if (($uploaded_type === 'image/jpeg' || $uploaded_type === 'image/png') && ($uploaded_size < 100000)) {
        $target_path = UPLOAD_DIR . basename($uploaded_name);
        if (!@move_uploaded_file($file['tmp_name'], $target_path)) {
            return ['ok' => false, 'message' => 'Your image was not uploaded.'];
        }
        return ['ok' => true, 'message' => "{$target_path} succesfully uploaded!", 'path' => $target_path];
    }
    return ['ok' => false, 'message' => 'Your image was not uploaded. We can only accept JPEG or PNG images.'];
}

/**
 * Детерміновані функції рішення (для регресійних тестів у CLI).
 * Відтворюють ЛОГІКУ прийому файлу без фактичного move_uploaded_file().
 */
function vuln_low_accepts(array $file): bool
{
    // Рівень LOW не має жодної перевірки — приймається будь-що.
    return true;
}

function vuln_medium_accepts(array $file): bool
{
    // Рішення залежить лише від контрольованого клієнтом заголовка та розміру.
    $type = $file['type'] ?? '';
    $size = $file['size'] ?? PHP_INT_MAX;
    return ($type === 'image/jpeg' || $type === 'image/png') && $size < 100000;
}

// Точка входу HTTP (для стенда). У звіті тестуються функції вище.
if (php_sapi_name() !== 'cli' && isset($_POST['Upload'])) {
    $level = $_GET['level'] ?? 'low';
    $result = $level === 'medium' ? vuln_upload_medium($_FILES['uploaded']) : vuln_upload_low($_FILES['uploaded']);
    echo '<pre>' . htmlspecialchars($result['message']) . '</pre>';
}
