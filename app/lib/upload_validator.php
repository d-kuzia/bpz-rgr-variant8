<?php
/**
 * UploadValidator — безпечне приймання завантажених файлів.
 * Контрзахід до CWE-434 (Unrestricted Upload) та CWE-646 (Reliance on File Extension).
 *
 * Стратегія захисту (defense in depth):
 *   1) білий список РОЗШИРЕНЬ (не чорний список);
 *   2) перевірка РЕАЛЬНОГО вмісту через finfo/getimagesize, а не заголовка Content-Type;
 *   3) обмеження розміру;
 *   4) заборона складених розширень (shell.php.jpg) та прихованих крапок;
 *   5) генерація безпечного серверного імені (без контролю з боку клієнта);
 *   6) запис у каталог без права виконання скриптів.
 */
final class UploadValidator
{
    private const ALLOWED_EXT  = ['jpg', 'jpeg', 'png', 'gif'];
    private const ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/gif'];
    private int $maxBytes;

    public function __construct(int $maxBytes = 100000)
    {
        $this->maxBytes = $maxBytes;
    }

    /**
     * Перевіряє метадані завантаження та (за наявності) реальний вміст файлу.
     *
     * @param array $file запис із $_FILES (ключі name, type, size, tmp_name, error)
     * @return array{ok:bool, message:string, stored_name?:string}
     */
    public function validate(array $file): array
    {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            return ['ok' => false, 'message' => 'Upload error'];
        }

        // (3) розмір
        if (($file['size'] ?? PHP_INT_MAX) > $this->maxBytes || ($file['size'] ?? 0) <= 0) {
            return ['ok' => false, 'message' => 'File too large or empty'];
        }

        $name = (string) ($file['name'] ?? '');

        // (4) рівно одне розширення; відкидаємо складені імена та керівні символи
        if (substr_count($name, '.') !== 1 || preg_match('/[\x00-\x1f\/\\\\]/', $name)) {
            return ['ok' => false, 'message' => 'Suspicious file name'];
        }

        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));

        // (1) білий список розширень
        if (!in_array($ext, self::ALLOWED_EXT, true)) {
            return ['ok' => false, 'message' => 'Extension not allowed'];
        }

        // (2) реальний тип за вмістом, а не за заголовком клієнта
        $tmp = (string) ($file['tmp_name'] ?? '');
        if ($tmp !== '' && is_readable($tmp)) {
            $info = @getimagesize($tmp);               // повертає false для не-зображень
            if ($info === false || !in_array($info['mime'], self::ALLOWED_MIME, true)) {
                return ['ok' => false, 'message' => 'Content is not a valid image'];
            }
            if (function_exists('finfo_open')) {
                $finfo = finfo_open(FILEINFO_MIME_TYPE);
                $mime  = finfo_file($finfo, $tmp);
                finfo_close($finfo);
                if (!in_array($mime, self::ALLOWED_MIME, true)) {
                    return ['ok' => false, 'message' => 'MIME mismatch'];
                }
            }
        }

        // (5) безпечне серверне ім'я: клієнт не впливає на нього
        $stored = bin2hex(random_bytes(16)) . '.' . $ext;

        return ['ok' => true, 'message' => 'Accepted', 'stored_name' => $stored];
    }
}
