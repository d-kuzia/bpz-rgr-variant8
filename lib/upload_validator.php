<?php
/**
 * UploadValidator — безпечне приймання завантажених файлів для DVWA.
 * Контрзахід до CWE-434 (Unrestricted Upload) та CWE-646 (Reliance on File Extension).
 *
 * Стратегія захисту (defense in depth):
 *   1) білий список РОЗШИРЕНЬ (не чорний список);
 *   2) перевірка РЕАЛЬНОГО вмісту через getimagesize/finfo, а не заголовка Content-Type;
 *   3) ВІДПОВІДНІСТЬ розширення фактичному типу (блокує GIF/PHP-поліглот з ім'ям .jpg);
 *   4) обмеження розміру;
 *   5) заборона складених розширень (shell.php.jpg) та керівних символів;
 *   6) генерація безпечного серверного імені (клієнт не впливає на нього).
 */
final class UploadValidator
{
    private const ALLOWED_EXT  = ['jpg', 'jpeg', 'png', 'gif'];
    /** Фактичний тип (getimagesize) -> дозволені розширення */
    private const TYPE_EXT = [
        IMAGETYPE_JPEG => ['jpg', 'jpeg'],
        IMAGETYPE_PNG  => ['png'],
        IMAGETYPE_GIF  => ['gif'],
    ];
    private int $maxBytes;

    public function __construct(int $maxBytes = 100000)
    {
        $this->maxBytes = $maxBytes;
    }

    /**
     * @param array $file запис із $_FILES (name, type, size, tmp_name, error)
     * @return array{ok:bool, message:string, stored_name?:string}
     */
    public function validate(array $file): array
    {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            return ['ok' => false, 'message' => 'Upload error'];
        }
        // (4) розмір
        if (($file['size'] ?? PHP_INT_MAX) > $this->maxBytes || ($file['size'] ?? 0) <= 0) {
            return ['ok' => false, 'message' => 'File too large or empty'];
        }
        $name = (string) ($file['name'] ?? '');
        // (5) рівно одне розширення; без керівних символів і роздільників
        if (substr_count($name, '.') !== 1 || preg_match('/[\x00-\x1f\/\\\\]/', $name)) {
            return ['ok' => false, 'message' => 'Suspicious file name'];
        }
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        // (1) білий список розширень
        if (!in_array($ext, self::ALLOWED_EXT, true)) {
            return ['ok' => false, 'message' => 'Extension not allowed'];
        }
        // (2)+(3) реальний тип за вмістом і його відповідність розширенню
        $tmp = (string) ($file['tmp_name'] ?? '');
        if ($tmp !== '' && is_readable($tmp)) {
            $info = @getimagesize($tmp);                 // false для не-зображень
            if ($info === false) {
                return ['ok' => false, 'message' => 'Content is not a valid image'];
            }
            $type = $info[2] ?? 0;
            $allowedForType = self::TYPE_EXT[$type] ?? [];
            if (!in_array($ext, $allowedForType, true)) {
                // напр. GIF-вміст із розширенням .jpg (поліглот) — відхиляємо
                return ['ok' => false, 'message' => 'Extension does not match content'];
            }
        } else {
            return ['ok' => false, 'message' => 'Unreadable upload'];
        }
        // (6) безпечне серверне ім'я: клієнт не впливає на нього
        $stored = bin2hex(random_bytes(16)) . '.' . $ext;
        return ['ok' => true, 'message' => 'Accepted', 'stored_name' => $stored];
    }
}
