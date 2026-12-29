<?php
/**
 * PathGuard — безпечне розв'язання шляхів у межах дозволеного базового каталогу.
 * Контрзахід до CWE-22 (Path Traversal) та CWE-98 (File Inclusion).
 *
 * Стратегія захисту (defense in depth):
 *   1) канонізація базового каталогу через realpath();
 *   2) заборона схем-обгорток (php://, http://, data:// тощо) та NUL-байта;
 *   3) канонізація цільового шляху й перевірка, що він лежить СТРОГО всередині бази;
 *   4) опційний білий список дозволених імен (allowlist).
 */
final class PathGuard
{
    private string $baseReal;
    /** @var string[]|null */
    private ?array $allowlist;

    /**
     * @param string        $baseDir   базовий каталог, за межі якого вихід заборонено
     * @param string[]|null $allowlist якщо задано — дозволені лише ці імена файлів
     */
    public function __construct(string $baseDir, ?array $allowlist = null)
    {
        $real = realpath($baseDir);
        if ($real === false || !is_dir($real)) {
            throw new InvalidArgumentException('Base directory does not exist: ' . $baseDir);
        }
        $this->baseReal  = rtrim($real, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        $this->allowlist = $allowlist;
    }

    /**
     * Повертає канонічний абсолютний шлях усередині бази або кидає виняток.
     *
     * @throws RuntimeException якщо запит виходить за межі бази чи є небезпечним
     */
    public function resolve(string $userInput): string
    {
        // (2) відсікаємо NUL-байт та схеми-обгортки до будь-яких файлових операцій
        if (strpos($userInput, "\0") !== false) {
            throw new RuntimeException('Null byte in path');
        }
        if (preg_match('#^[a-zA-Z][a-zA-Z0-9+.\-]*://#', $userInput) || str_starts_with($userInput, 'php:')) {
            throw new RuntimeException('Stream wrapper is not allowed');
        }

        // Беремо лише ім'я файлу: будь-які сегменти каталогів відкидаються.
        $name = basename($userInput);

        // (4) білий список, якщо він заданий
        if ($this->allowlist !== null && !in_array($name, $this->allowlist, true)) {
            throw new RuntimeException('File is not in the allowlist: ' . $name);
        }

        $candidate = $this->baseReal . $name;
        $real = realpath($candidate);

        // (3) файл має існувати й лежати строго всередині бази
        if ($real === false) {
            throw new RuntimeException('File not found');
        }
        if (!str_starts_with($real . '', $this->baseReal)) {
            throw new RuntimeException('Path escapes the base directory');
        }
        return $real;
    }

    /** Безпечне читання вмісту файлу в межах бази. */
    public function read(string $userInput): string
    {
        $path = $this->resolve($userInput);
        $data = file_get_contents($path);
        if ($data === false) {
            throw new RuntimeException('Cannot read file');
        }
        return $data;
    }
}
