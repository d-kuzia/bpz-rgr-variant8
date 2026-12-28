<?php
/**
 * Єдина точка запуску регресійного набору.
 * Повертає код 0, якщо всі тести пройшли (придатно для CI).
 */
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/PathTraversalTest.php';
require __DIR__ . '/FileUploadTest.php';
exit(finish());
