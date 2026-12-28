<?php
/**
 * Мінімальний каркас тестування без зовнішніх залежностей.
 * Запуск: php tests/run.php
 */
$GLOBALS['__tests'] = ['pass' => 0, 'fail' => 0, 'cases' => []];

function test(string $name, callable $fn): void
{
    try {
        $fn();
        $GLOBALS['__tests']['pass']++;
        $GLOBALS['__tests']['cases'][] = "ok   - {$name}";
        echo "ok   - {$name}\n";
    } catch (Throwable $e) {
        $GLOBALS['__tests']['fail']++;
        $GLOBALS['__tests']['cases'][] = "FAIL - {$name}: " . $e->getMessage();
        echo "FAIL - {$name}: " . $e->getMessage() . "\n";
    }
}

function assert_true($cond, string $msg = 'expected true'): void
{
    if ($cond !== true) {
        throw new RuntimeException($msg);
    }
}

function assert_false($cond, string $msg = 'expected false'): void
{
    if ($cond !== false) {
        throw new RuntimeException($msg);
    }
}

function assert_blocked(callable $fn, string $msg = 'expected an exception'): void
{
    try {
        $fn();
    } catch (Throwable $e) {
        return; // очікувано: доступ заблоковано винятком
    }
    throw new RuntimeException($msg);
}

function finish(): int
{
    $t = $GLOBALS['__tests'];
    echo "\n1.." . ($t['pass'] + $t['fail']) . "\n";
    echo "# passed {$t['pass']}, failed {$t['fail']}\n";
    return $t['fail'] === 0 ? 0 : 1;
}
