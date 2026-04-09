<?php

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');

$configPath = __DIR__ . '/config.php';
if (!is_file($configPath)) {
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'error' => 'Missing config.php. Copy config.example.php to config.php first.',
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

$config = require $configPath;
$corsOrigin = $config['cors_origin'] ?? '*';

header('Access-Control-Allow-Origin: ' . $corsOrigin);
header('Access-Control-Allow-Headers: Content-Type, X-Sentinel-Token');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function respond(array $payload, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function require_method(string $method): void
{
    $actual = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($actual !== strtoupper($method)) {
        respond([
            'ok' => false,
            'error' => 'Method not allowed.',
        ], 405);
    }
}

function read_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || $raw === '') {
        return [];
    }

    $data = json_decode($raw, true);
    if (!is_array($data)) {
        respond([
            'ok' => false,
            'error' => 'Invalid JSON body.',
        ], 400);
    }

    return $data;
}

function normalize_hostname(?string $value): string
{
    $value = strtolower(trim((string) $value));
    return preg_replace('/[^a-z0-9\.\-]/', '', $value) ?? '';
}

function hostname_from_url(?string $url): string
{
    $host = parse_url((string) $url, PHP_URL_HOST);
    return normalize_hostname(is_string($host) ? $host : '');
}

function require_shared_token(array $config): void
{
    $expected = trim((string) ($config['shared_token'] ?? ''));
    if ($expected === '') {
        return;
    }

    $actual = '';
    if (function_exists('getallheaders')) {
        $headers = getallheaders();
        $actual = (string) ($headers['X-Sentinel-Token'] ?? $headers['x-sentinel-token'] ?? '');
    }

    if ($actual === '' || !hash_equals($expected, $actual)) {
        respond([
            'ok' => false,
            'error' => 'Unauthorized.',
        ], 401);
    }
}

function category_ttl_days(string $category): int
{
    return match ($category) {
        'scam' => 30,
        'spam' => 14,
        default => 3,
    };
}

function connect_pdo(array $config): PDO
{
    try {
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
            $config['db_host'],
            (int) $config['db_port'],
            $config['db_name']
        );

        return new PDO($dsn, $config['db_user'], $config['db_pass'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    } catch (Throwable $e) {
        respond([
            'ok' => false,
            'error' => 'Database connection failed.',
            'details' => $e->getMessage(),
        ], 500);
    }
}

function normalize_category(?string $value): string
{
    $category = strtolower(trim((string) $value));
    return in_array($category, ['safe', 'scam', 'spam'], true) ? $category : 'safe';
}

function parse_utc_datetime_sql(?string $value): string
{
    $timestamp = strtotime(trim((string) $value));
    if ($timestamp === false) {
        $timestamp = time();
    }

    return gmdate('Y-m-d H:i:s', $timestamp);
}

function truncate_text(?string $value, int $maxLength): string
{
    $text = trim((string) $value);
    $length = function_exists('mb_strlen') ? mb_strlen($text) : strlen($text);
    if ($length <= $maxLength) {
        return $text;
    }

    $sliceLength = max(0, $maxLength - 3);
    $prefix = function_exists('mb_substr')
        ? mb_substr($text, 0, $sliceLength)
        : substr($text, 0, $sliceLength);

    return rtrim((string) $prefix) . '...';
}

function normalize_string_list(mixed $value, int $maxItems, int $maxLength): array
{
    if (!is_array($value)) {
        return [];
    }

    $normalized = [];
    foreach ($value as $item) {
        $text = truncate_text((string) $item, $maxLength);
        if ($text === '' || in_array($text, $normalized, true)) {
            continue;
        }

        $normalized[] = $text;
        if (count($normalized) >= $maxItems) {
            break;
        }
    }

    return $normalized;
}

function fetch_ordered_verdict_strings(PDO $pdo, string $table, string $column, int $verdictId): array
{
    $allowed = [
        'site_verdict_reasons' => 'reason_text',
        'site_verdict_tactics' => 'tactic_code',
    ];
    if (($allowed[$table] ?? null) !== $column) {
        throw new InvalidArgumentException('Unsupported verdict lookup.');
    }

    $stmt = $pdo->prepare(
        "SELECT {$column}
         FROM {$table}
         WHERE verdict_id = :verdict_id
         ORDER BY sort_order ASC, id ASC"
    );
    $stmt->execute([
        ':verdict_id' => $verdictId,
    ]);

    return array_values(array_filter(array_map(
        static fn (array $row): string => trim((string) ($row[$column] ?? '')),
        $stmt->fetchAll()
    )));
}

function replace_ordered_verdict_strings(
    PDO $pdo,
    string $table,
    string $column,
    int $verdictId,
    array $values
): void {
    $allowed = [
        'site_verdict_reasons' => 'reason_text',
        'site_verdict_tactics' => 'tactic_code',
    ];
    if (($allowed[$table] ?? null) !== $column) {
        throw new InvalidArgumentException('Unsupported verdict write.');
    }

    $delete = $pdo->prepare("DELETE FROM {$table} WHERE verdict_id = :verdict_id");
    $delete->execute([
        ':verdict_id' => $verdictId,
    ]);

    if ($values === []) {
        return;
    }

    $insert = $pdo->prepare(
        "INSERT INTO {$table} (verdict_id, sort_order, {$column})
         VALUES (:verdict_id, :sort_order, :value)"
    );

    foreach (array_values($values) as $index => $value) {
        $insert->execute([
            ':verdict_id' => $verdictId,
            ':sort_order' => $index,
            ':value' => $value,
        ]);
    }
}

function ensure_normalized_schema(PDO $pdo): void
{
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS site_hosts (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            hostname VARCHAR(255) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_hostname (hostname)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS site_verdicts (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            site_id BIGINT UNSIGNED NOT NULL,
            url VARCHAR(2048) NOT NULL,
            category ENUM('safe', 'scam', 'spam') NOT NULL DEFAULT 'safe',
            score TINYINT UNSIGNED NOT NULL DEFAULT 0,
            confidence TINYINT UNSIGNED NOT NULL DEFAULT 0,
            summary TEXT NOT NULL,
            recommended_action VARCHAR(64) NOT NULL DEFAULT 'none',
            report_status VARCHAR(64) NOT NULL DEFAULT 'not_attempted',
            report_worthy TINYINT(1) NOT NULL DEFAULT 0,
            source VARCHAR(64) NOT NULL DEFAULT 'unknown',
            analyzed_at DATETIME NOT NULL,
            cache_until DATETIME NOT NULL,
            served_count INT UNSIGNED NOT NULL DEFAULT 0,
            last_served_at DATETIME NULL DEFAULT NULL,
            is_current TINYINT(1) NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_site_current (site_id, is_current),
            KEY idx_cache_until (cache_until),
            KEY idx_site_analyzed_at (site_id, analyzed_at),
            CONSTRAINT fk_site_verdicts_site
              FOREIGN KEY (site_id) REFERENCES site_hosts(id)
              ON DELETE CASCADE
              ON UPDATE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS site_verdict_reasons (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            verdict_id BIGINT UNSIGNED NOT NULL,
            sort_order TINYINT UNSIGNED NOT NULL,
            reason_text VARCHAR(255) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_verdict_reason_order (verdict_id, sort_order),
            KEY idx_verdict_reason (verdict_id),
            CONSTRAINT fk_site_verdict_reasons_verdict
              FOREIGN KEY (verdict_id) REFERENCES site_verdicts(id)
              ON DELETE CASCADE
              ON UPDATE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS site_verdict_tactics (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            verdict_id BIGINT UNSIGNED NOT NULL,
            sort_order TINYINT UNSIGNED NOT NULL,
            tactic_code VARCHAR(64) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_verdict_tactic_order (verdict_id, sort_order),
            KEY idx_verdict_tactic (verdict_id),
            CONSTRAINT fk_site_verdict_tactics_verdict
              FOREIGN KEY (verdict_id) REFERENCES site_verdicts(id)
              ON DELETE CASCADE
              ON UPDATE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );
}
