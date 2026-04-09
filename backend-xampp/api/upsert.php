<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

require_method('POST');
require_shared_token($config);

$payload = read_json_body();
$hostname = normalize_hostname($payload['hostname'] ?? '');
$url = trim((string) ($payload['url'] ?? ''));

if ($hostname === '' && $url !== '') {
    $hostname = hostname_from_url($url);
}

if ($hostname === '') {
    respond([
        'ok' => false,
        'error' => 'hostname or url is required.',
    ], 400);
}

$category = normalize_category($payload['category'] ?? 'safe');
$score = max(0, min(100, (int) ($payload['score'] ?? 0)));
$confidence = max(0, min(100, (int) ($payload['confidence'] ?? 0)));
$summary = truncate_text((string) ($payload['summary'] ?? ''), 1000);
$reasons = normalize_string_list($payload['reasons'] ?? [], 10, 255);
$tactics = normalize_string_list($payload['tactics'] ?? [], 10, 64);
$recommendedAction = truncate_text((string) ($payload['recommendedAction'] ?? 'none'), 64);
$reportStatus = truncate_text((string) ($payload['reportStatus'] ?? 'not_attempted'), 64);
$reportWorthy = !empty($payload['reportWorthy']) ? 1 : 0;
$source = truncate_text((string) ($payload['source'] ?? 'unknown'), 64);
$analyzedAtSql = parse_utc_datetime_sql($payload['analyzedAt'] ?? '');
$ttlDays = category_ttl_days($category);
$cacheUntilSql = gmdate('Y-m-d H:i:s', time() + ($ttlDays * 86400));

$pdo = connect_pdo($config);
ensure_normalized_schema($pdo);

try {
    $pdo->beginTransaction();

    $siteUpsert = $pdo->prepare(
        'INSERT INTO site_hosts (hostname)
         VALUES (:hostname)
         ON DUPLICATE KEY UPDATE
            id = LAST_INSERT_ID(id),
            updated_at = UTC_TIMESTAMP()'
    );
    $siteUpsert->execute([
        ':hostname' => $hostname,
    ]);
    $siteId = (int) $pdo->lastInsertId();

    $clearCurrent = $pdo->prepare(
        'UPDATE site_verdicts
         SET is_current = 0
         WHERE site_id = :site_id
           AND is_current = 1'
    );
    $clearCurrent->execute([
        ':site_id' => $siteId,
    ]);

    $verdictInsert = $pdo->prepare(
        'INSERT INTO site_verdicts (
            site_id, url, category, score, confidence, summary,
            recommended_action, report_status, report_worthy, source,
            analyzed_at, cache_until, served_count, last_served_at, is_current
         ) VALUES (
            :site_id, :url, :category, :score, :confidence, :summary,
            :recommended_action, :report_status, :report_worthy, :source,
            :analyzed_at, :cache_until, 0, NULL, 1
         )'
    );
    $verdictInsert->execute([
        ':site_id' => $siteId,
        ':url' => $url,
        ':category' => $category,
        ':score' => $score,
        ':confidence' => $confidence,
        ':summary' => $summary,
        ':recommended_action' => $recommendedAction,
        ':report_status' => $reportStatus,
        ':report_worthy' => $reportWorthy,
        ':source' => $source,
        ':analyzed_at' => $analyzedAtSql,
        ':cache_until' => $cacheUntilSql,
    ]);
    $verdictId = (int) $pdo->lastInsertId();

    replace_ordered_verdict_strings(
        $pdo,
        'site_verdict_reasons',
        'reason_text',
        $verdictId,
        $reasons
    );
    replace_ordered_verdict_strings(
        $pdo,
        'site_verdict_tactics',
        'tactic_code',
        $verdictId,
        $tactics
    );

    $pdo->commit();
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }

    respond([
        'ok' => false,
        'error' => 'Failed to store verdict.',
        'details' => $e->getMessage(),
    ], 500);
}

respond([
    'ok' => true,
    'siteId' => $siteId,
    'verdictId' => $verdictId,
    'hostname' => $hostname,
    'cacheUntil' => gmdate('c', strtotime($cacheUntilSql)),
]);
