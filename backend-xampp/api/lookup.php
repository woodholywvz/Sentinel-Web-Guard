<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

require_method('GET');
require_shared_token($config);

$hostname = normalize_hostname($_GET['hostname'] ?? '');
$url = trim((string) ($_GET['url'] ?? ''));

if ($hostname === '' && $url !== '') {
    $hostname = hostname_from_url($url);
}

if ($hostname === '') {
    respond([
        'ok' => false,
        'error' => 'hostname or url is required.',
    ], 400);
}

$pdo = connect_pdo($config);
ensure_normalized_schema($pdo);

$stmt = $pdo->prepare(
    'SELECT site.id AS site_id,
            verdict.id AS verdict_id,
            verdict.url,
            verdict.category,
            verdict.score,
            verdict.confidence,
            verdict.summary,
            verdict.recommended_action,
            verdict.report_status,
            verdict.report_worthy,
            verdict.source,
            verdict.analyzed_at,
            verdict.cache_until,
            COALESCE(history.history_count, 0) AS history_count,
            history.latest_event_at
     FROM site_hosts AS site
     INNER JOIN site_verdicts AS verdict
       ON verdict.site_id = site.id
      AND verdict.is_current = 1
     LEFT JOIN (
         SELECT site_id, COUNT(*) AS history_count, MAX(analyzed_at) AS latest_event_at
         FROM site_verdicts
         GROUP BY site_id
     ) AS history
       ON history.site_id = site.id
     WHERE site.hostname = :hostname
       AND verdict.cache_until > UTC_TIMESTAMP()
     LIMIT 1'
);
$stmt->execute([
    ':hostname' => $hostname,
]);

$row = $stmt->fetch();
if (!$row) {
    respond([
        'ok' => true,
        'found' => false,
    ]);
}

$update = $pdo->prepare(
    'UPDATE site_verdicts
     SET served_count = served_count + 1,
         last_served_at = UTC_TIMESTAMP()
     WHERE id = :verdict_id'
);
$update->execute([
    ':verdict_id' => $row['verdict_id'],
]);

$reasons = fetch_ordered_verdict_strings(
    $pdo,
    'site_verdict_reasons',
    'reason_text',
    (int) $row['verdict_id']
);
$tactics = fetch_ordered_verdict_strings(
    $pdo,
    'site_verdict_tactics',
    'tactic_code',
    (int) $row['verdict_id']
);

respond([
    'ok' => true,
    'found' => true,
    'verdict' => [
        'id' => 'db-' . $row['verdict_id'],
        'hostname' => $hostname,
        'url' => $row['url'],
        'category' => $row['category'],
        'score' => (int) $row['score'],
        'confidence' => (int) $row['confidence'],
        'summary' => $row['summary'],
        'reasons' => $reasons,
        'tactics' => $tactics,
        'recommendedAction' => $row['recommended_action'],
        'reportStatus' => $row['report_status'],
        'reportWorthy' => (bool) $row['report_worthy'],
        'source' => $row['source'],
        'analyzedAt' => gmdate('c', strtotime((string) $row['analyzed_at'])),
        'cacheUntil' => gmdate('c', strtotime((string) $row['cache_until'])),
        'historyCount' => (int) $row['history_count'],
        'latestEventAt' => $row['latest_event_at']
            ? gmdate('c', strtotime((string) $row['latest_event_at']))
            : null,
    ],
]);
