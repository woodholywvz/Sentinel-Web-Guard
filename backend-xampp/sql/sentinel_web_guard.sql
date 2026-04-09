CREATE DATABASE IF NOT EXISTS sentinel_web_guard
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE sentinel_web_guard;

CREATE TABLE IF NOT EXISTS site_hosts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  hostname VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uniq_hostname (hostname)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS site_verdicts (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS site_verdict_reasons (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS site_verdict_tactics (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
