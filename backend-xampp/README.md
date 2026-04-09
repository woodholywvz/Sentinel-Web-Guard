# XAMPP / MySQL backend

This folder contains a simple PHP backend for XAMPP that lets the extension reuse verdicts already stored in MySQL.

## What it does

- `lookup.php` returns a cached verdict by hostname before the extension runs a new analysis
- `upsert.php` stores or refreshes the latest verdict after local or OpenAI analysis
- `site_hosts` keeps one row per hostname
- `site_verdicts` keeps the verdict history for each host
- `site_verdict_reasons` stores the ordered reason list for each verdict
- `site_verdict_tactics` stores the ordered tactic list for each verdict

## Deploy on XAMPP

1. Copy `backend-xampp/api` to:
   - `C:\xampp\htdocs\sentinel-web-guard\api`
2. Copy:
   - `C:\xampp\htdocs\sentinel-web-guard\api\config.example.php`
   to:
   - `C:\xampp\htdocs\sentinel-web-guard\api\config.php`
3. Edit `config.php` with your MySQL credentials.
4. Import:
   - `backend-xampp/sql/sentinel_web_guard.sql`
   into phpMyAdmin.
5. Start Apache and MySQL in XAMPP.
6. In the extension popup, enable `Use MySQL/XAMPP verdict cache`.
7. Set the API base URL to:
   - `http://localhost/sentinel-web-guard/api`

If you already imported an older schema version, re-run:
- [sentinel_web_guard.sql](C:/Users/Woodh/Documents/SAU%20ICT/backend-xampp/sql/sentinel_web_guard.sql)

The updated schema replaces JSON reason/tactic storage with normalized child tables so the backend is now much closer to strict 3NF.

## Optional token

If you set `shared_token` in `config.php`, put the same token in the extension popup. The extension will send it as `X-Sentinel-Token`.
