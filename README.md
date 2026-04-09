# Sentinel Web Guard

Sentinel Web Guard is a Manifest V3 browser extension that analyzes visited pages and classifies them as `safe`, `scam`, or `spam`.

It combines local heuristics with OpenAI classification, can block high-risk scam pages, can enable stronger ad blocking on spam-like pages, and can optionally reuse cached verdicts from a small PHP/MySQL backend designed for XAMPP.

## Features

- Analyzes active pages with local browser-side signals and request patterns
- Uses the OpenAI Responses API with `gpt-5.4-mini` for page classification
- Blocks likely scam or phishing pages behind a custom warning screen
- Enables extra ad blocking rules on likely spam or ad-arbitrage pages
- Stores recent verdicts in extension storage and shows them in the popup
- Optionally caches verdicts through a local PHP + MySQL backend
- Supports an optional shared token between the extension and backend API

## Project Structure

- `manifest.json` - Chrome extension manifest
- `src/` - background worker, content script, and injected page helpers
- `popup/` - popup UI and settings form
- `pages/` - extension-hosted block page assets
- `styles/` - CSS injected for enhanced ad blocking
- `backend-xampp/` - optional PHP/MySQL cache backend for XAMPP
- `doc-assets/` - diagrams and documentation images

## Quick Start

1. Open `chrome://extensions`.
2. Enable `Developer mode`.
3. Click `Load unpacked`.
4. Select this project folder: `C:UsersWoodhDocumentsSAU ICT COPY`
5. Open the extension popup.
6. Add an OpenAI API key.
7. Save your settings.

The extension can run without the backend cache. The backend is optional.

## Extension Settings

- `OpenAI API key` - used for cloud classification
- `Auto-analyze visited sites` - runs analysis automatically on supported pages
- `Best-effort Google scam reporting` - opens and attempts to prefill the Google phishing report flow
- `Enhanced Adblock on spam sites` - applies temporary blocking rules for known ad domains
- `Use MySQL/XAMPP verdict cache` - enables lookup and upsert calls to the PHP backend
- `Scam block threshold` - minimum score required to block a page
- `Spam Adblock threshold` - minimum score required to enable stronger ad blocking

## Optional XAMPP Backend

The backend in `backend-xampp/` stores verdicts in MySQL so repeated hosts can be classified faster.

Basic flow:

1. Copy `backend-xampp/api` into your XAMPP `htdocs` directory.
2. Copy `backend-xampp/api/config.example.php` to `backend-xampp/api/config.php` in the deployed location.
3. Update database credentials and the optional shared token.
4. Import `backend-xampp/sql/sentinel_web_guard.sql`.
5. Start Apache and MySQL in XAMPP.
6. In the extension popup, enable `Use MySQL/XAMPP verdict cache`.
7. Point the API base URL to `http://localhost/sentinel-web-guard/api`.

See `backend-xampp/README.md` for more detail.

## License

This project is licensed under the MIT License. See `LICENSE`.