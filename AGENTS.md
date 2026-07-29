# AGENTS.md — Snapback.py

## Project Overview

Snapback.py is an asynchronous HTTP/S screenshot and reconnaissance tool for authorized security testing. It captures screenshots of web targets at scale, fingerprints devices (headers, titles, meta tags, favicon mmh3 hashes, path probes), attempts model/version-aware default credentials (Basic Auth and form-based), and serves an interactive web GUI for reviewing results. All results are stored in a SQLite database.

- **Author:** kurozy
- **Version:** 1.0.0
- **License:** MIT
- **Original idea:** [fkasler/snapback](https://github.com/fkasler/snapback)

## Repository Layout

| File | Purpose |
|------|---------|
| `snapback.py` | The entire main application — a single ~2700-line module (scanner, fingerprinting, creds testing, DB, HTML report, Flask GUI, CLI). |
| `webscanner.sh` | Standalone bash script (separate from the Python tool): runs Nikto + OWASP ZAP Baseline scans against hosts in `http.txt` / `ssl.txt`, with security-header checks and concurrency. Not imported or called by `snapback.py`. |
| `fingerprints.json` | Device fingerprint database consumed via `--fingerprint-file` (default). |
| `default_creds.json` | Vendor/model-aware default credentials database consumed via `--defaults-json`. |
| `requirements.txt` | Python dependencies. |
| `tests/test_result_store.py` | stdlib `unittest` suite for `ResultStore`/schema migrations. |
| `README.md` | User-facing documentation (usage, CLI options, JSON schemas). |

There is no `pyproject.toml`, `setup.py`, build system, CI configuration, or test suite.

## Technology Stack & Runtime

- **Language:** Python 3.8+ (uses modern typing like `list[str]` and `dict | None`, so 3.10+ is safer in practice).
- **Concurrency:** `asyncio` with Playwright (`async_playwright`) driving headless Chromium; a semaphore limits parallel browser tabs (`-c/--concurrency`, default 10). An `asyncio.Lock` owned by `ResultStore` serializes SQLite writes from async tasks; the GUI shares one store connection across Flask threads (WAL mode + busy timeout + a threading lock).
- **HTTP probing:** `httpx` for artifact collection (favicons, path probes).
- **Web GUI:** Flask + Werkzeug, templates via `render_template_string` (inline in `snapback.py`); imported lazily — only required when `-gui` is used.
- **Storage:** SQLite (`snapback_results/snapback.db`), single `results` table (columns: `url`, `final_url`, `status`, `screenshot_path`, `html_path`, `notes`, `is_flagged`, `is_login`, `technology`, `successful_creds`). `setup_database()` enables WAL/synchronous/busy_timeout and performs in-place schema migrations (adds missing columns, drops legacy `emails`). All DB access goes through `ResultStore`, which owns the connection, the async write lock (`db_lock`), and technology JSON encode/decode; `ScanResult` is the decoded-row dataclass. Per-scan options travel as a frozen `ScanConfig` dataclass through `process_url`/`scrape_and_save`.
- **External data:** fingerprint signatures and default-credential sets are data files (JSON), not code.

## Code Organization (snapback.py)

Single-file, procedural with a few helpers; classes limited to `Colors`, `RateLimiter`, `ScanResult`, `ResultStore`, and `ScanConfig`. Roughly, top to bottom:

1. **Imports/config/logging** — `defusedxml` is mandatory (XXE-safe parsing of untrusted Nmap/Nessus XML); Flask import is optional.
2. **Helpers** — `sanitize_filename`, `mask_credentials`, `RateLimiter`.
3. **Database** — `setup_database`, `ScanResult`, `ResultStore` (the only place `sqlite3.connect`/`db_lock` may appear).
4. **Input parsers** — `parse_txt_file`, `parse_nmap_xml`, `parse_nessus_xml`, `parse_scopecreep_export`, plus loaders for fingerprints/creds JSON.
5. **Fingerprinting** — `collect_artifacts` (httpx probes), `fingerprint_device` (evidence matching: header/realm/title/html/meta/favicon_mmh3/paths), version-range checks via `packaging.version`.
6. **Credential attacks** — `try_basic_auth` (Playwright `http_credentials`), `try_default_credentials`, `find_and_interact_with_login_form`.
7. **Scan pipeline** — `scrape_and_save` (screenshot + HTML + DB row), `process_url` (per-target orchestration with retries).
8. **Post-scan** — `interactive_flagging`, `generate_html_report`, `export_curated_report` (zip export of flagged items).
9. **GUI** — `run_gui` (Flask app, result browsing/filtering/flagging).
10. **Entry** — `run_scanner_async` / `run_scanner_sync` / `main()` (argparse).

## Build, Run, and Test Commands

There is no build step, no CI, and no lint config. Tests use stdlib `unittest` only (no pytest):

```bash
python3 -m unittest discover tests -v   # ResultStore tests (tests/test_result_store.py)
```

```bash
# Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # playwright httpx mmh3 packaging flask defusedxml
playwright install chromium

# Run a scan
python snapback.py targets.txt -o results -c 20

# Full-featured run (fingerprinting + default creds)
python snapback.py targets.txt \
    --fingerprint-file fingerprints.json \
    --defaults-json default_creds.json --max-default-tries 5

# GUI (after scan or standalone)
python snapback.py -gui --gui-host 0.0.0.0 --gui-port 8080

# Other useful flags
python snapback.py targets.txt --rescan-errors   # retry failed URLs only
python snapback.py --export-report               # zip flagged items
python snapback.py targets.txt -v                # debug logging
```

Inputs can be plain-text URL lists (`.txt`), Nmap XML (`.xml`), Nessus (`.nessus`), or CSV; multiple input files may be mixed.

The bash script is independent: `./webscanner.sh -T targets.txt -j 4` (requires `curl`, `wget`, `nikto`, and Docker or a local `zap-baseline.py` for ZAP).

## Output Structure

```
snapback_results/
├── snapback.db          # SQLite database with all results
├── report.html          # standalone HTML report with embedded screenshots
├── *.html               # saved HTML responses
├── *.png                # screenshots
└── login_forms/         # screenshots of login pages
```

## Data File Schemas

- `fingerprints.json`: list of fingerprint objects with `name`, `vendor`, `product`, `category`, `auth_type` (`form`/`basic`), `evidence` (header/realm/title/html/meta/favicon_mmh3/paths patterns), optional `extract` (model/version capture groups), and `confidence`. Full example in the `snapback.py` docstring and README.
- `default_creds.json`: nested `Vendor -> Product -> Model-or-"*"` mapping to `auth_type`, `creds` (`"user:pass"` list), optional `version_range` (e.g. `">=1.2,<2.0"`) and per-model `form` CSS selectors.

## Conventions and Gotchas

- Keep everything in the single `snapback.py` file unless a change genuinely demands a split; follow the existing comment style (plain section banners, `# NEW deps`-style notes, minimal docstrings).
- Logging uses the stdlib `logging` module, defaulting to WARNING; user-facing status lines use `print` with the `Colors` class. `--verbose` switches to DEBUG.
- Database schema changes must remain backward-compatible: extend `setup_database()`'s `PRAGMA table_info` migration logic rather than changing the `CREATE TABLE` in place.
- When adding CLI flags, update the options table in `README.md` as well.
- Successful logins are highlighted in red in the GUI/report — preserve that convention when touching reporting code.

## Security Considerations

- This is an offensive-security tool: it performs credential brute-force attempts against targets. It is intended **only for authorized testing**; never point it at systems without explicit permission.
- XML from Nmap/Nessus files is untrusted input — always parse with `defusedxml` (the module hard-fails without it).
- Credentials are masked in output by default via `mask_credentials()`; keep masking behavior when logging or displaying creds.
- The Flask GUI has no authentication; bind it to localhost unless exposure is intentional (`--gui-host`).
- `--no-sandbox` disables the Chromium sandbox — only for environments that require it (e.g., some containers).
