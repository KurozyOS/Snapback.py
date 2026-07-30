#!/usr/bin/env python3
"""
Snapback.py – asynchronous HTTP/S screenshot & recon tool with DB, GUI, and model-aware default-cred attempts.

Author: kurozy
Version: 1.0.0

NEW in this build:
- Device fingerprinting (headers/title/meta/realm/favicon mmh3 + light path probes).
- Model/version-aware default creds selector via --defaults-json.
- Basic-Auth attempts using Playwright http_credentials.
- Targeted form login with optional per-model selectors.
- Successful logins are highlighted in RED in GUI and HTML report.
- Max default-cred attempts configurable via --max-default-tries.
- GUI filter tweak: "Login Pages" now shows *all* login pages, including successful logins.

Example:
  python snapback.py targets.txt -c 15 --headful --nav-timeout 45000 \
    --fingerprint-file fingerprints.json --defaults-json default_creds.json \
    --creds-file fallback_creds.txt

Fingerprint file schema (example):
[
  {
    "name": "VendorX Embedded WS",
    "vendor": "VendorX",
    "product": "PrinterSeries",
    "category": "printer",
    "auth_type": "form",                 // or "basic"
    "evidence": {
      "header": [
        {"header_name": "server", "pattern": "GoAhead|Boa"}
      ],
      "realm": [{"pattern": "VendorX ?EWS"}],
      "title": [{"pattern": "Embedded Web Server"}],
      "html":  [{"pattern": "id=\"ews-container\""}],
      "meta":  [{"name": "generator", "pattern": "VendorX EWS ([\\d.]+)"}],
      "favicon_mmh3": [123456789],
      "paths": [
        {"path": "/system.xml", "pattern": "<Model>([^<]+)</Model>"}
      ]
    },
    "extract": {
      "model":   ["meta:generator:1","paths:/system.xml:1"],
      "version": ["meta:generator:1"]
    },
    "confidence": 90
  }
]

default_creds.json (example):
{
  "VendorX": {
    "PrinterSeries": {
      "*": {
        "auth_type": "form",
        "creds": ["admin:admin","admin:password"],
        "form": {
          "username_selector": "input[name='username']",
          "password_selector": "input[name='password']",
          "submit_selector": "button[type='submit']"
        }
      },
      "Model-123": {
        "version_range": ">=1.2,<2.0",
        "creds": ["admin:1234"]
      }
    }
  }
}
"""

import asyncio
import os
import argparse
import base64
import re
import logging
# XXE-safe XML parsing (avoid standard xml.etree on untrusted input)
try:
    from defusedxml import ElementTree as ET
except ImportError as _e:  # defusedxml is required for secure XML parsing
    raise RuntimeError("defusedxml is required. Install it with: pip install defusedxml") from _e
import sqlite3
import zipfile
import csv
import json
import sys
import threading
import shutil
import io
import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin

# Configure logging - default to WARNING, can be changed via --verbose flag
logging.basicConfig(
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    level=logging.WARNING
)
logger = logging.getLogger(__name__)

from playwright.async_api import async_playwright, Error as PlaywrightError, TimeoutError as PlaywrightTimeoutError

__author__ = "kurozy"
__version__ = "1.0.0"

# NEW deps
import httpx
import mmh3
from packaging import version as pkg_version

# --- Web Server Imports (only if -gui is used) ---
try:
    from flask import Flask, jsonify, render_template_string, request, send_from_directory, send_file
    from werkzeug.utils import secure_filename
except ImportError:
    Flask = None  # Checked later if -gui is used

# A color class for prettier terminal output
class Colors:
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    ENDC = '\033[0m'

# Global state for communication between scanner and GUI
SCAN_STATUS = {"running": False, "message": "Idle", "completed": 0, "total": 0}

# --- Globals for loaded data ---
FINGERPRINT_DB = []      # list of fingerprint entries (new schema)
DEFAULT_CREDS = []       # global fallback USER:PASS list
DEFAULTS_DB = {}         # vendor/product/model-aware creds map

# Built-in common default credentials (used when no creds file provided)
BUILTIN_FALLBACK_CREDS = [
    "admin:admin",
    "admin:password",
    "admin:123456",
    "admin:12345",
    "admin:1234",
    "admin:",
    "root:root",
    "root:password",
    "root:admin",
    "root:",
    "user:user",
    "user:password",
    "test:test",
    "guest:guest",
    "demo:demo",
]

# =============================================================================
# CONSTANTS - Timeouts, Selectors, and Detection Patterns
# =============================================================================

# --- Timeout Constants (milliseconds unless noted) ---
HTTPX_TIMEOUT_SECONDS = 6.0          # Timeout for httpx artifact collection requests
NETWORK_IDLE_TIMEOUT_MS = 15000      # Max wait for network idle after navigation
MODAL_APPEAR_TIMEOUT_MS = 7000       # Wait for modal dialog to appear after click
ELEMENT_VISIBLE_TIMEOUT_MS = 3000    # Wait for form elements to become visible
MULTI_STEP_WAIT_MS = 2500            # Delay between multi-step login form stages
POST_LOGIN_WAIT_MS = 1500            # Delay after login submission to check result
POST_LOGIN_NETWORK_IDLE_MS = 8000    # Network idle wait after login attempt
COOKIE_BANNER_TIMEOUT_MS = 3000      # Timeout for cookie banner dismiss
LOADING_SCREEN_TIMEOUT_MS = 30000    # Max wait for loading screens to disappear
PATH_RESPONSE_MAX_BYTES = 200000     # Max bytes to store from probed paths

# --- CSS Selectors for Form Elements ---
# Comprehensive username/email field selector covering common patterns
USERNAME_FIELD_SELECTOR = (
    'input[type="email"], '
    'input[type="text"][name*="user" i], '
    'input[type="text"][name*="log" i], '
    'input[type="text"][name*="email" i], '
    'input[type="text"][name*="account" i], '
    'input[id*="user" i], '
    'input[id*="email" i], '
    'input[id*="login" i], '
    'input[id*="account" i], '
    'input[aria-label*="email" i], '
    'input[aria-label*="user" i], '
    'input[aria-label*="phone" i], '
    'input[placeholder*="user" i], '
    'input[placeholder*="email" i], '
    'input[placeholder*="login" i], '
    'input[name="username"], '
    'input[name="user"], '
    'input[name="login"], '
    'input[name="email"], '
    'input[autocomplete="username"], '
    'input[autocomplete="email"]'
)

PASSWORD_FIELD_SELECTOR = 'input[type="password"]'

# Selector for visible auth-related input fields (used for success validation)
VISIBLE_AUTH_FIELDS_SELECTOR = (
    'input[type="password"]:visible, '
    'input[type="email"]:visible, '
    'input[name*="password" i]:visible'
)

# --- Regex Patterns for Login Detection ---
# Cookie consent banner button text patterns
COOKIE_ACCEPT_PATTERN = re.compile(
    r"accept all|allow all|i agree|got it|terima semua|setuju|ok|accept",
    re.IGNORECASE
)

# Login/Sign-in action button/link text patterns (multi-language)
LOGIN_ACTION_PATTERN = re.compile(
    r"log ?in|login|logon|sign ?in|sign-?on|masuk|sign-in|"
    r"accéder|iniciar sesión|entrar|accedi|anmelden|connexion|conectar|"
    r"prijav|uloguj|zaloguj|přihlá|войти|вхід|登录|ログイン",
    re.IGNORECASE
)

# Submit button text patterns for login forms (multi-language)
SUBMIT_BUTTON_PATTERN = re.compile(
    r"Log ?In|Sign ?In|Login|Submit|Enter|Go|Next|Continue|"
    r"Masuk|Entrar|Accedi|Anmelden|Connexion|OK",
    re.IGNORECASE
)

# SSO/OAuth provider button patterns - comprehensive list
SSO_PROVIDER_PATTERN = re.compile(
    r"continue with (google|facebook|apple|email|microsoft|github|linkedin|twitter|x|yahoo|amazon)|"
    r"sign in with (google|facebook|apple|microsoft|github|linkedin|twitter|x)|"
    r"sign up with (google|facebook|apple|microsoft|github)|"
    r"(google|facebook|apple|microsoft|github|linkedin) sign[- ]?in",
    re.IGNORECASE
)

# Login page heading/title patterns - used for heading element detection
LOGIN_HEADING_PATTERN = re.compile(
    r"log ?in|login|logon|sign ?in|sign-?on|welcome back|"
    r"sign in to your account|log in to|enter your credentials",
    re.IGNORECASE
)

# Multi-step form "next" button patterns
NEXT_BUTTON_PATTERN = re.compile(
    r"Next|Continue|Proceed|Submit|"
    r"Nastavi|Dalje|Naprijed|Weiter|Continuer|Continuar|Seguir|Dalej|Pokračuj|Продолжить|次へ|继续",
    re.IGNORECASE
)

# --- URL Path Patterns for Auth Flow Detection ---
# URL paths that indicate an authentication/login flow (never count as successful login)
AUTH_URL_PATH_PATTERNS = [
    "/login", "/signin", "/sign-in", "/sign_in",
    "/auth", "/authenticate", "/authentication",
    "/oauth", "/authorize", "/authorization", "/consent", "/permissions",
    "/verification", "/verify", "/two_step", "/two-step", "/2fa", "/mfa",
    "/challenge", "/checkpoint", "/security",
    "/password", "/forgot", "/reset",
    "/register", "/signup", "/sign-up", "/sign_up",
    "/accounts/login", "/session/new", "/sso",
]

# URL query parameters that indicate auth flow
AUTH_URL_QUERY_KEYWORDS = ["auth", "login", "signin", "oauth", "verify", "sso"]

# URL/title keywords for login page detection
LOGIN_URL_KEYWORDS = ["login", "logon", "signin", "auth", "account", "sign-in", "oauth", "sso"]

# --- Login Success/Failure Detection ---
# Keywords indicating successful login (must be present in page text)
LOGIN_SUCCESS_KEYWORDS = [
    "logout", "log out", "sign out", "signout",
    "dashboard", "my account", "account settings",
    "welcome back", "logged in as", "signed in as",
    "my profile", "your profile",
]

# Keywords indicating login failure (reject if present)
LOGIN_ERROR_KEYWORDS = [
    "password you've entered is incorrect",
    "password you entered is incorrect",
    "incorrect password", "wrong password", "invalid password",
    "password is incorrect", "password incorrect",
    "invalid credentials", "authentication failed",
    "login failed", "sign in failed", "sign-in failed",
    "account not found", "user not found",
    "try again", "error",
    "invalid username", "invalid email",
]

# Keywords indicating still in auth flow (not successful)
STILL_IN_AUTH_KEYWORDS = [
    "log in", "sign in", "enter your password", "enter password",
    "forgot password", "reset password", "create account",
    "two-factor", "two factor", "2fa", "verification code",
    "verify your", "confirm your identity", "security check",
    "challenge", "captcha", "recaptcha", "hcaptcha",
]

# CAPTCHA detection patterns
CAPTCHA_INDICATORS = [
    "captcha", "recaptcha", "hcaptcha", "cf-turnstile",
    "g-recaptcha", "h-captcha", "challenge-form",
]

# Rate limiter for async operations
RATE_LIMITER = None

class RateLimiter:
    """Token-bucket style rate limiter for async operations."""
    def __init__(self, min_interval: float = 0):
        self.min_interval = min_interval
        self._last_time = 0
        self._lock = None  # Only create lock if needed
        self.enabled = min_interval > 0

    async def acquire(self):
        """Wait if necessary to maintain minimum interval between requests."""
        if not self.enabled:
            return  # No-op when disabled - no lock overhead
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            loop = asyncio.get_event_loop()
            now = loop.time()
            elapsed = now - self._last_time
            if elapsed < self.min_interval:
                await asyncio.sleep(self.min_interval - elapsed)
            self._last_time = loop.time()

def sanitize_filename(url: str) -> str:
    """Sanitizes a URL to be used as a valid filename base, with short hash suffix to avoid collisions."""
    if not url:
        return "invalid_url"
    parsed_url = urlparse(url)
    sanitized = f"{parsed_url.netloc}{parsed_url.path}".replace("/", "_").replace(":", "_").replace("?", "_")
    digest = hashlib.sha1(url.encode('utf-8')).hexdigest()[:8]
    base = (sanitized[:100] + '..') if len(sanitized) > 100 else sanitized
    return f"{base}_{digest}"

def mask_credentials(creds: str, reveal: bool = False) -> str:
    """Masks the password portion of credentials. 'admin:password' -> 'admin:********'"""
    if not creds or reveal:
        return creds or ''
    if ':' in creds:
        username, _ = creds.split(':', 1)
        return f"{username}:********"
    return creds

# --- Database Functions ---
def setup_database(db_path: str, check_same_thread: bool = True):
    """Initializes the SQLite database and creates/updates the results table. Enables WAL + busy timeout."""
    conn = sqlite3.connect(db_path, check_same_thread=check_same_thread)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
    except Exception:
        pass

    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            final_url TEXT,
            status TEXT,
            screenshot_path TEXT,
            html_path TEXT,
            notes TEXT,
            is_flagged INTEGER DEFAULT 0,
            is_login INTEGER DEFAULT 0,
            technology TEXT,
            successful_creds TEXT
        )
    ''')

    # Add columns if they don't exist for backward compatibility
    cursor.execute("PRAGMA table_info(results)")
    columns = [row[1] for row in cursor.fetchall()]
    if 'is_login' not in columns:
        cursor.execute("ALTER TABLE results ADD COLUMN is_login INTEGER DEFAULT 0")
    if 'technology' not in columns:
        cursor.execute("ALTER TABLE results ADD COLUMN technology TEXT")
    if 'successful_creds' not in columns:
        cursor.execute("ALTER TABLE results ADD COLUMN successful_creds TEXT")
    if 'final_url' not in columns:
        cursor.execute("ALTER TABLE results ADD COLUMN final_url TEXT")

    # Drop 'emails' column if it exists (legacy)
    if 'emails' in columns:
        print(f"{Colors.YELLOW}[DB]{Colors.ENDC} Upgrading database: removing 'emails' column.")
        cursor.execute("ALTER TABLE results RENAME TO results_old")
        cursor.execute('''
            CREATE TABLE results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                final_url TEXT,
                status TEXT,
                screenshot_path TEXT,
                html_path TEXT,
                notes TEXT,
                is_flagged INTEGER DEFAULT 0,
                is_login INTEGER DEFAULT 0,
                technology TEXT,
                successful_creds TEXT
            )
        ''')
        cursor.execute('''
            INSERT INTO results (id, url, status, screenshot_path, html_path, notes, is_flagged, is_login, technology, successful_creds)
            SELECT id, url, status, screenshot_path, html_path, notes, is_flagged, is_login, technology, successful_creds
            FROM results_old
        ''')
        cursor.execute("DROP TABLE results_old")

    conn.commit()
    return conn

@dataclass
class ScanResult:
    """One row of the results table, with technology decoded to a dict (or None)."""
    url: str
    final_url: str | None = None
    status: str | None = None
    screenshot_path: str | None = None
    html_path: str | None = None
    notes: str | None = None
    is_flagged: int = 0
    is_login: int = 0
    technology: dict | None = None
    successful_creds: str | None = None

class ResultStore:
    """Owns the results SQLite table: the connection, the async write lock, and all queries.

    Async write methods (scanner pipeline) are serialized with an asyncio.Lock;
    sync methods (Flask GUI threads, reports) are serialized with a threading.Lock
    on a check_same_thread=False connection.
    """

    def __init__(self, conn):
        self.conn = conn
        self.conn.row_factory = sqlite3.Row
        self.db_lock = asyncio.Lock()
        self._thread_lock = threading.Lock()

    @classmethod
    def open(cls, db_path: str) -> "ResultStore":
        """Opens (creating/migrating as needed) the results database at db_path."""
        # GUI threads share this connection; access is serialized via _thread_lock.
        conn = setup_database(db_path, check_same_thread=False)
        return cls(conn)

    def close(self):
        self.conn.close()

    # --- technology JSON helpers ---
    @staticmethod
    def decode_technology(raw) -> dict | None:
        """Decodes the technology JSON column; returns None on empty/invalid values."""
        if not raw:
            return None
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return None
        # Only dict payloads are meaningful; anything else (e.g. a bare "5") decodes to None
        return parsed if isinstance(parsed, dict) else None

    # --- async writes (scanner pipeline) ---
    async def write_success(self, url: str, final_url: str | None, screenshot_path: str | None,
                            html_path: str | None, is_login: int, technology: dict | None,
                            successful_creds: str | None):
        """Upserts a successful capture row (encodes technology dict to JSON)."""
        tech_json = json.dumps(technology) if technology else None
        async with self.db_lock:
            self.conn.execute('''
                INSERT INTO results (url, final_url, status, screenshot_path, html_path, is_login, technology, successful_creds)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                final_url=excluded.final_url,
                status=excluded.status,
                screenshot_path=excluded.screenshot_path,
                html_path=excluded.html_path,
                is_login=excluded.is_login,
                technology=excluded.technology,
                successful_creds=excluded.successful_creds
            ''', (url, final_url, "Success", screenshot_path, html_path, is_login, tech_json, successful_creds))
            self.conn.commit()

    async def write_error(self, url: str, notes: str):
        """Upserts an error row (status + notes only)."""
        async with self.db_lock:
            self.conn.execute('''
                INSERT INTO results (url, status, notes) VALUES (?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET status=excluded.status, notes=excluded.notes
            ''', (url, "Error", notes))
            self.conn.commit()

    async def delete_url(self, url: str):
        """Deletes the row for url (used to drop stale error rows after a fallback succeeds)."""
        async with self.db_lock:
            self.conn.execute("DELETE FROM results WHERE url = ?", (url,))
            self.conn.commit()

    # --- sync reads (GUI / reports / flagging) ---
    def get(self, url: str) -> ScanResult | None:
        """Fetches a single row by URL as a ScanResult (technology decoded)."""
        with self._thread_lock:
            row = self.conn.execute("SELECT * FROM results WHERE url = ?", (url,)).fetchone()
        if row is None:
            return None
        return ScanResult(
            url=row['url'], final_url=row['final_url'], status=row['status'],
            screenshot_path=row['screenshot_path'], html_path=row['html_path'],
            notes=row['notes'], is_flagged=row['is_flagged'], is_login=row['is_login'],
            technology=self.decode_technology(row['technology']),
            successful_creds=row['successful_creds'],
        )

    def query(self, where: str = "1=1", order_by: str = "id") -> list:
        """Generic read: returns sqlite3.Row list for the given WHERE/ORDER BY clauses."""
        with self._thread_lock:
            return self.conn.execute(f"SELECT * FROM results WHERE {where} ORDER BY {order_by}").fetchall()

    def successful_results(self) -> list:
        """Rows for the GUI gallery (successful captures, logins first)."""
        return self.query("status = 'Success'", "successful_creds DESC, is_login DESC, id DESC")

    def failed_results(self) -> list:
        return self.query("status != 'Success'", "url")

    def flaggable_results(self) -> list:
        """id/url/screenshot_path rows for interactive flagging."""
        with self._thread_lock:
            return self.conn.execute(
                "SELECT id, url, screenshot_path FROM results WHERE status = 'Success' ORDER BY is_login DESC, url"
            ).fetchall()

    def flagged_results(self) -> list:
        """Flagged successful rows for the curated ZIP export."""
        return self.query("is_flagged = 1 AND status = 'Success'", "id")

    def stats(self) -> dict:
        """Counts for the GUI stats bar."""
        with self._thread_lock:
            cur = self.conn.cursor()
            total = cur.execute("SELECT COUNT(*) FROM results").fetchone()[0]
            success = cur.execute("SELECT COUNT(*) FROM results WHERE status = 'Success'").fetchone()[0]
            failed = cur.execute("SELECT COUNT(*) FROM results WHERE status = 'Error'").fetchone()[0]
            login_pages = cur.execute("SELECT COUNT(*) FROM results WHERE is_login = 1").fetchone()[0]
            successful_logins = cur.execute("SELECT COUNT(*) FROM results WHERE successful_creds IS NOT NULL AND successful_creds != ''").fetchone()[0]
            flagged = cur.execute("SELECT COUNT(*) FROM results WHERE is_flagged = 1").fetchone()[0]
        return {
            "total": total, "success": success, "failed": failed,
            "login_pages": login_pages, "successful_logins": successful_logins,
            "flagged": flagged,
        }

    def rescan_error_urls(self) -> list[str]:
        """URLs whose last scan ended in an error."""
        with self._thread_lock:
            rows = self.conn.execute("SELECT url FROM results WHERE status = 'Error'").fetchall()
        return [row[0] for row in rows]

    # --- sync updates (GUI routes / interactive flagging) ---
    def set_flagged(self, result_id: int, value: int):
        with self._thread_lock:
            self.conn.execute("UPDATE results SET is_flagged = ? WHERE id = ?", (value, result_id))
            self.conn.commit()

    def toggle_flag(self, result_id: int):
        with self._thread_lock:
            self.conn.execute("UPDATE results SET is_flagged = 1 - is_flagged WHERE id = ?", (result_id,))
            self.conn.commit()

    def toggle_login(self, result_id: int):
        with self._thread_lock:
            self.conn.execute("UPDATE results SET is_login = 1 - is_login WHERE id = ?", (result_id,))
            self.conn.commit()

    def set_note(self, result_id: int, note: str):
        with self._thread_lock:
            self.conn.execute("UPDATE results SET notes = ? WHERE id = ?", (note, result_id))
            self.conn.commit()

# --- Parsers & Data Loading ---
def load_fingerprint_database(file_path: str):
    """Loads technology fingerprints from a JSON file (new schema)."""
    global FINGERPRINT_DB
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if not isinstance(data, list):
                raise ValueError("fingerprints file must be a JSON array")
            FINGERPRINT_DB = data
        print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Loaded {len(FINGERPRINT_DB)} fingerprints from {file_path}.")
    except FileNotFoundError:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Fingerprint file not found: {file_path}. Technology detection will be limited.")
        FINGERPRINT_DB = []
    except Exception as e:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Failed to parse fingerprint file {file_path}: {e}. Technology detection disabled.")
        FINGERPRINT_DB = []

def load_credentials(file_path: str):
    """Loads fallback USERNAME:PASSWORD combinations from a file (one per line)."""
    global DEFAULT_CREDS
    DEFAULT_CREDS = []
    if not file_path or not os.path.exists(file_path):
        print(f"{Colors.YELLOW}[WARN]{Colors.ENDC} Fallback creds file not found or not specified.")
        return
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if ':' in line:
                DEFAULT_CREDS.append(line)
    print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Loaded {len(DEFAULT_CREDS)} fallback credentials from {file_path}.")

def load_default_creds(file_path: str):
    """Loads vendor/product/model-aware default creds JSON."""
    global DEFAULTS_DB
    DEFAULTS_DB = {}
    if not file_path or not os.path.exists(file_path):
        print(f"{Colors.YELLOW}[WARN]{Colors.ENDC} default_creds.json not provided. Using global creds list only.")
        return
    with open(file_path, "r", encoding="utf-8") as f:
        DEFAULTS_DB = json.load(f)
    print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Loaded default creds map for {len(DEFAULTS_DB)} vendors.")

def parse_nessus_xml(file_path: str) -> list:
    """Parses a Nessus XML v2 file."""
    urls = []
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
        for report_host in root.findall('Report/ReportHost'):
            host_ip = report_host.get('name')
            for item in report_host.findall('ReportItem'):
                svc = item.get('svc_name', '').lower()
                if svc in {'www', 'http', 'https'}:
                    port = item.get('port')
                    protocol = 'https' if 'ssl' in svc or port == '443' else 'http'
                    urls.append(f"{protocol}://{host_ip}:{port}")
        urls = sorted(set(urls))
        print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Parsed {len(urls)} unique URLs from Nessus: {file_path}")
    except (ET.ParseError, FileNotFoundError) as e:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Failed to parse Nessus file {file_path}: {e}")
    return urls

def parse_nmap_xml(file_path: str) -> list:
    """Parses an Nmap XML file."""
    urls = []
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
        for host in root.findall('host'):
            status = host.find('status')
            if status is None or status.get('state') != 'up':
                continue
            address_node = host.find('address')
            if address_node is None:
                continue
            address = address_node.get('addr')
            for port in host.findall('ports/port'):
                state = port.find('state')
                if state is None or state.get('state') != 'open':
                    continue
                service = port.find('service')
                portid = port.get('portid')
                svc_name = (service.get('name', '') if service is not None else '').lower()
                tunnel = (service.get('tunnel', '') if service is not None else '').lower()
                # Heuristics: prefer https for ssl tunnels, explicit https services, or port 443; otherwise http
                protocol = 'https' if (tunnel == 'ssl' or 'https' in svc_name or portid == '443') else 'http'
                urls.append(f"{protocol}://{address}:{portid}")
        urls = sorted(set(urls))
        print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Parsed {len(urls)} URLs from Nmap: {file_path}")
    except (ET.ParseError, AttributeError, FileNotFoundError) as e:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Failed to parse Nmap file {file_path}: {e}")
    return urls

def parse_scopecreep_export(file_path: str) -> list:
    """Parses a ScopeCreep CSV export."""
    urls = []
    try:
        with open(file_path, mode='r', encoding='utf-8') as infile:
            reader = csv.DictReader(infile)
            for row in reader:
                if 'url' in row and row['url']:
                    urls.append(row['url'].strip())
        urls = sorted(set(urls))
        print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Parsed {len(urls)} URLs from CSV: {file_path}")
    except (FileNotFoundError, Exception) as e:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Failed to parse CSV {file_path}: {e}")
    return urls

def parse_txt_file(file_path: str) -> list:
    """Parses a simple text file."""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            # Split on newlines and commas so mixed separators both work
            urls = [part.strip() for line in f for part in line.split(',') if part.strip()]
            urls = sorted(set(urls))
            print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Parsed {len(urls)} URLs from TXT: {file_path}")
            return urls
    except FileNotFoundError:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Input file not found: {file_path}")
        return []

# --- Fingerprinting helpers ---
def regex_match_ignorecase(pattern: str, text: str):
    """
    Perform case-insensitive regex search on text.

    Args:
        pattern: Regular expression pattern to search for
        text: Text to search in (None-safe)

    Returns:
        Match object if found, None otherwise (also returns None on regex errors)
    """
    try:
        return re.search(pattern, text or "", re.I)
    except re.error:
        return None


def get_header_value(headers: dict, name: str) -> str:
    """
    Get HTTP header value with case-insensitive key lookup.

    Args:
        headers: Dictionary of HTTP headers (None-safe)
        name: Header name to look up

    Returns:
        Header value as string, or empty string if not found
    """
    if not headers:
        return ""
    return headers.get(name.lower()) or headers.get(name) or ""


def check_version_in_range(version: str, version_range: str) -> bool:
    """
    Check if a version string falls within a specified range.

    Args:
        version: Version string to check (e.g., "1.2.3")
        version_range: Range specification (e.g., ">=1.0,<2.0")

    Returns:
        True if version is within range, False otherwise
    """
    if not version or not version_range:
        return False
    try:
        min_version, max_version = None, None
        for part in version_range.split(","):
            part = part.strip()
            if part.startswith(">="):
                min_version = pkg_version.parse(part[2:])
            elif part.startswith("<="):
                max_version = pkg_version.parse(part[2:])
            elif part.startswith(">"):
                min_version = pkg_version.parse(part[1:])
            elif part.startswith("<"):
                max_version = pkg_version.parse(part[1:])

        parsed_version = pkg_version.parse(version)
        if min_version and parsed_version < min_version:
            return False
        if max_version and parsed_version >= max_version:
            return False
        return True
    except Exception:
        return False

async def collect_artifacts(url: str, html_content: str, headers: dict, extra_paths: list[str] = None) -> dict:
    """
    Collect page artifacts for device fingerprinting.

    Gathers: headers, title, HTML content, HTTP Basic realm, meta tags,
    favicon hashes (mmh3), and optional probe path responses.

    Args:
        url: The page URL
        html_content: Already-loaded HTML content
        headers: HTTP response headers
        extra_paths: Optional list of paths to probe for fingerprinting

    Returns:
        Dict with keys: headers, title, html, realm, meta, favicon_hashes, path_matches
    """
    artifacts = {
        "headers": headers or {},
        "title": "",
        "html": html_content or "",
        "realm": "",
        "meta": {},
        "favicon_hashes": [],
        "path_matches": {}
    }

    # Extract title and meta tags from HTML
    try:
        title_match = re.search(r"<title[^>]*>(.*?)</title>", html_content or "", re.I | re.S)
        if title_match:
            artifacts["title"] = re.sub(r"\s+", " ", title_match.group(1)).strip()
        for meta_name, meta_content in re.findall(
            r'<meta[^>]+name=["\']([^"\']+)["\'][^>]+content=["\']([^"\']+)["\']',
            html_content or "", re.I
        ):
            artifacts["meta"][meta_name.lower()] = meta_content
    except Exception:
        pass

    # Collect realm, favicon, and probe paths via httpx
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=HTTPX_TIMEOUT_SECONDS, verify=False) as client:
            # HEAD request to augment headers and get realm
            try:
                head_response = await client.head(url)
                for header_name, header_value in head_response.headers.items():
                    artifacts["headers"].setdefault(header_name.lower(), header_value)
            except Exception:
                pass

            # Extract HTTP Basic Auth realm
            www_auth = artifacts["headers"].get("www-authenticate") or ""
            realm_match = re.search(r'realm="([^"]+)"', www_auth, re.I)
            artifacts["realm"] = realm_match.group(1) if realm_match else ""

            # Collect favicon candidates from HTML and default path
            favicon_paths = ["/favicon.ico"]
            for href in re.findall(
                r'<link[^>]+rel=[\'"][^\'"]*icon[^\'"]*[\'"][^>]*href=[\'"]([^\'"]+)[\'"]',
                html_content or "", re.I
            ):
                favicon_paths.append(href)

            # Hash each favicon for fingerprinting
            for favicon_path in set(favicon_paths):
                try:
                    favicon_response = await client.get(urljoin(url, favicon_path))
                    if favicon_response.status_code < 400 and favicon_response.headers.get("content-type", "").startswith("image"):
                        favicon_hash = mmh3.hash(favicon_response.content)
                        artifacts["favicon_hashes"].append(favicon_hash)
                except Exception as e:
                    logger.debug(f"Failed to fetch favicon {favicon_path}: {e}")

            # Probe optional extra paths for fingerprinting data
            if extra_paths:
                for probe_path in extra_paths:
                    try:
                        probe_response = await client.get(urljoin(url, probe_path))
                        if probe_response.status_code < 400 and probe_response.text:
                            artifacts["path_matches"][probe_path] = probe_response.text[:PATH_RESPONSE_MAX_BYTES]
                    except Exception as e:
                        logger.debug(f"Failed to probe path {probe_path}: {e}")
    except Exception as e:
        logger.debug(f"Error during artifact collection for {url}: {e}")

    return artifacts


def fingerprint_device(artifacts: dict, fingerprints: list) -> dict | None:
    """
    Match collected artifacts against fingerprint database to identify device.

    Args:
        artifacts: Dict from collect_artifacts() with headers, title, html, etc.
        fingerprints: List of fingerprint definitions to match against

    Returns:
        Dict with vendor, product, model, version, category, auth_type, name,
        confidence, matched_by - or None if no match found.
    """
    if not fingerprints:
        return None

    headers = {k.lower(): v for k, v in (artifacts.get("headers") or {}).items()}
    title = artifacts.get("title", "")
    html = artifacts.get("html", "")
    meta = artifacts.get("meta") or {}
    realm = artifacts.get("realm", "")
    favicon_hashes = set(artifacts.get("favicon_hashes") or [])
    path_responses = artifacts.get("path_matches") or {}

    best_match = None
    best_score = 0

    for fingerprint in fingerprints:
        evidence = fingerprint.get("evidence", {})
        score = 0
        matched_evidence = []
        evidence_types_matched = set()

        # Check header patterns
        for header_def in evidence.get("header", []):
            header_name = (header_def.get("header_name") or "").lower()
            pattern = header_def.get("pattern") or ""
            if header_name and regex_match_ignorecase(pattern, get_header_value(headers, header_name)):
                score += 15
                matched_evidence.append(f"header:{header_name}")
                evidence_types_matched.add("header")

        # Check realm patterns (strong indicator)
        for realm_def in evidence.get("realm", []):
            if regex_match_ignorecase(realm_def.get("pattern", ""), realm):
                score += 25
                matched_evidence.append("realm")
                evidence_types_matched.add("realm")

        # Check title patterns
        for title_def in evidence.get("title", []):
            if regex_match_ignorecase(title_def.get("pattern", ""), title):
                score += 10
                matched_evidence.append("title")
                evidence_types_matched.add("title")

        # Check HTML content patterns
        for html_def in evidence.get("html", []):
            if regex_match_ignorecase(html_def.get("pattern", ""), html):
                score += 10
                matched_evidence.append("html")
                evidence_types_matched.add("html")

        # Check meta tag patterns
        for meta_def in evidence.get("meta", []):
            meta_name = (meta_def.get("name") or "").lower()
            meta_pattern = meta_def.get("pattern", "")
            if regex_match_ignorecase(meta_pattern, meta.get(meta_name, "")):
                score += 15
                matched_evidence.append(f"meta:{meta_name}")
                evidence_types_matched.add("meta")

        # Check favicon hash (strong indicator)
        for expected_hash in evidence.get("favicon_mmh3", []):
            if expected_hash in favicon_hashes:
                score += 35
                matched_evidence.append(f"favicon:{expected_hash}")
                evidence_types_matched.add("favicon")

        # Check probe path patterns (strong indicator)
        path_texts = {}
        for path_def in evidence.get("paths", []):
            probe_path = path_def.get("path", "/")
            if probe_path in path_responses:
                response_text = path_responses[probe_path]
                if regex_match_ignorecase(path_def.get("pattern", ""), response_text):
                    score += 20
                    matched_evidence.append(f"path:{probe_path}")
                    evidence_types_matched.add("paths")
                path_texts[probe_path] = response_text

        if score == 0:
            continue

        # Check minimum score threshold from fingerprint definition
        min_score = fingerprint.get("min_score", 20)
        if score < min_score:
            continue

        # Require at least 2 different evidence types for reliability
        # Exception: realm, favicon, or paths alone are strong enough indicators
        strong_indicators = {"realm", "favicon", "paths"}
        has_strong_indicator = bool(evidence_types_matched & strong_indicators)
        if len(evidence_types_matched) < 2 and not has_strong_indicator:
            continue

        # Extract model and version information from matched patterns
        extracted_model, extracted_version = None, None
        extract_rules = fingerprint.get("extract") or {}

        for source in extract_rules.get("model", []):
            try:
                location, key, group = source.split(":")
                group = int(group)
                if location == "meta":
                    for meta_def in evidence.get("meta", []):
                        if (meta_def.get("name") or "").lower() == key:
                            match = regex_match_ignorecase(meta_def.get("pattern", ""), meta.get(key, ""))
                            if match:
                                extracted_model = match.group(group)
                                break
                    if extracted_model:
                        break
                elif location == "paths":
                    response_text = path_texts.get(key, "")
                    for path_def in evidence.get("paths", []):
                        if path_def.get("path") == key:
                            match = regex_match_ignorecase(path_def.get("pattern", ""), response_text)
                            if match:
                                extracted_model = match.group(group)
                                break
                    if extracted_model:
                        break
            except Exception:
                pass

        for source in extract_rules.get("version", []):
            try:
                location, key, group = source.split(":")
                group = int(group)
                if location == "meta":
                    for meta_def in evidence.get("meta", []):
                        if (meta_def.get("name") or "").lower() == key:
                            match = regex_match_ignorecase(meta_def.get("pattern", ""), meta.get(key, ""))
                            if match:
                                extracted_version = match.group(group)
                                break
                    if extracted_version:
                        break
                elif location == "paths":
                    response_text = path_texts.get(key, "")
                    for path_def in evidence.get("paths", []):
                        if path_def.get("path") == key:
                            match = regex_match_ignorecase(path_def.get("pattern", ""), response_text)
                            if match:
                                extracted_version = match.group(group)
                                break
                    if extracted_version:
                        break
            except Exception:
                pass

        # Update best match if this fingerprint has higher score
        if score > best_score:
            best_score = score
            best_match = {
                "name": fingerprint.get("name") or fingerprint.get("product") or "Unknown",
                "vendor": fingerprint.get("vendor"),
                "product": fingerprint.get("product"),
                "model": extracted_model,
                "version": extracted_version,
                "category": fingerprint.get("category"),
                "auth_type": fingerprint.get("auth_type") or "form",
                "confidence": score,
                "matched_by": matched_evidence
            }

    return best_match


def pick_creds_for(detection: dict, defaults_db: dict, global_fallback: list[str]) -> tuple:
    """
    Select appropriate credentials based on device fingerprint detection.

    Args:
        detection: Device fingerprint result from fingerprint_device()
        defaults_db: Vendor/product/model credential database
        global_fallback: List of fallback credentials to use if no match

    Returns:
        Tuple of (auth_type, creds_list, form_overrides or None)
    """
    # Use built-in fallback if no user-provided creds
    effective_fallback = global_fallback if global_fallback else BUILTIN_FALLBACK_CREDS

    if not detection or not defaults_db:
        return ("form", effective_fallback, None)

    vendor_creds = defaults_db.get(detection.get("vendor") or "", {})
    product_creds = vendor_creds.get(detection.get("product") or "", {})

    model_key = detection.get("model") or "*"
    candidates = []
    if model_key in product_creds:
        candidates.append(product_creds[model_key])
    if "*" in product_creds:
        candidates.append(product_creds["*"])

    detected_version = detection.get("version")
    selected_creds = None

    for candidate in candidates:
        version_range = candidate.get("version_range")
        if not version_range or check_version_in_range(detected_version, version_range):
            selected_creds = candidate
            break

    if not selected_creds and candidates:
        selected_creds = candidates[0]

    if not selected_creds:
        return ("form", effective_fallback, None)

    return (
        selected_creds.get("auth_type", "form"),
        selected_creds.get("creds", []) or effective_fallback,
        selected_creds.get("form")
    )

# --- Auth / Login Routines ---
async def try_basic_auth(url, context, creds_list, output_dir, base_filename, nav_timeout_ms):
    """Try HTTP Basic credentials by spinning a temporary context with http_credentials. Returns (cred, new_url, screenshot_path) or (None,None,None)."""
    if not creds_list:
        return None, None, None
    for cred in creds_list:
        try:
            user, pwd = cred.split(":", 1)
        except ValueError:
            continue
        tmp_ctx = await context.browser.new_context(
            http_credentials={"username": user, "password": pwd},
            viewport=context.viewport_size, user_agent=context.user_agent,
            ignore_https_errors=True
        )
        page = await tmp_ctx.new_page()
        success_dir = os.path.join(output_dir, "successful_logins")
        os.makedirs(success_dir, exist_ok=True)
        safe_creds = cred.replace(':', '_').replace('/', '_').replace('\\', '_')
        success_screenshot_path = os.path.join(success_dir, f"{base_filename}_SUCCESS_{safe_creds}.png")
        try:
            r = await page.goto(url, timeout=nav_timeout_ms, wait_until="domcontentloaded")
            try:
                await page.wait_for_load_state('networkidle', timeout=min(15000, nav_timeout_ms))
            except PlaywrightTimeoutError:
                pass
            if r and r.status != 401:
                await page.screenshot(path=success_screenshot_path, full_page=False)
                acc_url = page.url
                await tmp_ctx.close()
                print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Successful BASIC auth with {user}:{'*'*len(pwd)}")
                return cred, acc_url, success_screenshot_path
        except Exception:
            pass
        try:
            await tmp_ctx.close()
        except Exception:
            pass
    return None, None, None

async def try_default_credentials(scope, page, output_dir, base_filename, creds_list=None, form_overrides=None, max_tries=None):
    """
    Attempts to log in using provided credentials within a given scope (page or frame).

    Args:
        scope: Playwright page or frame to search for login form
        page: The main page object (for URL checking and screenshots)
        output_dir: Directory to save success screenshots
        base_filename: Base name for screenshot files
        creds_list: List of "username:password" strings to try
        form_overrides: Optional dict with custom selectors for username/password/submit
        max_tries: Maximum number of credential attempts (None = try all)

    Returns:
        Tuple of (successful_credential, final_url) or (None, None) if no success
    """
    if not creds_list:
        return None, None

    attempts_made = 0
    print(f"{Colors.BLUE}[AUTH]{Colors.ENDC} Attempting default credentials on {page.url}...")

    # Set up form element locators using constants or overrides
    if form_overrides:
        username_locator = scope.locator(form_overrides.get("username_selector", USERNAME_FIELD_SELECTOR))
        password_locator = scope.locator(form_overrides.get("password_selector", PASSWORD_FIELD_SELECTOR))
        submit_selector = form_overrides.get("submit_selector")
        if submit_selector:
            login_button = scope.locator(submit_selector).first
        else:
            login_button = scope.locator('button, input[type="submit"], [role="button"]').filter(has_text=SUBMIT_BUTTON_PATTERN).first
    else:
        username_locator = scope.locator(USERNAME_FIELD_SELECTOR)
        password_locator = scope.locator(PASSWORD_FIELD_SELECTOR)
        login_button = scope.locator('button, input[type="submit"], [role="button"]').filter(has_text=SUBMIT_BUTTON_PATTERN).first

    # Fallback submit button if no text match
    async def get_submit_button():
        if await login_button.count() > 0:
            return login_button
        form_submit = scope.locator('form button, form input[type="submit"]').first
        if await form_submit.count() > 0:
            return form_submit
        any_button = scope.locator('button:visible, input[type="submit"]:visible').first
        return any_button

    initial_url = page.url
    initial_host = urlparse(initial_url).netloc.lower()

    def is_auth_url(url: str) -> bool:
        """Check if URL path indicates an auth/login flow (uses module constants)."""
        parsed = urlparse(url)
        path = parsed.path.lower()
        query = parsed.query.lower()
        # Check path patterns
        for pattern in AUTH_URL_PATH_PATTERNS:
            if pattern in path or pattern.replace("/", "") in path:
                return True
        # Check query parameters
        if any(keyword in query for keyword in AUTH_URL_QUERY_KEYWORDS):
            return True
        return False

    for cred in creds_list:
        if max_tries and attempts_made >= max_tries:
            break
        attempts_made += 1
        try:
            username, password = cred.split(':', 1)
        except ValueError:
            continue

        print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Trying {username}:{'*' * min(len(password), 4)}...")

        try:
            actual_submit = await get_submit_button()

            # Multi-step if we have username but not password visible
            if await username_locator.count() > 0 and await password_locator.count() == 0:
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Detected multi-step login. Entering username...")
                await username_locator.first.fill(username)
                await actual_submit.click()
                await page.wait_for_timeout(MULTI_STEP_WAIT_MS)
                password_locator = scope.locator(PASSWORD_FIELD_SELECTOR)
                if await password_locator.count() > 0:
                    await password_locator.first.fill(password)
                    actual_submit = await get_submit_button()
                    await actual_submit.click()
                else:
                    print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} No password field appeared (SSO flow?)")
                    continue
            else:
                # Standard username + password visible
                if await username_locator.count() > 0:
                    await username_locator.first.wait_for(state="visible", timeout=ELEMENT_VISIBLE_TIMEOUT_MS)
                    await username_locator.first.fill(username)
                if await password_locator.count() > 0:
                    await password_locator.first.wait_for(state="visible", timeout=ELEMENT_VISIBLE_TIMEOUT_MS)
                    await password_locator.first.fill(password)
                await actual_submit.click()
        except (PlaywrightError, PlaywrightTimeoutError) as e:
            print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Could not complete login attempt for {username}: {str(e).splitlines()[0]}")
            continue

        # Check success with STRICT validation
        try:
            try:
                await page.wait_for_load_state('networkidle', timeout=POST_LOGIN_NETWORK_IDLE_MS)
            except PlaywrightTimeoutError:
                pass

            await page.wait_for_timeout(POST_LOGIN_WAIT_MS)

            current_url = page.url
            current_path = urlparse(current_url).path.lower()

            # REJECT: URL is still in an auth flow (login, verify, 2fa, etc.)
            if is_auth_url(current_url):
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} URL indicates auth flow ({current_path}) - not successful")
                continue

            # REJECT: Different domain entirely (OAuth redirect)
            current_host = urlparse(current_url).netloc.lower()
            if current_host != initial_host:
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Redirected to different domain ({current_host}) - not successful")
                continue

            # Get page text for checking success/failure indicators
            page_text = ""
            try:
                page_text = await page.inner_text('body', timeout=2000)
                page_text = page_text.lower()
            except Exception as e:
                logger.debug(f"Could not extract page text: {e}")

            # REJECT: Page contains error messages (uses module constants)
            if any(err in page_text for err in LOGIN_ERROR_KEYWORDS):
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Login failed for {username} (error in page text)")
                continue

            # REJECT: Page still has login/auth related content (uses module constants)
            if any(kw in page_text for kw in STILL_IN_AUTH_KEYWORDS):
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Page still shows auth content - not successful")
                continue

            # REJECT: Still has visible password or email fields
            has_auth_fields = await page.locator(VISIBLE_AUTH_FIELDS_SELECTOR).count() > 0
            if has_auth_fields:
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Page still has auth input fields - not successful")
                continue

            # SUCCESS: Must have explicit success indicators in page (uses module constants)
            has_success_indicator = any(kw in page_text for kw in LOGIN_SUCCESS_KEYWORDS)

            if has_success_indicator:
                print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Successful login with {username}! URL: {page.url}")
                success_dir = os.path.join(output_dir, "successful_logins")
                os.makedirs(success_dir, exist_ok=True)
                safe_creds = cred.replace(':', '_').replace('/', '_').replace('\\', '_')
                success_screenshot_path = os.path.join(success_dir, f"{base_filename}_SUCCESS_{safe_creds}.png")
                await page.screenshot(path=success_screenshot_path, full_page=False)
                return cred, page.url
            else:
                print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} No success indicators found for {username}")

        except (PlaywrightError, PlaywrightTimeoutError) as e:
            print(f"{Colors.YELLOW}[AUTH]{Colors.ENDC} Post-login check failed for {username}: {str(e).splitlines()[0]}")

    return None, None

async def find_and_interact_with_login_form(page, output_dir, base_filename, creds_list=None, form_overrides=None, max_tries=None):
    """
    Actively looks for login pages (including modals, iframes, and multi-step forms),
    and if found, tries default credentials.

    Detection methods:
    1. Visible password field
    2. SSO provider buttons (Google, Facebook, Microsoft, etc.)
    3. Login-related headings with input fields
    4. Multi-step forms (email + Next button)
    5. URL/Title keyword matching
    6. OAuth consent page detection
    7. CAPTCHA detection (marks as login but skips credential testing)

    Returns:
        Tuple of (is_login_page_found, path_to_login_screenshot, successful_credentials, final_url_after_login)
    """

    async def check_scope_for_login(scope, context_message, page_obj):
        """
        Check if a scope (page or frame) contains a login form.

        Detection priority:
        1. Password field (most reliable)
        2. SSO provider buttons (Google, Microsoft, etc.)
        3. OAuth consent/authorization pages
        4. Login headings with input fields (narrowed scope - no div/span)
        5. Multi-step form (email + Next button)
        6. URL/Title keyword matching
        7. CAPTCHA presence (login page but skip cred testing)
        """
        detection_method = None
        has_captcha = False

        try:
            # 1. Password field detection (most reliable indicator)
            if await scope.locator(f'{PASSWORD_FIELD_SELECTOR}:visible').count() > 0:
                detection_method = "password field"

            # 2. SSO provider button detection (expanded list)
            if not detection_method:
                sso_button_locator = scope.locator('button, a, [role="button"]').filter(has_text=SSO_PROVIDER_PATTERN)
                if await sso_button_locator.count() > 0:
                    detection_method = "SSO button"

            # 3. OAuth consent/authorization page detection
            if not detection_method:
                try:
                    current_url = (scope.url or "").lower()
                    if any(p in current_url for p in ["/authorize", "/consent", "/permissions", "/oauth"]):
                        if await scope.locator('button:visible, [role="button"]:visible').count() > 0:
                            detection_method = "OAuth consent"
                except Exception:
                    pass

            # 4. Login heading detection (narrowed to semantic elements only - no div/span)
            if not detection_method:
                # Only check heading elements and form-related containers for reliability
                heading_locator = scope.locator('h1, h2, h3, legend, label, [role="heading"]').filter(has_text=LOGIN_HEADING_PATTERN)
                if await heading_locator.count() > 0 and await scope.locator('input:visible').count() > 0:
                    detection_method = "heading + input"

            # 5. Multi-step form detection (email/username + Next button, no password visible)
            if not detection_method:
                username_locator = scope.locator('input[type="email"]:visible, input[type="text"][name*="user" i]:visible, input[aria-label*="email" i]:visible')
                next_button_locator = scope.locator('button, [role="button"]').filter(has_text=NEXT_BUTTON_PATTERN)
                if await username_locator.count() > 0 and await next_button_locator.count() > 0:
                    if await scope.locator(f'{PASSWORD_FIELD_SELECTOR}:visible').count() == 0:
                        detection_method = "multi-step form"

            # 5b. Modal/dialog form detection (JS login modals: localized inputs & buttons)
            # Require a continue/submit-style button so newsletter/search dialogs don't match
            if not detection_method:
                try:
                    dialog = page_obj.locator('[role="dialog"]:visible, [aria-modal="true"]:visible').first
                    if await dialog.count() > 0:
                        dlg_inputs = dialog.locator(
                            'input[type="text"]:visible, input[type="email"]:visible, '
                            'input[type="tel"]:visible, input:not([type]):visible'
                        )
                        dlg_next = dialog.locator('button, [role="button"], input[type="submit"]').filter(has_text=NEXT_BUTTON_PATTERN)
                        if await dlg_inputs.count() > 0 and await dlg_next.count() > 0:
                            detection_method = "modal dialog form"
                except (PlaywrightError, PlaywrightTimeoutError):
                    pass

            # 6. URL/Title keyword matching
            if not detection_method:
                try:
                    page_title = (await page_obj.title()).lower()
                except Exception:
                    page_title = ""
                try:
                    current_url = (scope.url or "").lower()
                except Exception:
                    current_url = ""
                if any(k in current_url for k in LOGIN_URL_KEYWORDS) or any(k in page_title for k in LOGIN_URL_KEYWORDS):
                    if await scope.locator('input:visible').count() > 0:
                        detection_method = "URL/Title keyword"

            # 7. CAPTCHA detection (if login detected, check for CAPTCHA)
            if detection_method:
                try:
                    page_html = await page_obj.content()
                    page_html_lower = page_html.lower()
                    if any(indicator in page_html_lower for indicator in CAPTCHA_INDICATORS):
                        has_captcha = True
                        print(f"{Colors.YELLOW}[LOGIN]{Colors.ENDC} CAPTCHA detected - skipping credential testing")
                except Exception:
                    pass

        except (PlaywrightError, PlaywrightTimeoutError):
            pass

        if detection_method:
            print(f"{Colors.YELLOW}[LOGIN]{Colors.ENDC} Login form detected ({detection_method}) {context_message} on {page_obj.url}.")
            login_dir = os.path.join(output_dir, "login_forms")
            os.makedirs(login_dir, exist_ok=True)
            login_screenshot_path = os.path.join(login_dir, f"{base_filename}_login.png")
            await page_obj.screenshot(path=login_screenshot_path, full_page=False)

            # Skip credential testing if CAPTCHA is present
            if has_captcha:
                return True, login_screenshot_path, None, None

            successful_creds, final_url = await try_default_credentials(
                scope, page_obj, output_dir, base_filename,
                creds_list=creds_list, form_overrides=form_overrides, max_tries=max_tries
            )
            return True, login_screenshot_path, successful_creds, final_url

        return False, None, None, None

    try:
        # Dismiss cookie consent banners first
        try:
            cookie_button = page.locator(
                '[aria-label*="cookie" i] button, [role="dialog"] button, div[id*="cookie" i] button'
            ).filter(has_text=COOKIE_ACCEPT_PATTERN).first
            await cookie_button.click(timeout=COOKIE_BANNER_TIMEOUT_MS)
            print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Clicked a cookie banner.")
            await page.wait_for_timeout(1000)
        except (PlaywrightError, PlaywrightTimeoutError):
            pass

        # Initial scan of page and all iframes
        all_scopes = [page] + page.frames
        for scope_index, scope in enumerate(all_scopes):
            context = "on main page" if scope_index == 0 else f"in iframe {scope_index}"
            found, path, creds, final_url = await check_scope_for_login(scope, f"{context} on initial load", page)
            if found:
                return found, path, creds, final_url

        # Click obvious login links/buttons across main page and iframes
        scopes_for_click = [("on main page", page)] + [(f"in iframe {idx}", fr) for idx, fr in enumerate(page.frames)]
        for scope_label, click_scope in scopes_for_click:
            try:
                # Primary: elements with visible text matching login terms
                primary = click_scope.locator('a, button, [role="button"]').filter(has_text=LOGIN_ACTION_PATTERN)
                # Inputs with login value labels
                value_inputs = click_scope.locator('input[type="submit"][value*="login" i], input[type="button"][value*="login" i], input[value*="logon" i], input[value*="sign in" i]')
                # Links with login-ish hrefs
                href_links = click_scope.locator('a[href*="login" i], a[href*="signin" i], a[href*="logon" i], a[href*="auth" i]')

                candidate_sets = [primary, value_inputs, href_links]
                candidate_groups = []
                for cand in candidate_sets:
                    count = await cand.count()
                    candidate_groups.append([cand.nth(i) for i in range(min(count, 4))])

                # Elements of any tag whose aria-label matches the login action pattern
                # (JS-driven sites often put the login entry on divs/spans with no href)
                aria_matches = []
                aria_all = click_scope.locator('[aria-label]')
                aria_count = await aria_all.count()
                for ai in range(min(aria_count, 60)):
                    aria_el = aria_all.nth(ai)
                    try:
                        label = await aria_el.get_attribute("aria-label", timeout=500)
                    except (PlaywrightError, PlaywrightTimeoutError):
                        continue
                    if label and LOGIN_ACTION_PATTERN.search(label):
                        aria_matches.append(aria_el)
                    if len(aria_matches) >= 4:
                        break
                candidate_groups.append(aria_matches)

                for group in candidate_groups:
                    for login_element in group:
                        try:
                            await login_element.wait_for(state="visible", timeout=2000)
                        except PlaywrightTimeoutError:
                            continue
                        print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Clicking potential login element {scope_label}...")
                        try:
                            await login_element.click(timeout=3000)
                        except (PlaywrightError, PlaywrightTimeoutError) as e:
                            print(f"{Colors.YELLOW}[WARN]{Colors.ENDC} Click failed; trying next. Error: {str(e).splitlines()[0]}")
                            continue

                        # Wait for modal or navigation
                        try:
                            modal = page.locator('[role="dialog"], [aria-modal="true"]').first
                            await modal.wait_for(state='visible', timeout=MODAL_APPEAR_TIMEOUT_MS)
                            await page.wait_for_timeout(1000)
                            print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Detected a modal dialog after click.")
                        except PlaywrightTimeoutError:
                            try:
                                await page.wait_for_load_state('networkidle', timeout=NETWORK_IDLE_TIMEOUT_MS)
                            except PlaywrightTimeoutError:
                                pass

                        all_scopes_after_click = [page] + page.frames
                        for scope_idx, current_scope in enumerate(all_scopes_after_click):
                            ctx = "on main page" if scope_idx == 0 else f"in iframe {scope_idx}"
                            found, path, creds, final_url = await check_scope_for_login(current_scope, f"{ctx} after click", page)
                            if found:
                                return found, path, creds, final_url
            except Exception:
                continue
    except Exception as e:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Critical error during login interaction: {e.__class__.__name__} - {str(e).splitlines()[0]}")

    return False, None, None, None

# --- Capture & Save ---
@dataclass(frozen=True)
class ScanConfig:
    """Per-scan options drilled through process_url / scrape_and_save."""
    output_dir: str
    delay: int = 0
    retries: int = 1
    nav_timeout_ms: int = 60000
    extra_probe_paths: list = field(default_factory=list)
    max_default_tries: int = 5
    try_default_creds: bool = False

    @classmethod
    def from_args(cls, args) -> "ScanConfig":
        return cls(
            output_dir=args.output,
            delay=args.delay,
            retries=args.retries,
            nav_timeout_ms=args.nav_timeout,
            extra_probe_paths=args.probe_paths,
            max_default_tries=args.max_default_tries,
            try_default_creds=getattr(args, 'try_default_creds', False),
        )

async def scrape_and_save(page, url: str, base_filename: str, store: ResultStore, headers,
                          context, detected, auth_type: str, target_creds: list[str], form_overrides: dict|None, config: ScanConfig):
    """Takes screenshot/HTML, tries login (form first, then basic if indicated), fingerprints (provided), and updates DB."""
    output_dir = config.output_dir
    initial_screenshot_path = os.path.join(output_dir, f"{base_filename}.png")

    # Try to find & login via form first (if any creds)
    is_login, login_screenshot_path, successful_creds, final_url_after_login = await find_and_interact_with_login_form(
        page, output_dir, base_filename, creds_list=target_creds, form_overrides=form_overrides, max_tries=config.max_default_tries
    )

    # If not successful and BASIC is indicated, try BASIC auth explicitly
    basic_success_path = None
    if not successful_creds and auth_type == "basic" and target_creds:
        cred, acc_url, basic_success_path = await try_basic_auth(url, context, target_creds, output_dir, base_filename, config.nav_timeout_ms)
        if cred:
            successful_creds = cred
            final_url_after_login = acc_url
            is_login = True

    # If no login form was found at all, still grab an initial screenshot
    final_screenshot_path = login_screenshot_path or initial_screenshot_path
    if not login_screenshot_path and not basic_success_path:
        try:
            await page.screenshot(path=initial_screenshot_path, full_page=False)
        except Exception:
            pass

    # Prefer the BASIC success screenshot if present, else prefer the post-login success in find_and_interact
    if successful_creds:
        safe_creds = successful_creds.replace(':', '_').replace('/', '_').replace('\\', '_')
        success_dir = os.path.join(output_dir, "successful_logins")
        os.makedirs(success_dir, exist_ok=True)
        success_path = os.path.join(success_dir, f"{base_filename}_SUCCESS_{safe_creds}.png")
        if os.path.exists(success_path):
            final_screenshot_path = success_path
        elif basic_success_path and os.path.exists(basic_success_path):
            final_screenshot_path = basic_success_path

    html_path = os.path.join(output_dir, f"{base_filename}.html")
    try:
        html_content = await page.content()
    except Exception:
        html_content = ""
    try:
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    except Exception:
        pass

    # Persist detection info (pretty string)
    tech_info = detected or {}
    # Provide a clean display name
    display_name = None
    if tech_info:
        parts = [tech_info.get("vendor"), tech_info.get("product"), tech_info.get("model"), tech_info.get("version")]
        display_name = " ".join([p for p in parts if p]) or tech_info.get("name") or "Unknown"
        tech_info["display"] = display_name

    final_url = final_url_after_login or page.url

    await store.write_success(url, final_url, final_screenshot_path, html_path,
                              1 if is_login or successful_creds else 0, tech_info, successful_creds)
    print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Data captured for {url}")

# --- Per-URL orchestration ---
async def process_url(url: str, context, config: ScanConfig, store: ResultStore):
    """Full process for a single URL with retries."""
    base_filename = sanitize_filename(url)
    last_error = ""

    for attempt in range(config.retries + 1):
        page = None
        response = None
        try:
            page = await context.new_page()
            if attempt > 0:
                print(f"{Colors.YELLOW}[RETRY]{Colors.ENDC} Retrying {url} (Attempt {attempt + 1}/{config.retries + 1})...")
            else:
                print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Trying {url}...")

            # Navigate
            response = await page.goto(url, timeout=config.nav_timeout_ms, wait_until='domcontentloaded')
            try:
                await page.wait_for_load_state('networkidle', timeout=min(15000, config.nav_timeout_ms))
            except PlaywrightTimeoutError:
                pass

            # Loading screens
            loading_indicator = page.locator(':text-matches("loading|please wait|verifying|checking your browser|just a moment", "i")')
            try:
                if await loading_indicator.is_visible(timeout=2000):
                    print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Loading screen detected. Waiting...")
                    await loading_indicator.wait_for(state="hidden", timeout=30000)
                    try:
                        await page.wait_for_load_state('networkidle', timeout=5000)
                    except PlaywrightTimeoutError:
                        pass
            except PlaywrightTimeoutError:
                pass
            except Exception:
                pass

            headers = {}
            if response:
                try:
                    headers = {k.lower(): v for k, v in (await response.all_headers()).items()}
                except Exception:
                    headers = {}

            if config.delay > 0:
                await page.wait_for_timeout(config.delay * 1000)

            # Acquire HTML, collect artifacts and fingerprint
            try:
                html_content = await page.content()
            except Exception:
                html_content = ""

            artifacts = await collect_artifacts(url, html_content, headers, extra_paths=config.extra_probe_paths)
            detected = fingerprint_device(artifacts, FINGERPRINT_DB) or {}
            if detected:
                print(f"{Colors.BLUE}[TECH]{Colors.ENDC} Detected: {detected.get('vendor')} {detected.get('product')} {detected.get('model')} {detected.get('version')} (auth={detected.get('auth_type')}, conf={detected.get('confidence')}) via {detected.get('matched_by')}")

            # Choose creds for detected device (only if fingerprinted OR try_default_creds enabled)
            if detected or config.try_default_creds:
                auth_type, target_creds, form_overrides = pick_creds_for(detected, DEFAULTS_DB, DEFAULT_CREDS)
            else:
                # Non-fingerprinted site and default creds disabled - skip credential attempts
                auth_type, target_creds, form_overrides = ("form", [], None)

            await scrape_and_save(page, url, base_filename, store, headers,
                                  context, detected, auth_type, target_creds, form_overrides, config)
            return True

        except Exception as e:
            last_error = f"Could not process {url}: {e}".splitlines()[0]
            if attempt < config.retries:
                await asyncio.sleep(min(2 ** attempt, 10))
            continue
        finally:
            try:
                if page and not page.is_closed():
                    await page.close()
            except Exception:
                pass

    print(f"{Colors.RED}[ERROR]{Colors.ENDC} {last_error}")
    await store.write_error(url, last_error)
    return False

# --- Reporting & Interactive Functions ---
def interactive_flagging(db_path: str):
    """Starts an interactive session to flag results for the curated report."""
    store = ResultStore.open(db_path)
    results = store.flaggable_results()
    if not results:
        print(f"{Colors.YELLOW}No successful screenshots to flag.{Colors.ENDC}")
        store.close()
        return

    print(f"\n--- {Colors.BLUE}Interactive Flagging Mode{Colors.ENDC} ---")
    print("For each URL, enter 'y' to flag, 'n' to skip, or 'q' to quit.")

    for res in results:
        print(f"\nURL: {Colors.GREEN}{res['url']}{Colors.ENDC}")
        print(f"Screenshot: {res['screenshot_path']}")

        while True:
            choice = input("Flag this item? (y/n/q): ").lower()
            if choice == 'y':
                store.set_flagged(res['id'], 1)
                print(f"{Colors.GREEN}Flagged!{Colors.ENDC}")
                break
            elif choice == 'n':
                break
            elif choice == 'q':
                print("Quitting interactive session.")
                store.close()
                return
            else:
                print("Invalid choice. Please enter 'y', 'n', or 'q'.")
    store.close()
    print("\nFlagging complete.")

def generate_html_report(db_path: str, output_dir: str):
    """Generates a detailed HTML report from the database (successful logins are RED)."""
    report_path = os.path.join(output_dir, "report.html")
    store = ResultStore.open(db_path)
    success_results = store.query("status = 'Success'", "successful_creds DESC, is_login DESC, url")
    failed_results = store.failed_results()
    store.close()

    html_content = f"""
    <!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Snapback.py Report</title>
    <style>
        body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background-color:#f4f7f9;color:#333;margin:0;padding:20px}}
        h1,h2{{color:#2c3e50;border-bottom:2px solid #3498db;padding-bottom:10px}}
        .container{{max-width:1200px;margin:auto}}
        .gallery {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(350px, 1fr)); gap: 20px; }}
        .card{{background-color:#fff;border-radius:8px;box-shadow:0 4px 8px rgba(0,0,0,0.1);margin-bottom:20px;overflow:hidden; display: flex; flex-direction: column;}}
        .card.is-login{{border:2px solid #f39c12}}
        .card.is-success{{border:3px solid #e74c3c;}} /* RED for successful login */
        .card-img-container {{ height: 250px; background-color: #ecf0f1; overflow: hidden; }}
        .card img{{width: 100%; height: 100%; object-fit: cover; display: block; }}
        .card-content{{padding:15px; flex-grow: 1;}}
        .card-title{{font-size: 1.1em; font-weight: bold; margin-bottom: 10px; word-break: break-all;}}
        .card-title a{{color: #3498db; text-decoration:none;}}
        .card-details{{font-size: 0.9em; margin-top: 10px; background-color:#f8f9fa; padding: 10px; border-radius: 4px;}}
        .card-details div{{ margin-bottom: 5px; }}
        .card-details strong{{ color: #555; }}
        .success-creds{{ color: #e74c3c; font-weight: bold; }} /* RED label */
        .failed-list li{{background-color:#e74c3c;color:#fff;padding:10px;border-radius:4px;margin-bottom:5px;list-style:none; word-break: break-all;}}
        .failed-list code{{background-color:#c0392b;display:block;padding:5px;margin-top:5px;border-radius:3px;white-space:pre-wrap}}
    </style></head><body><div class="container"><h1>Snapback.py Scan Report</h1><h2>Successful Screenshots ({len(success_results)})</h2><div class="gallery">
    """

    for res in success_results:
        b64_image = ""
        try:
            if res['screenshot_path'] and os.path.exists(res['screenshot_path']):
                with open(res['screenshot_path'], "rb") as image_file:
                    b64_image = base64.b64encode(image_file.read()).decode('utf-8')
        except (TypeError, FileNotFoundError):
            b64_image = ""

        card_class = "card"
        if res['successful_creds']:
            card_class += " is-success"
        elif res['is_login']:
            card_class += " is-login"

        success_indicator = f"&#128293; <span class='success-creds'>Logged in: {res['successful_creds']}</span>" if res['successful_creds'] else ""
        login_indicator = "&#128273; Login" if (res['is_login'] and not res['successful_creds']) else ""
        flag_indicator = "&#128681; Flagged" if res['is_flagged'] else ""

        display_url = res['final_url'] if res['final_url'] else res['url']

        tech_html = ""
        tech_info = ResultStore.decode_technology(res['technology'])
        if tech_info:
            label = tech_info.get("display") or tech_info.get("name") or "N/A"
            tech_html += f"<div><strong>Technology:</strong> {label}</div>"

        notes_html = f"<div><strong>Notes:</strong> {res['notes']}</div>" if res['notes'] else ""

        html_content += f'''
        <div class="{card_class}">
            <div class="card-img-container">
                <img src="data:image/png;base64,{b64_image}" alt="Screenshot for {res['url']}" onerror="this.style.display='none'">
            </div>
            <div class="card-content">
                <div class="card-title"><a href="{display_url}" target="_blank">{display_url}</a></div>
                <div class="card-details">
                    <div><strong>Status:</strong> {success_indicator or login_indicator or "Success"} {flag_indicator}</div>
                    <div><strong>Original URL:</strong> {res['url']}</div>
                    {tech_html}
                    {notes_html}
                </div>
            </div>
        </div>'''

    html_content += f'</div><h2>Failed Attempts ({len(failed_results)})</h2><ul class="failed-list">'
    for res in failed_results:
        html_content += f"<li>{res['url']} - <strong>{res['status']}</strong><code>{res['notes']}</code></li>"
    html_content += "</ul></div></body></html>"

    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    print(f"\n{Colors.GREEN}[REPORT]{Colors.ENDC} HTML report generated at {report_path}.")

def export_curated_report(db_path: str, output_dir: str):
    """Exports flagged items into a ZIP archive."""
    zip_path = os.path.join(output_dir, "curated_report.zip")
    store = ResultStore.open(db_path)
    flagged_items = store.flagged_results()
    store.close()

    if not flagged_items:
        print(f"{Colors.YELLOW}[WARNING]{Colors.ENDC} No flagged items found to export.")
        return

    print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Exporting {len(flagged_items)} flagged items to {zip_path}...")
    with zipfile.ZipFile(zip_path, 'w') as zf:
        for item in flagged_items:
            if item['screenshot_path'] and os.path.exists(item['screenshot_path']):
                zf.write(item['screenshot_path'], arcname=os.path.basename(item['screenshot_path']))
            if item['html_path'] and os.path.exists(item['html_path']):
                zf.write(item['html_path'], arcname=os.path.basename(item['html_path']))
    print(f"{Colors.GREEN}[SUCCESS]{Colors.ENDC} Curated report exported.")

# --- GUI / Web Server Functions ---
app_args = None  # Global variable to hold command-line args for the GUI

def run_gui(output_dir, db_path, args):
    """Starts the Flask web server to serve the interactive GUI (successful logins are RED)."""
    global app_args
    app_args = args

    if Flask is None:
        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Flask is not installed. Please run 'pip install Flask' to use the GUI.")
        return

    app = Flask(__name__)
    app.config['DB_PATH'] = os.path.abspath(db_path)
    app.config['OUTPUT_DIR'] = os.path.abspath(output_dir)
    store = ResultStore.open(db_path)

    @app.route('/')
    def index():
        return render_template_string(GUI_TEMPLATE)

    @app.route('/screenshots/<path:filename>')
    def serve_screenshot(filename):
        return send_from_directory(app.config['OUTPUT_DIR'], filename)

    @app.route('/login_forms/<path:filename>')
    def serve_login_screenshot(filename):
        return send_from_directory(os.path.join(app.config['OUTPUT_DIR'], 'login_forms'), filename)

    @app.route('/successful_logins/<path:filename>')
    def serve_success_screenshot(filename):
        return send_from_directory(os.path.join(app.config['OUTPUT_DIR'], 'successful_logins'), filename)

    @app.route('/api/results')
    def get_results():
        results = store.successful_results()

        processed_results = []
        for row in results:
            row_dict = dict(row)
            if row_dict.get('screenshot_path'):
                path_str = row_dict['screenshot_path'].replace('\\', '/')
                filename = os.path.basename(path_str)
                if 'successful_logins/' in path_str:
                    row_dict['display_path'] = f"/successful_logins/{filename}"
                elif 'login_forms/' in path_str:
                    row_dict['display_path'] = f"/login_forms/{filename}"
                else:
                    row_dict['display_path'] = f"/screenshots/{filename}"
            else:
                row_dict['display_path'] = ''
            processed_results.append(row_dict)
        return jsonify(processed_results)

    @app.route('/api/status')
    def get_status():
        return jsonify(SCAN_STATUS)

    @app.route('/api/stats')
    def get_stats():
        """Return statistics about scan results."""
        return jsonify(store.stats())

    def start_scan_thread(urls, custom_args=None):
        if not urls:
            return
        args_to_use = custom_args if custom_args else app_args
        scanner_thread = threading.Thread(target=run_scanner_sync, args=(urls, args_to_use))
        scanner_thread.start()

    @app.route('/api/scan_new_urls', methods=['POST'])
    def scan_new_urls():
        urls_to_scan = []

        if 'file' in request.files:
            file = request.files['file']
            if file.filename == '':
                return jsonify({"status": "error", "message": "No file selected."}), 400

            temp_dir = os.path.join(app.config['OUTPUT_DIR'], 'temp')
            os.makedirs(temp_dir, exist_ok=True)
            safe_filename = secure_filename(file.filename)
            temp_path = os.path.join(temp_dir, safe_filename)
            file.save(temp_path)

            file_ext = os.path.splitext(safe_filename)[1].lower()
            parser_func = None
            if file_ext == '.xml':
                try:
                    with open(temp_path, 'r', encoding='utf-8') as f:
                        content_sample = f.read(512)
                    parser_func = parse_nmap_xml if 'nmaprun' in content_sample else parse_nessus_xml
                except Exception:
                    parser_func = parse_nessus_xml
            else:
                parsers = {'.nessus': parse_nessus_xml, '.txt': parse_txt_file, '.csv': parse_scopecreep_export}
                parser_func = parsers.get(file_ext, parse_txt_file)

            urls_to_scan = parser_func(temp_path)
            os.remove(temp_path)

        elif request.is_json and 'urls' in request.json:
            urls_text = request.json['urls']
            # Split on newlines and commas so mixed separators both work (same as parse_txt_file)
            urls_to_scan = [part.strip() for line in urls_text.splitlines()
                            for part in line.split(',') if part.strip()]
        else:
            return jsonify({"status": "error", "message": "No file or text URLs provided."}), 400

        if not urls_to_scan:
            return jsonify({"status": "no_urls", "message": "No valid URLs found to scan."})

        print(f"{Colors.BLUE}[GUI]{Colors.ENDC} Received request to scan {len(urls_to_scan)} new URLs.")
        start_scan_thread(urls_to_scan)
        return jsonify({"status": "started", "message": f"Started scanning {len(urls_to_scan)} new URLs."})

    @app.route('/api/rescan_failed', methods=['POST'])
    def rescan_failed():
        print(f"{Colors.BLUE}[GUI]{Colors.ENDC} Received request to rescan failed URLs.")
        urls_to_rescan = store.rescan_error_urls()

        if not urls_to_rescan:
            return jsonify({"status": "no_errors", "message": "No failed URLs to rescan."})

        start_scan_thread(urls_to_rescan)
        return jsonify({"status": "started", "message": f"Started rescanning {len(urls_to_rescan)} failed URLs."})

    @app.route('/api/rescan_urls', methods=['POST'])
    def rescan_urls():
        data = request.json
        urls_to_rescan = data.get('urls', [])
        if not urls_to_rescan:
            return jsonify({"status": "error", "message": "No URLs provided to rescan."}), 400

        print(f"{Colors.BLUE}[GUI]{Colors.ENDC} Received request to rescan {len(urls_to_rescan)} specific URLs.")
        start_scan_thread(urls_to_rescan)
        return jsonify({"status": "started", "message": f"Started rescanning {len(urls_to_rescan)} URLs."})

    @app.route('/api/update_note', methods=['POST'])
    def update_note():
        data = request.json
        store.set_note(data['id'], data['notes'])
        return jsonify({"status": "success"})

    @app.route('/api/toggle_flag', methods=['POST'])
    def toggle_flag():
        data = request.json
        store.toggle_flag(data['id'])
        return jsonify({"status": "success"})

    @app.route('/api/toggle_login_status', methods=['POST'])
    def toggle_login_status():
        data = request.json
        store.toggle_login(data['id'])
        return jsonify({"status": "success"})

    @app.route('/api/try_credentials', methods=['POST'])
    def try_credentials():
        """Try default credentials on selected URLs (forces credential testing regardless of fingerprint)."""
        data = request.json
        urls_to_test = data.get('urls', [])
        if not urls_to_test:
            return jsonify({"status": "error", "message": "No URLs provided to test credentials."}), 400

        # Create a modified args object with try_default_creds=True
        import copy
        modified_args = copy.copy(app_args)
        modified_args.try_default_creds = True

        print(f"{Colors.BLUE}[GUI]{Colors.ENDC} Received request to try credentials on {len(urls_to_test)} URLs.")
        start_scan_thread(urls_to_test, modified_args)
        return jsonify({"status": "started", "message": f"Started credential testing on {len(urls_to_test)} URLs."})

    @app.route('/api/export', methods=['POST'])
    def export_report():
        data = request.json
        export_format = data.get('format', 'csv')
        fields = data.get('fields', [])
        filters = data.get('filters', {})
        include_images = data.get('include_images', False)
        do_mask_credentials = data.get('mask_credentials', True)

        if not fields:
            return jsonify({"status": "error", "message": "No fields selected for export."}), 400

        # Build WHERE clause based on filters
        where_clauses = []
        if filters.get('login_only'):
            where_clauses.append("is_login = 1")
        if filters.get('successful_only'):
            where_clauses.append("successful_creds IS NOT NULL AND successful_creds != ''")
        if filters.get('flagged_only'):
            where_clauses.append("is_flagged = 1")

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"

        results = store.query(where_sql, "id DESC")

        def get_field_value(row, field, mask_creds=True):
            """Get field value with optional credential masking (for CSV export)."""
            if field == 'screenshot':
                return row['screenshot_path'] or ''
            value = row[field] if field in row.keys() else ''
            if field == 'successful_creds' and value and mask_creds:
                value = mask_credentials(value, reveal=False)
            return value

        def build_export_record(row, fields_list, mask_creds=True, parse_json_fields=True):
            """
            Build a dictionary record from a database row for export.

            Args:
                row: SQLite Row object
                fields_list: List of field names to include
                mask_creds: Whether to mask credential passwords
                parse_json_fields: Whether to parse JSON strings into objects

            Returns:
                Dict with field names as keys
            """
            record = {}
            for field in fields_list:
                if field == 'screenshot':
                    record['screenshot_path'] = row['screenshot_path'] or ''
                else:
                    value = row[field] if field in row.keys() else ''
                    if field == 'successful_creds' and value and mask_creds:
                        value = mask_credentials(value, reveal=False)
                    if field == 'technology' and value and parse_json_fields:
                        parsed_tech = ResultStore.decode_technology(value)
                        if parsed_tech is not None:
                            value = parsed_tech
                    record[field] = value
            return record

        def build_export_data(results_list, fields_list, mask_creds=True):
            """Build list of export records from query results."""
            return [build_export_record(row, fields_list, mask_creds) for row in results_list]

        if export_format == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(fields)
            for row in results:
                row_out = [get_field_value(row, f, do_mask_credentials) for f in fields]
                writer.writerow(row_out)

            mem = io.BytesIO()
            mem.write(output.getvalue().encode('utf-8'))
            mem.seek(0)
            output.close()
            return send_file(mem, as_attachment=True, download_name='report.csv', mimetype='text/csv')

        elif export_format == 'json':
            export_data = build_export_data(results, fields, do_mask_credentials)
            mem = io.BytesIO()
            mem.write(json.dumps(export_data, indent=2).encode('utf-8'))
            mem.seek(0)
            return send_file(mem, as_attachment=True, download_name='report.json', mimetype='application/json')

        elif export_format == 'zip':
            mem = io.BytesIO()
            with zipfile.ZipFile(mem, 'w', zipfile.ZIP_DEFLATED) as zf:
                export_data = build_export_data(results, fields, do_mask_credentials)
                zf.writestr('data.json', json.dumps(export_data, indent=2))

                # Include screenshots if requested
                if include_images:
                    for row in results:
                        screenshot_path = row['screenshot_path']
                        if screenshot_path and os.path.exists(screenshot_path):
                            filename = os.path.basename(screenshot_path)
                            zf.write(screenshot_path, f'screenshots/{filename}')
                        # Also include login form screenshots if they exist
                        login_forms_dir = os.path.join(app.config['OUTPUT_DIR'], 'login_forms')
                        if os.path.exists(login_forms_dir):
                            url_base = sanitize_filename(row['url'])
                            for login_file in os.listdir(login_forms_dir):
                                if login_file.startswith(url_base):
                                    login_path = os.path.join(login_forms_dir, login_file)
                                    zf.write(login_path, f'screenshots/{login_file}')

            mem.seek(0)
            return send_file(mem, as_attachment=True, download_name='snapback_export.zip', mimetype='application/zip')

        elif export_format == 'html':
            html = """
            <!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Snapback Report</title>
            <style>
                body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background-color:#f4f7f9;color:#333;margin:0;padding:20px}
                h1{color:#2c3e50;border-bottom:2px solid #3498db;padding-bottom:10px}
                .container{max-width:1200px;margin:auto}
                .gallery { display: grid; grid-template-columns: repeat(auto-fill, minmax(350px, 1fr)); gap: 20px; }
                .card{background-color:#fff;border-radius:8px;box-shadow:0 4px 8px rgba(0,0,0,0.1);margin-bottom:20px;overflow:hidden; display: flex; flex-direction: column;}
                .card.is-login{border:2px solid #f39c12}
                .card.is-success{border:3px solid #e74c3c;} /* RED for successful login */
                .card.is-non-login{border:2px solid #27ae60;} /* GREEN for non-login */
                .card-img-container { height: 250px; background-color: #ecf0f1; overflow: hidden; }
                .card img{width: 100%; height: 100%; object-fit: cover; display: block; }
                .card-content{padding:15px; flex-grow: 1;}
                .card-title{font-size: 1.1em; font-weight: bold; margin-bottom: 10px; word-break: break-all;}
                .card-title a{color: #3498db; text-decoration:none;}
                .card-details{font-size: 0.9em; margin-top: 10px; background-color:#f8f9fa; padding: 10px; border-radius: 4px;}
                .card-details div{ margin-bottom: 5px; word-break: break-all;}
                .card-details strong{ color: #555; }
                .success-creds{ color: #e74c3c; font-weight: bold; }
            </style></head><body><div class="container"><h1>Snapback Exported Report</h1><div class="gallery">
            """

            for row in results:
                card_class = "card"
                if row['successful_creds']:
                    card_class += " is-success"
                elif row['is_login']:
                    card_class += " is-login"
                else:
                    card_class += " is-non-login"

                html += f'<div class="{card_class}">'

                if 'screenshot' in fields:
                    b64_image = ""
                    try:
                        if row['screenshot_path'] and os.path.exists(row['screenshot_path']):
                            with open(row['screenshot_path'], "rb") as image_file:
                                b64_image = base64.b64encode(image_file.read()).decode('utf-8')
                        html += f'<div class="card-img-container"><img src="data:image/png;base64,{b64_image}" alt="Screenshot for {row["url"]}" onerror="this.style.display=\'none\'"></div>'
                    except (TypeError, FileNotFoundError):
                        pass

                html += '<div class="card-content">'
                display_url = row['final_url'] if row['final_url'] else row['url']
                html += f'<div class="card-title"><a href="{display_url}" target="_blank">{display_url}</a></div>'

                html += '<div class="card-details">'
                for field in fields:
                    if field in ['screenshot', 'url', 'final_url']:
                        continue
                    value = row[field]
                    if field == 'technology' and value:
                        info = ResultStore.decode_technology(value)
                        value = (info.get("display") or info.get("name") or 'N/A') if info else 'N/A'
                    if field == 'successful_creds' and value:
                        if do_mask_credentials:
                            value = mask_credentials(value, reveal=False)
                        value = f"<span class='success-creds'>{value}</span>"
                    html += f"<div><strong>{field.replace('_', ' ').title()}:</strong> {value or 'N/A'}</div>"
                html += '</div></div></div>'

            html += "</div></div></body></html>"

            mem = io.BytesIO()
            mem.write(html.encode('utf-8'))
            mem.seek(0)
            return send_file(mem, as_attachment=True, download_name='report.html', mimetype='text/html')

        return jsonify({"status": "error", "message": "Invalid format."}), 400

    print(f"{Colors.GREEN}[GUI]{Colors.ENDC} Starting GUI server...")
    print(f"      - Output Directory: {app.config['OUTPUT_DIR']}")
    print(f"      - Database: {app.config['DB_PATH']}")
    print(f"{Colors.YELLOW}Open your browser and navigate to http://{args.gui_host}:{args.gui_port}{Colors.ENDC}")
    app.run(host=args.gui_host, port=args.gui_port, use_reloader=False)

def run_scanner_sync(urls, args):
    """Synchronous wrapper to run the async scanner."""
    asyncio.run(run_scanner_async(urls, args))

async def run_scanner_async(urls, args):
    """The core async scanning logic."""
    if not urls:
        print(f"{Colors.YELLOW}[WARNING]{Colors.ENDC} No URLs to process.")
        return

    SCAN_STATUS['running'] = True
    SCAN_STATUS['total'] = len(urls)
    SCAN_STATUS['completed'] = 0

    rate_info = f", rate-limit: {args.rate_limit}s" if args.rate_limit > 0 else ""
    print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Starting scan on {len(urls)} targets (parallel: {args.concurrency}{rate_info})...")

    db_path = os.path.join(args.output, "snapback.db")
    store = ResultStore.open(db_path)
    config = ScanConfig.from_args(args)

    launch_options = {}
    if args.proxy:
        proxy_conf = {'server': args.proxy}
        if args.proxy_user:
            proxy_conf['username'] = args.proxy_user
        if args.proxy_pass:
            proxy_conf['password'] = args.proxy_pass
        launch_options['proxy'] = proxy_conf
    if args.no_sandbox:
        launch_options.setdefault('args', [])
        launch_options['args'].append('--no-sandbox')

    global RATE_LIMITER
    RATE_LIMITER = RateLimiter(args.rate_limit)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=not args.headful, **launch_options)
        context = await browser.new_context(
            user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36',
            viewport={'width': 1366, 'height': 768},
            device_scale_factor=1,
            ignore_https_errors=True
        )
        semaphore = asyncio.Semaphore(args.concurrency)

        async def bounded_task(u):
            async with semaphore:
                await RATE_LIMITER.acquire()  # Rate limit before processing
                if "://" not in u:
                    success = await process_url(f"https://{u}", context, config, store)
                    if not success:
                        print(f"{Colors.YELLOW}[FALLBACK]{Colors.ENDC} HTTPS failed for {u}, trying HTTP.")
                        success = await process_url(f"http://{u}", context, config, store)
                        if success:
                            # HTTP fallback worked; the HTTPS error row is just noise now
                            await store.delete_url(f"https://{u}")
                else:
                    await process_url(u, context, config, store)
                SCAN_STATUS['completed'] += 1
                SCAN_STATUS['message'] = f"Scanning: {SCAN_STATUS['completed']} of {SCAN_STATUS['total']} complete."

        tasks = [bounded_task(u) for u in urls]
        await asyncio.gather(*tasks)
        await context.close()
        await browser.close()

    store.close()
    generate_html_report(db_path, args.output)
    SCAN_STATUS['running'] = False
    SCAN_STATUS['message'] = "Scan complete."
    print(f"\n{Colors.GREEN}[COMPLETE]{Colors.ENDC} Scan finished. Database saved at '{db_path}'.")

# --- Main Execution Logic ---
def main():
    parser = argparse.ArgumentParser(
        description="A professional, asynchronous HTTP/S screenshot and recon tool with database support.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("input_files", nargs='*', default=[], help="One or more .txt, .xml (Nmap/Nessus), .nessus, or .csv files. Shell globs like *.xml are supported by your shell.")
    parser.add_argument("-o", "--output", help="Directory to save results.", default="snapback_results")
    parser.add_argument("-c", "--concurrency", help="Number of parallel browser tabs/tasks (default: 10). Higher = faster but more resource intensive.", type=int, default=10)
    parser.add_argument("-p", "--proxy", help="Use a proxy server (e.g., http://127.0.0.1:8080)", default=None)
    parser.add_argument("--proxy-user", help="Proxy username", default=None)
    parser.add_argument("--proxy-pass", help="Proxy password", default=None)
    parser.add_argument("-d", "--delay", help="Post-load delay in seconds before taking screenshot.", type=int, default=0)
    parser.add_argument("-r", "--retries", help="Number of times to retry a failed URL.", type=int, default=1)
    parser.add_argument("--creds-file", help="Path to a file with fallback default credentials (USERNAME:PASSWORD, one per line).", default=None)
    parser.add_argument("--defaults-json", help="Path to vendor/product/model-aware default creds JSON.", default=None)
    parser.add_argument("--fingerprint-file", help="Path to a JSON file with technology fingerprints.", default="fingerprints.json")
    parser.add_argument("--no-sandbox", action='store_true', help="Run browser without sandbox (for root users).")
    parser.add_argument("--fresh", action='store_true', help="Start with a fresh scan, deleting the old output directory.")
    parser.add_argument("--headful", action="store_true", help="Run non-headless browser for debugging.")
    parser.add_argument("--nav-timeout", type=int, default=60000, help="Navigation timeout in ms (default: 60000)")
    parser.add_argument("--max-default-tries", type=int, default=5, help="Maximum number of default-credential attempts per host.")
    parser.add_argument("--probe-paths", nargs="*", default=["/favicon.ico", "/system.xml", "/login.asp"], help="Extra lightweight probe paths for fingerprint extraction.")
    parser.add_argument("--rate-limit", type=float, default=0, help="Minimum delay in seconds between starting new requests (0 = disabled).")
    parser.add_argument("--try-default-creds", action="store_true", help="Try default credentials on ALL login pages, not just fingerprinted devices.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging.")

    post_scan_group = parser.add_argument_group('Post-Scan Actions')
    post_scan_group.add_argument("--export-report", action='store_true', help="Export flagged items to a zip file after a scan.")
    post_scan_group.add_argument("--flag", action='store_true', help="Run interactive flagging session on the last scan results after a scan.")

    standalone_group = parser.add_argument_group('Standalone Modes')
    standalone_group.add_argument("-gui", "--gui", action='store_true', help="Launch the interactive web GUI to view results. Can be combined with a scan.")
    standalone_group.add_argument("--rescan-errors", action='store_true', help="Rescan only the URLs that previously resulted in an error.")
    parser.add_argument("--gui-host", default="127.0.0.1", help="Host/interface for GUI server (default: 127.0.0.1; use 0.0.0.0 to listen on all interfaces)")
    parser.add_argument("--gui-port", type=int, default=5000, help="Port for GUI server (default: 5000)")

    args = parser.parse_args()

    # Configure logging level based on --verbose flag
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)
        print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Verbose logging enabled.")

    if args.fresh and os.path.exists(args.output):
        print(f"{Colors.YELLOW}[INFO]{Colors.ENDC} --fresh flag detected. Deleting old results directory: {args.output}")
        shutil.rmtree(args.output)

    os.makedirs(args.output, exist_ok=True)
    db_path = os.path.join(args.output, "snapback.db")

    load_credentials(args.creds_file)
    load_default_creds(args.defaults_json)
    load_fingerprint_database(args.fingerprint_file)

    should_scan = bool(args.input_files) or args.rescan_errors

    gui_thread = None
    if args.gui:
        gui_thread = threading.Thread(target=run_gui, args=(args.output, db_path, args))
        gui_thread.daemon = True
        gui_thread.start()

    if should_scan:
        store = ResultStore.open(db_path)
        urls = []
        if args.rescan_errors:
            print(f"{Colors.BLUE}[INFO]{Colors.ENDC} Rescanning URLs with previous errors...")
            urls = store.rescan_error_urls()
        elif args.input_files:
            all_urls = set()
            for input_path in args.input_files:
                file_ext = os.path.splitext(input_path)[1].lower()
                if file_ext == '.xml':
                    try:
                        with open(input_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content_sample = f.read(512)
                        if 'nmaprun' in content_sample:
                            parsed_urls = parse_nmap_xml(input_path)
                        else:
                            parsed_urls = parse_nessus_xml(input_path)
                    except Exception as e:
                        print(f"{Colors.RED}[ERROR]{Colors.ENDC} Could not determine XML type for {input_path}: {e}")
                        parsed_urls = []
                else:
                    parsers = {'.nessus': parse_nessus_xml, '.txt': parse_txt_file, '.csv': parse_scopecreep_export}
                    parser_func = parsers.get(file_ext, parse_txt_file)
                    parsed_urls = parser_func(input_path)
                for u in parsed_urls:
                    all_urls.add(u)
            urls = sorted(all_urls)

        store.close()
        if urls:
            asyncio.run(run_scanner_async(urls, args))
        else:
            print(f"{Colors.YELLOW}[WARNING]{Colors.ENDC} No URLs were found to scan.")

    if args.flag:
        interactive_flagging(db_path)

    if args.export_report:
        export_curated_report(db_path, args.output)

    if args.gui:
        if not should_scan:
            print(f"GUI is running. To stop the server, press {Colors.YELLOW}CTRL+C{Colors.ENDC}")
        else:
            print(f"Scan complete. The GUI is running. Press {Colors.YELLOW}CTRL+C{Colors.ENDC} to stop it.")
        try:
            while gui_thread.is_alive():
                gui_thread.join(1)
        except KeyboardInterrupt:
            print(f"\n{Colors.RED}GUI server stopped by user.{Colors.ENDC}")
    elif not any([should_scan, args.flag, args.export_report]):
        parser.print_help()
        print(f"\n{Colors.YELLOW}No action specified. Use an input file to scan, or use a standalone mode like -gui.{Colors.ENDC}")

# --- GUI HTML Template (RED for successful logins) ---
GUI_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Snapback.py GUI</title>
    <style>
        :root { --main-bg-color: #f4f7f9; --card-bg-color: #fff; --text-color: #333; --primary-color: #3498db; --secondary-color: #2ecc71; --accent-color: #f39c12; --danger-color: #e74c3c; --success-color: #2ecc71; --non-login-color: #27ae60; --shadow-color: rgba(0,0,0,0.1); }
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; background-color: var(--main-bg-color); color: var(--text-color); margin: 0; padding: 20px; }
        .container { max-width: 95%; margin: auto; }
        .controls { background-color: var(--card-bg-color); padding: 15px; border-radius: 8px; box-shadow: 0 4px 8px var(--shadow-color); margin-bottom: 20px; display: flex; gap: 20px; align-items: center; flex-wrap: wrap; }
        .controls label { font-weight: bold; }
        .controls select, .controls button { padding: 8px 12px; border-radius: 5px; border: 1px solid #ccc; cursor: pointer; }
        .controls button:disabled { background-color: #ccc; cursor: not-allowed; }
        .gallery { display: grid; grid-template-columns: repeat(auto-fill, minmax(350px, 1fr)); gap: 20px; }
        .card { background-color: var(--card-bg-color); border-radius: 8px; box-shadow: 0 4px 8px var(--shadow-color); overflow: hidden; display: flex; flex-direction: column; position: relative; }
        .card.is-login { border: 2px solid var(--accent-color); }
        .card.is-success { border: 3px solid var(--danger-color); } /* RED border for successful logins */
        .card.is-flagged { border: 2px solid var(--danger-color); }
        .card.is-non-login { border: 2px solid var(--non-login-color); } /* GREEN for non-login pages */
        .card-checkbox { position: absolute; top: 10px; left: 10px; z-index: 10; transform: scale(1.5); }
        .card-img-container { cursor: pointer; height: 250px; background-color: #ecf0f1; }
        .card img { width: 100%; height: 100%; object-fit: cover; display: block; }
        .card-content { padding: 15px; flex-grow: 1; display: flex; flex-direction: column; }
        .card-title { font-size: 1.1em; font-weight: bold; margin-bottom: 10px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .card-title a { color: var(--primary-color); text-decoration: none; }
        .card-details { font-size: 0.9em; margin-top: 10px; }
        .card-details div { margin-bottom: 5px; }
        .card-details strong { color: #555; }
        .card-details .success-creds { color: var(--danger-color); font-weight: bold; } /* RED label text */
        .card-actions { display: grid; grid-template-columns: repeat(2, 1fr); gap: 5px; margin-top: auto; padding-top: 15px; }
        .card-actions button { background-color: #5dade2; color: #fff; border: none; padding: 8px 12px; border-radius: 5px; cursor: pointer; }
        .card-actions button.flag-btn { background-color: var(--primary-color); }
        .card-actions button.flag-btn.is-flagged { background-color: var(--danger-color); }
        .card-actions button.login-toggle-btn.is-login { background-color: var(--accent-color); }
        .modal { display: none; position: fixed; z-index: 1000; left: 0; top: 0; width: 100%; height: 100%; overflow: auto; background-color: rgba(0,0,0,0.5); }
        .modal-content { background-color: #fefefe; margin: 5% auto; padding: 20px; border: 1px solid #888; width: 80%; max-width: 700px; border-radius: 8px; }
        .modal-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #ccc; padding-bottom: 10px; }
        .modal-header h2 { margin: 0; }
        .close-btn { color: #aaa; font-size: 28px; font-weight: bold; cursor: pointer; }
        .modal-body textarea { width: 98%; height: 100px; margin-top: 15px; padding: 10px; }
        .modal-footer { text-align: right; margin-top: 15px; }
        #exportFields { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 15px; }
        #scanStatusContainer { background-color: var(--card-bg-color); color: var(--text-color); padding: 15px 20px; border-radius: 8px; box-shadow: 0 4px 8px var(--shadow-color); margin-bottom: 20px; display: none; }
        .progress-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .progress-title { font-weight: bold; font-size: 1.1em; }
        .progress-stats { font-size: 0.9em; color: #666; }
        .progress-bar-container { width: 100%; height: 24px; background-color: #ecf0f1; border-radius: 12px; overflow: hidden; position: relative; }
        .progress-bar { height: 100%; background: linear-gradient(90deg, var(--primary-color), var(--secondary-color)); border-radius: 12px; transition: width 0.3s ease; min-width: 0; }
        .progress-bar.complete { background: linear-gradient(90deg, var(--secondary-color), #27ae60); }
        .progress-text { position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); font-weight: bold; font-size: 0.85em; color: #333; text-shadow: 0 0 2px white; }
        .progress-details { display: flex; justify-content: space-between; margin-top: 8px; font-size: 0.85em; color: #666; }
        .progress-eta { color: var(--primary-color); font-weight: 500; }
        .stats-bar { background-color: var(--card-bg-color); padding: 15px 20px; border-radius: 8px; box-shadow: 0 4px 8px var(--shadow-color); margin-bottom: 20px; display: flex; gap: 30px; flex-wrap: wrap; align-items: center; }
        .stat-item { display: flex; flex-direction: column; align-items: center; min-width: 80px; }
        .stat-value { font-size: 1.8em; font-weight: bold; line-height: 1.2; }
        .stat-label { font-size: 0.85em; color: #666; text-transform: uppercase; letter-spacing: 0.5px; }
        .stat-item.total .stat-value { color: var(--primary-color); }
        .stat-item.success .stat-value { color: var(--secondary-color); }
        .stat-item.failed .stat-value { color: var(--danger-color); }
        .stat-item.login .stat-value { color: var(--accent-color); }
        .stat-item.auth-success .stat-value { color: #c0392b; }
        .stat-item.flagged .stat-value { color: #9b59b6; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Snapback.py GUI</h1>
        <div id="scanStatusContainer">
            <div class="progress-header">
                <span class="progress-title" id="progressTitle">Scanning...</span>
                <span class="progress-stats" id="progressStats"></span>
            </div>
            <div class="progress-bar-container">
                <div class="progress-bar" id="progressBar" style="width: 0%"></div>
                <span class="progress-text" id="progressText">0%</span>
            </div>
            <div class="progress-details">
                <span id="progressElapsed">Elapsed: 0s</span>
                <span id="progressCurrent"></span>
                <span class="progress-eta" id="progressEta">ETA: calculating...</span>
            </div>
        </div>
        <div class="controls">
            <div><label for="filter">Filter:</label><select id="filter"><option value="all">All</option><option value="login">Login Pages</option><option value="not_login">Not Login Pages</option><option value="success">Successful Logins</option><option value="flagged">Flagged</option></select></div>
            <div><label for="sort">Sort by:</label><select id="sort"><option value="login_first">Login Pages First</option><option value="id_desc">Time (Newest First)</option><option value="id_asc">Time (Oldest First)</option><option value="url_asc">URL (A-Z)</option></select></div>
            <div>
                <button id="rescanFailedBtn" style="background-color: var(--accent-color);">Rescan Failed</button>
                <button id="addUrlsBtn" style="background-color: var(--secondary-color);">Add & Scan URLs</button>
                <button id="rescanSelectedBtn" disabled>Rescan Selected (0)</button>
                <button id="tryCredsBtn" style="background-color: var(--danger-color);" disabled>Try Credentials (0)</button>
                <button id="exportBtn" style="background-color: #9b59b6;">Export</button>
            </div>
        </div>
        <div class="stats-bar" id="statsBar">
            <div class="stat-item total"><span class="stat-value" id="statTotal">-</span><span class="stat-label">Total</span></div>
            <div class="stat-item success"><span class="stat-value" id="statSuccess">-</span><span class="stat-label">Success</span></div>
            <div class="stat-item failed"><span class="stat-value" id="statFailed">-</span><span class="stat-label">Failed</span></div>
            <div class="stat-item login"><span class="stat-value" id="statLogin">-</span><span class="stat-label">Login Pages</span></div>
            <div class="stat-item auth-success"><span class="stat-value" id="statAuthSuccess">-</span><span class="stat-label">Auth Success</span></div>
            <div class="stat-item flagged"><span class="stat-value" id="statFlagged">-</span><span class="stat-label">Flagged</span></div>
        </div>
        <div class="gallery" id="gallery"></div>
    </div>

    <!-- Modals -->
    <div id="notesModal" class="modal"><div class="modal-content"><div class="modal-header"><h2 id="notesModalTitle">Edit Notes</h2><span class="close-btn" id="closeNotesModal">&times;</span></div><div class="modal-body"><textarea id="notesTextarea" placeholder="Enter your notes here..."></textarea></div><div class="modal-footer"><button id="saveNotesBtn">Save Notes</button></div></div></div>
    <div id="addUrlsModal" class="modal"><div class="modal-content"><div class="modal-header"><h2>Add New URLs to Scan</h2><span class="close-btn" id="closeAddUrlsModal">&times;</span></div><div class="modal-body"><p>Add URLs by uploading a file or pasting them into the textbox below.</p><h4>Upload File (.txt, .csv, .xml, .nessus)</h4><input type="file" id="urlFileInput"><h4 style="margin-top: 20px;">Or Paste URLs (one per line)</h4><textarea id="urlsTextarea" placeholder="https://example.com" style="height: 150px; width: 98%;"></textarea></div><div class="modal-footer"><button id="startScanBtn" style="background-color: var(--secondary-color);">Start Scan</button></div></div></div>
    <div id="exportModal" class="modal"><div class="modal-content"><div class="modal-header"><h2>Export Report</h2><span class="close-btn" id="closeExportModal">&times;</span></div><div class="modal-body"><h4>1. Select Format</h4><div style="margin-bottom: 15px;"><input type="radio" id="formatCsv" name="format" value="csv" checked><label for="formatCsv">CSV</label><input type="radio" id="formatHtml" name="format" value="html" style="margin-left: 15px;"><label for="formatHtml">HTML</label><input type="radio" id="formatJson" name="format" value="json" style="margin-left: 15px;"><label for="formatJson">JSON</label><input type="radio" id="formatZip" name="format" value="zip" style="margin-left: 15px;"><label for="formatZip">ZIP</label></div><h4>2. Filters</h4><div style="margin-bottom: 15px;"><label style="margin-right: 15px;"><input type="checkbox" id="filterLoginOnly"> Login Pages Only</label><label style="margin-right: 15px;"><input type="checkbox" id="filterSuccessOnly"> Successful Logins Only</label><label><input type="checkbox" id="filterFlaggedOnly"> Flagged Only</label></div><h4>3. Options</h4><div style="margin-bottom: 15px;"><label style="margin-right: 15px;"><input type="checkbox" id="maskPasswords" checked> Mask Passwords</label><label><input type="checkbox" id="includeImages"> Include Images (ZIP only)</label></div><h4>4. Select Fields</h4><div id="exportFields"><label><input type="checkbox" class="field-checkbox" value="screenshot" checked> Screenshot</label><label><input type="checkbox" class="field-checkbox" value="id" checked> ID</label><label><input type="checkbox" class="field-checkbox" value="url" checked> URL</label><label><input type="checkbox" class="field-checkbox" value="final_url" checked> Final URL</label><label><input type="checkbox" class="field-checkbox" value="status" checked> Status</label><label><input type="checkbox" class="field-checkbox" value="is_login" checked> Is Login</label><label><input type="checkbox" class="field-checkbox" value="is_flagged" checked> Is Flagged</label><label><input type="checkbox" class="field-checkbox" value="technology" checked> Technology</label><label><input type="checkbox" class="field-checkbox" value="successful_creds" checked> Successful Creds</label><label><input type="checkbox" class="field-checkbox" value="notes" checked> Notes</label></div><div><input type="checkbox" id="selectAllFields" checked><label for="selectAllFields"> Select All</label></div></div><div class="modal-footer"><button id="downloadReportBtn" style="background-color: var(--secondary-color);">Download Report</button></div></div></div>

    <script>
        let allResults = [];
        let currentResultId = null;
        let statusInterval;
        let lastCompletedCount = 0;
        const selectedUrls = new Set();
        let scanStartTime = null;
        let completionTimes = [];

        document.addEventListener('DOMContentLoaded', () => {
            setupEventListeners();
            fetchResults();
            fetchStats();
            statusInterval = setInterval(checkScanStatus, 2000);
        });

        function setupEventListeners() {
            document.getElementById('filter').addEventListener('change', renderGallery);
            document.getElementById('sort').addEventListener('change', renderGallery);

            document.getElementById('closeNotesModal').addEventListener('click', () => document.getElementById('notesModal').style.display = 'none');
            document.getElementById('addUrlsBtn').addEventListener('click', () => document.getElementById('addUrlsModal').style.display = 'block');
            document.getElementById('closeAddUrlsModal').addEventListener('click', () => document.getElementById('addUrlsModal').style.display = 'none');
            document.getElementById('exportBtn').addEventListener('click', () => document.getElementById('exportModal').style.display = 'block');
            document.getElementById('closeExportModal').addEventListener('click', () => document.getElementById('exportModal').style.display = 'none');

            document.getElementById('saveNotesBtn').addEventListener('click', saveNotes);
            document.getElementById('rescanFailedBtn').addEventListener('click', rescanFailed);
            document.getElementById('startScanBtn').addEventListener('click', startNewScan);
            document.getElementById('rescanSelectedBtn').addEventListener('click', rescanSelected);
            document.getElementById('tryCredsBtn').addEventListener('click', tryCredsSelected);
            document.getElementById('downloadReportBtn').addEventListener('click', downloadReport);
            document.getElementById('selectAllFields').addEventListener('change', (e) => {
                document.querySelectorAll('.field-checkbox').forEach(cb => cb.checked = e.target.checked);
            });
        }

        async function apiPost(endpoint, body) {
            const statusContainer = document.getElementById('scanStatusContainer');
            statusContainer.style.display = 'block';
            document.getElementById('progressTitle').textContent = 'Sending request...';
            document.getElementById('progressStats').textContent = '';
            document.getElementById('progressBar').style.width = '0%';
            document.getElementById('progressText').textContent = '0%';
            document.getElementById('progressElapsed').textContent = '';
            document.getElementById('progressCurrent').textContent = '';
            document.getElementById('progressEta').textContent = '';

            try {
                const response = await fetch(endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body)
                });
                const data = await response.json();
                document.getElementById('progressTitle').textContent = data.message;
                if (response.ok && data.status === 'started') {
                    scanStartTime = Date.now();
                    completionTimes = [];
                    checkScanStatus();
                }
            } catch (error) {
                document.getElementById('progressTitle').textContent = `Error: ${error.message}`;
                console.error(`Error calling ${endpoint}:`, error);
            }
        }

        async function fetchResults() {
            try {
                const response = await fetch('/api/results');
                if (!response.ok) { console.error("Failed to fetch results:", response.statusText); return; }
                allResults = await response.json();
                renderGallery();
                fetchStats();  // Also refresh stats when results are fetched
            } catch (error) { console.error("Error fetching results:", error); }
        }

        async function fetchStats() {
            try {
                const response = await fetch('/api/stats');
                if (!response.ok) { console.error("Failed to fetch stats:", response.statusText); return; }
                const stats = await response.json();

                document.getElementById('statTotal').textContent = stats.total || 0;
                document.getElementById('statSuccess').textContent = stats.success || 0;
                document.getElementById('statFailed').textContent = stats.failed || 0;
                document.getElementById('statLogin').textContent = stats.login_pages || 0;
                document.getElementById('statAuthSuccess').textContent = stats.successful_logins || 0;
                document.getElementById('statFlagged').textContent = stats.flagged || 0;
            } catch (error) { console.error("Error fetching stats:", error); }
        }

        function formatTime(seconds) {
            if (seconds < 60) return `${Math.round(seconds)}s`;
            if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
            return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
        }

        async function checkScanStatus() {
            try {
                const response = await fetch('/api/status');
                const data = await response.json();
                const statusContainer = document.getElementById('scanStatusContainer');
                const wasRunning = statusContainer.style.display === 'block';

                if (data.running) {
                    statusContainer.style.display = 'block';

                    // Initialize start time
                    if (!scanStartTime) scanStartTime = Date.now();

                    const completed = data.completed || 0;
                    const total = data.total || 1;
                    const percent = Math.round((completed / total) * 100);
                    const elapsed = (Date.now() - scanStartTime) / 1000;

                    // Track completion times for ETA calculation
                    if (completed > lastCompletedCount) {
                        completionTimes.push({ count: completed, time: Date.now() });
                        if (completionTimes.length > 10) completionTimes.shift();
                        lastCompletedCount = completed;
                        fetchResults();
                    }

                    // Calculate ETA
                    let etaText = 'calculating...';
                    if (completed > 0 && completionTimes.length >= 2) {
                        const recent = completionTimes.slice(-5);
                        const timeDiff = (recent[recent.length - 1].time - recent[0].time) / 1000;
                        const countDiff = recent[recent.length - 1].count - recent[0].count;
                        if (countDiff > 0) {
                            const avgTimePerItem = timeDiff / countDiff;
                            const remaining = total - completed;
                            const etaSeconds = remaining * avgTimePerItem;
                            etaText = formatTime(etaSeconds);
                        }
                    } else if (completed > 0) {
                        const avgTime = elapsed / completed;
                        const remaining = total - completed;
                        etaText = formatTime(remaining * avgTime);
                    }

                    // Update UI elements
                    document.getElementById('progressTitle').textContent = completed === total ? 'Scan Complete!' : 'Scanning...';
                    document.getElementById('progressStats').textContent = `${completed} / ${total} URLs`;
                    document.getElementById('progressBar').style.width = `${percent}%`;
                    document.getElementById('progressBar').classList.toggle('complete', completed === total);
                    document.getElementById('progressText').textContent = `${percent}%`;
                    document.getElementById('progressElapsed').textContent = `Elapsed: ${formatTime(elapsed)}`;
                    document.getElementById('progressCurrent').textContent = data.current_url ? `Current: ${new URL(data.current_url).hostname}` : '';
                    document.getElementById('progressEta').textContent = completed === total ? 'Done!' : `ETA: ${etaText}`;
                } else {
                    // Scan finished - always refresh results if we were showing progress
                    if (wasRunning) {
                        console.log("Scan finished, refreshing results...");
                        fetchResults();  // This will also call fetchStats()
                    }
                    statusContainer.style.display = 'none';
                    lastCompletedCount = 0;
                    scanStartTime = null;
                    completionTimes = [];
                }
            } catch (error) { console.error("Error checking scan status:", error); }
        }

        function renderGallery() {
            const gallery = document.getElementById('gallery');
            gallery.innerHTML = '';

            let filtered = [...allResults];
            const filterValue = document.getElementById('filter').value;
            if (filterValue === 'login') filtered = filtered.filter(r => r.is_login); // <-- include successful logins too
            else if (filterValue === 'not_login') filtered = filtered.filter(r => !r.is_login);
            else if (filterValue === 'success') filtered = filtered.filter(r => r.successful_creds);
            else if (filterValue === 'flagged') filtered = filtered.filter(r => r.is_flagged);

            const sortValue = document.getElementById('sort').value;
            if (sortValue === 'id_desc') filtered.sort((a, b) => b.id - a.id);
            else if (sortValue === 'id_asc') filtered.sort((a, b) => a.id - b.id);
            else if (sortValue === 'url_asc') filtered.sort((a, b) => a.url.localeCompare(b.url));
            else if (sortValue === 'login_first') filtered.sort((a, b) => (b.successful_creds ? 2 : (b.is_login ? 1 : 0)) - (a.successful_creds ? 2 : (a.is_login ? 1 : 0)) || (b.id - a.id));

            filtered.forEach(res => {
                const card = document.createElement('div');
                card.className = 'card';
                if (res.successful_creds) card.classList.add('is-success');     // RED border
                else if (res.is_login) card.classList.add('is-login');          // ORANGE border
                else card.classList.add('is-non-login');                        // GREEN border
                if (res.is_flagged) card.classList.add('is-flagged');

                let detailsHtml = '';
                if (res.successful_creds) detailsHtml += `<div class="success-creds"><strong>Successful Login:</strong> ${res.successful_creds}</div>`;
                if(res.final_url && res.final_url !== res.url) detailsHtml += `<div><strong>Final URL:</strong> <a href="${res.final_url}" target="_blank">${res.final_url}</a></div>`;
                if (res.technology) { try { const techInfo = JSON.parse(res.technology); const label = techInfo.display || techInfo.name || 'N/A'; detailsHtml += `<div><strong>Technology:</strong> ${label}</div>`; } catch(e) {} }

                card.innerHTML = `
                    <input type="checkbox" class="card-checkbox" data-url="${res.url}" ${selectedUrls.has(res.url) ? 'checked' : ''}>
                    <div class="card-img-container">
                        <img src="${res.display_path || ''}" alt="Screenshot for ${res.url}" loading="lazy" onerror="this.style.display='none'">
                    </div>
                    <div class="card-content">
                        <div class="card-title"><a href="${res.url}" target="_blank" title="${res.url}">${res.url}</a></div>
                        <div class="card-details">${detailsHtml}</div>
                        <div class="card-actions">
                            <button class="rescan-btn" data-url="${res.url}">Rescan</button>
                            <button class="notes-btn" data-id="${res.id}">Notes</button>
                            <button class="flag-btn ${res.is_flagged ? 'is-flagged' : ''}" data-id="${res.id}">${res.is_flagged ? 'Unflag' : 'Flag'}</button>
                            <button class="login-toggle-btn ${res.is_login ? 'is-login' : ''}" data-id="${res.id}">${res.is_login ? 'Unmark Login' : 'Mark Login'}</button>
                        </div>
                    </div>
                `;
                gallery.appendChild(card);
            });

            document.querySelectorAll('.notes-btn').forEach(btn => btn.addEventListener('click', openNotesModal));
            document.querySelectorAll('.flag-btn').forEach(btn => btn.addEventListener('click', toggleFlag));
            document.querySelectorAll('.rescan-btn').forEach(btn => btn.addEventListener('click', rescanSingle));
            document.querySelectorAll('.card-checkbox').forEach(cb => cb.addEventListener('change', handleCheckboxChange));
            document.querySelectorAll('.login-toggle-btn').forEach(btn => btn.addEventListener('click', toggleLoginStatus));
        }

        function handleCheckboxChange(event) {
            const url = event.target.dataset.url;
            if (event.target.checked) {
                selectedUrls.add(url);
            } else {
                selectedUrls.delete(url);
            }
            updateRescanSelectedButton();
        }

        function updateRescanSelectedButton() {
            const count = selectedUrls.size;
            const rescanBtn = document.getElementById('rescanSelectedBtn');
            rescanBtn.textContent = `Rescan Selected (${count})`;
            rescanBtn.disabled = count === 0;

            const tryCredsBtn = document.getElementById('tryCredsBtn');
            tryCredsBtn.textContent = `Try Credentials (${count})`;
            tryCredsBtn.disabled = count === 0;
        }

        function openNotesModal(event) {
            currentResultId = event.target.dataset.id;
            const result = allResults.find(r => r.id == currentResultId);
            if (!result) return;
            document.getElementById('notesModalTitle').innerText = `Notes for ${result.url}`;
            document.getElementById('notesTextarea').value = result.notes || '';
            document.getElementById('notesModal').style.display = 'block';
        }

        async function saveNotes() {
            const notes = document.getElementById('notesTextarea').value;
            await apiPost('/api/update_note', { id: currentResultId, notes: notes });
            const result = allResults.find(r => r.id == currentResultId);
            if(result) result.notes = notes;
            document.getElementById('notesModal').style.display = 'none';
        }

        async function toggleFlag(event) {
            const resultId = event.target.dataset.id;
            await apiPost('/api/toggle_flag', { id: resultId });
            const result = allResults.find(r => r.id == resultId);
            if(result) result.is_flagged = 1 - (result.is_flagged || 0);
            renderGallery();
        }

        async function toggleLoginStatus(event) {
            const resultId = event.target.dataset.id;
            await apiPost('/api/toggle_login_status', { id: resultId });
            const result = allResults.find(r => r.id == resultId);
            if(result) result.is_login = 1 - (result.is_login || 0);
            renderGallery();
        }

        function rescanFailed() { apiPost('/api/rescan_failed', {}); }
        function rescanSingle(event) { apiPost('/api/rescan_urls', { urls: [event.target.dataset.url] }); }
        function rescanSelected() {
            apiPost('/api/rescan_urls', { urls: Array.from(selectedUrls) });
            selectedUrls.clear();
            updateRescanSelectedButton();
            renderGallery();
        }

        function tryCredsSelected() {
            apiPost('/api/try_credentials', { urls: Array.from(selectedUrls) });
            selectedUrls.clear();
            updateRescanSelectedButton();
            renderGallery();
        }

        async function startNewScan() {
            const fileInput = document.getElementById('urlFileInput');
            const urlsTextarea = document.getElementById('urlsTextarea');
            let body;
            let endpoint = '/api/scan_new_urls';
            let headers = {};

            if (fileInput.files.length > 0) {
                const formData = new FormData();
                formData.append('file', fileInput.files[0]);
                body = formData;
                headers = {}; // browser sets boundary
            } else if (urlsTextarea.value.trim() !== '') {
                body = JSON.stringify({ urls: urlsTextarea.value.trim() });
                headers['Content-Type'] = 'application/json';
            } else {
                alert('Please select a file or paste URLs to scan.');
                return;
            }

            document.getElementById('addUrlsModal').style.display = 'none';
            fileInput.value = '';
            urlsTextarea.value = '';

            const statusContainer = document.getElementById('scanStatusContainer');
            statusContainer.style.display = 'block';
            document.getElementById('progressTitle').textContent = 'Sending request to scanner...';
            document.getElementById('progressStats').textContent = '';
            document.getElementById('progressBar').style.width = '0%';
            document.getElementById('progressText').textContent = '0%';
            document.getElementById('progressElapsed').textContent = '';
            document.getElementById('progressCurrent').textContent = '';
            document.getElementById('progressEta').textContent = '';

            const response = await fetch(endpoint, { method: 'POST', headers, body });
            const data = await response.json();
            document.getElementById('progressTitle').textContent = data.message;
            if (response.ok) {
                scanStartTime = Date.now();
                completionTimes = [];
                checkScanStatus();
            }
        }

        async function downloadReport() {
            const format = document.querySelector('input[name="format"]:checked').value;
            const fields = Array.from(document.querySelectorAll('.field-checkbox:checked')).map(cb => cb.value);

            if (fields.length === 0) {
                alert('Please select at least one field to export.');
                return;
            }

            const filters = {
                login_only: document.getElementById('filterLoginOnly').checked,
                successful_only: document.getElementById('filterSuccessOnly').checked,
                flagged_only: document.getElementById('filterFlaggedOnly').checked
            };

            const mask_credentials = document.getElementById('maskPasswords').checked;
            const include_images = document.getElementById('includeImages').checked;

            const response = await fetch('/api/export', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ format, fields, filters, mask_credentials, include_images })
            });

            if (response.ok) {
                const blob = await response.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.style.display = 'none';
                a.href = url;
                const ext = format === 'zip' ? 'zip' : format;
                a.download = format === 'zip' ? 'snapback_export.zip' : `report.${ext}`;
                document.body.appendChild(a);
                a.click();
                window.URL.revokeObjectURL(url);
                a.remove();
                document.getElementById('exportModal').style.display = 'none';
            } else {
                alert('Failed to generate report.');
            }
        }
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    # Ethical reminder — only test assets you own or are explicitly authorized to test.
    print(f"{Colors.YELLOW}Use this tool only on assets you own or have explicit authorization to test.{Colors.ENDC}")
    main()

