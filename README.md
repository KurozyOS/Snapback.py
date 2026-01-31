# Snapback

Asynchronous HTTP/S screenshot and reconnaissance tool with device fingerprinting, default credential testing, and an interactive web GUI.

**Author:** kurozy
**Version:** 1.0.0

## Original idea
[fkasler](https://github.com/fkasler/snapback)

## Features

- **Mass Screenshots** - Capture screenshots of web targets at scale using Playwright
- **Device Fingerprinting** - Identify devices via headers, titles, meta tags, favicon hashes (mmh3), and path probes
- **Default Credential Testing** - Model/version-aware default credential attempts (Basic Auth & form-based)
- **Login Detection** - Automatically detect and highlight login pages
- **Multiple Input Formats** - Supports plain text URLs, Nmap XML, Nessus files, and CSV
- **Interactive Web GUI** - Browse results, filter by status, flag items of interest
- **HTML Reports** - Generate standalone HTML reports with embedded screenshots
- **SQLite Database** - All results stored in a queryable database

## Installation

```bash
# Clone the repository
git clone https://github.com/kurozyOS/snapback.py.git
cd Snapback.py

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Install Playwright browsers
playwright install chromium
```

## Requirements

- Python 3.8+
- Playwright
- httpx
- mmh3
- packaging
- flask
- defusedxml

## Usage

### Basic Scan

```bash
# Scan targets from a text file
python snapback.py targets.txt

# Scan with custom output directory
python snapback.py targets.txt -o results

# Scan with increased concurrency
python snapback.py targets.txt -c 20
```

### With Fingerprinting and Default Credentials

```bash
python snapback.py targets.txt \
    --fingerprint-file fingerprints.json \
    --defaults-json default_creds.json \
    --max-default-tries 5
```

### Using the Web GUI

```bash
# Launch GUI after scan
python snapback.py targets.txt -gui

# Launch GUI only (view existing results)
python snapback.py -gui

# GUI on custom host/port
python snapback.py -gui --gui-host 0.0.0.0 --gui-port 8080
```

### Import from Nmap/Nessus

```bash
# Nmap XML
python snapback.py scan.xml

# Nessus file
python snapback.py scan.nessus

# Multiple files
python snapback.py nmap1.xml nmap2.xml targets.txt
```

## Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `input_files` | Input files (.txt, .xml, .nessus, .csv) | - |
| `-o, --output` | Output directory | `snapback_results` |
| `-c, --concurrency` | Parallel browser tabs | `10` |
| `-p, --proxy` | Proxy server URL | - |
| `-d, --delay` | Post-load delay (seconds) | `0` |
| `-r, --retries` | Retry count for failed URLs | `1` |
| `--creds-file` | Fallback credentials file | - |
| `--defaults-json` | Vendor/model-aware creds JSON | - |
| `--fingerprint-file` | Technology fingerprints JSON | `fingerprints.json` |
| `--no-sandbox` | Disable browser sandbox | `false` |
| `--fresh` | Delete old output directory | `false` |
| `--headful` | Run browser with UI (debug) | `false` |
| `--nav-timeout` | Navigation timeout (ms) | `60000` |
| `--max-default-tries` | Max credential attempts per host | `5` |
| `--try-default-creds` | Test creds on all login pages | `false` |
| `-v, --verbose` | Enable debug logging | `false` |
| `-gui` | Launch web GUI | `false` |
| `--rescan-errors` | Rescan failed URLs only | `false` |
| `--export-report` | Export flagged items to zip | `false` |

## Fingerprint File Format

```json
[
  {
    "name": "Device Name",
    "vendor": "VendorX",
    "product": "ProductY",
    "category": "printer",
    "auth_type": "form",
    "evidence": {
      "header": [{"header_name": "server", "pattern": "GoAhead"}],
      "realm": [{"pattern": "Admin Login"}],
      "title": [{"pattern": "Web Interface"}],
      "favicon_mmh3": [123456789],
      "paths": [{"path": "/info.xml", "pattern": "<Model>([^<]+)</Model>"}]
    },
    "confidence": 90
  }
]
```

## Default Credentials File Format

```json
{
  "VendorX": {
    "ProductY": {
      "*": {
        "auth_type": "form",
        "creds": ["admin:admin", "admin:password"],
        "form": {
          "username_selector": "input[name='username']",
          "password_selector": "input[name='password']",
          "submit_selector": "button[type='submit']"
        }
      }
    }
  }
}
```

## Output Structure

```
snapback_results/
├── snapback.db          # SQLite database with all results
├── report.html          # HTML report
├── *.html               # Saved HTML responses
├── *.png                # Screenshots
└── login_forms/         # Screenshots of login pages
```

## Disclaimer

This tool is intended for authorized security testing and reconnaissance only. Always obtain proper authorization before scanning targets. The author is not responsible for misuse of this tool.

## License

MIT License
