# GhostLink

**GhostLink** is a lightweight Flask web application for analyzing URLs for common suspicious and phishing-like patterns.

## Features

- Clean, responsive web UI (`GhostLink Security Scanner`) with accessible form submission (supports pressing Enter), inline validation, and safe DOM rendering (`textContent`, no `innerHTML` injection)
- Strict URL normalization and validation (rejects non-HTTP(S) schemes such as `javascript:`, `data:`, `ftp://`, `file://`, malformed ports/IPv6, invalid hostnames, whitespace/control characters, and oversized payloads)
- Rule-based URL risk scoring (0–100) with human-readable analysis details
- Risk classification: **SAFE**, **SUSPICIOUS**, or **DANGEROUS**
- JSON API endpoints (`POST /scan` and `GET /health`) with consistent JSON error responses (`400`, `404`, `405`, `413`)
- Baseline security headers on all responses (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`)
- Automated unit and API test suite (`tests/test_app.py`)

## Project Structure

```text
GhostLink/
├── app.py              # Flask application and URL analyzer
├── templates/
│   └── index.html      # GhostLink web UI
├── tests/
│   └── test_app.py     # Unit and API tests
├── requirements.txt    # Python dependencies
├── .gitignore
└── README.md
```

## Requirements

- Python 3.10+
- Flask 3.x (installed via `requirements.txt`)

## Setup & Running Locally

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

By default, the server starts at `http://127.0.0.1:5000` with `debug=False`.

### Optional Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Interface to bind the server to |
| `PORT` | `5000` | Port to listen on |
| `FLASK_DEBUG` | `false` | Set to `true` to enable Flask debug mode locally |

> **Warning:** Do not enable `FLASK_DEBUG=true` in production.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## API

### `GET /`

Serves the GhostLink web interface.

### `GET /health`

Health-check endpoint returning:

```json
{
  "status": "ok"
}
```

### `POST /scan`

Analyzes a URL and returns its risk score, status, and matching reasons.

**Request body:**

```json
{
  "url": "http://example-login-verify.com/update"
}
```

- If no scheme is provided, `https://` is prepended automatically.
- Explicit non-HTTP(S) schemes (e.g. `ftp://`, `javascript:`, `data:`), missing/invalid hostnames, invalid ports, whitespace/control characters, empty strings, non-string `url` values, and URLs longer than 2048 characters return HTTP `400` with `{ "error": "..." }`.
- Request bodies over 64 KB return HTTP `413`.

**Example response (`200 OK`):**

```json
{
  "url": "http://example-login-verify.com/update",
  "score": 60,
  "status": "DANGEROUS",
  "reasons": [
    "HTTPS is not enabled",
    "Suspicious keyword: login",
    "Suspicious keyword: verify",
    "Suspicious keyword: update",
    "Multiple hyphens in domain"
  ]
}
```

## Risk Scoring Rules

| Check | Points |
| --- | ---: |
| HTTPS is not enabled (`http://`) | +20 |
| IP address used instead of domain (IPv4 or IPv6) | +30 |
| `@` symbol found in URL netloc | +25 |
| Non-standard port (anything other than `80` or `443`) | +10 |
| URL length exceeds 100 characters | +10 |
| Suspicious keyword in URL (`login`, `verify`, `password`, `banking`, `free`, `winner`, `update`) | +10 each |
| Two or more hyphens (`-`) in domain | +10 |
| Excessive subdomains (5 or more domain labels) | +10 |
| Punycode (`xn--`) IDN label in domain | +15 |

The total score is capped at **100**:

- **0–29:** `SAFE`
- **30–59:** `SUSPICIOUS`
- **60–100:** `DANGEROUS`

If no rules match, the analyzer returns `"No obvious suspicious patterns detected"`.

## Disclaimer

GhostLink uses static heuristic checks only. It does not perform live DNS lookups, TLS certificate verification, threat-intelligence queries, or page-content scanning, so results should be treated as basic indicators rather than definitive security verdicts.
