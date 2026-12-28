from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# Reject oversized request payloads early (64 KB is far above any valid URL payload).
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

MAX_URL_LENGTH = 2048

SUSPICIOUS_WORDS = (
    "login",
    "verify",
    "password",
    "banking",
    "free",
    "winner",
    "update",
)

_EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_STANDARD_PORTS = {80, 443}


def _is_ip_address(host: str) -> bool:
    """Return True if host is a valid IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_valid_hostname(host: str) -> bool:
    """Validate that host is an IP address, localhost, or a syntactically valid domain."""
    if not host:
        return False

    if _is_ip_address(host):
        return True

    normalized = host.rstrip(".")
    if normalized == "localhost":
        return True

    if len(normalized) > 253 or "." not in normalized:
        return False

    labels = normalized.split(".")
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


def _normalize_url(raw_url: str) -> tuple[str | None, str | None]:
    """Validate and normalize raw URL input. Returns (url, error)."""
    if not isinstance(raw_url, str):
        return None, "URL must be a string."

    url = raw_url.strip()
    if not url:
        return None, "Enter a URL first."

    if len(url) > MAX_URL_LENGTH:
        return None, f"URL is too long (maximum {MAX_URL_LENGTH} characters)."

    if _CONTROL_OR_SPACE_RE.search(url):
        return None, "URL must not contain spaces or control characters."

    if url.startswith("//"):
        return None, "Invalid URL. Include a valid domain (e.g., https://example.com)."

    scheme_match = _EXPLICIT_SCHEME_RE.match(url)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        rest = url[scheme_match.end():]
        if scheme not in ("http", "https"):
            return None, "Only http:// and https:// URLs are supported."
        if not rest.startswith("//"):
            return None, "Invalid URL format. Use http:// or https:// followed by a domain."
        # Normalize the scheme to lowercase for consistent checks and output.
        url = f"{scheme}:{rest}"
    else:
        url = f"https://{url}"

    if len(url) > MAX_URL_LENGTH:
        return None, f"URL is too long (maximum {MAX_URL_LENGTH} characters)."

    return url, None


def scan_url(raw_url: str) -> tuple[dict | None, str | None]:
    """Analyze a URL using static heuristic rules. Returns (result, error)."""
    url, error = _normalize_url(raw_url)
    if error or url is None:
        return None, error or "Invalid URL."

    try:
        parsed = urlparse(url)
        # Accessing parsed.port forces validation (raises ValueError for invalid/out-of-range ports).
        port = parsed.port
    except ValueError:
        return None, "Invalid URL or port number."

    domain = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not _is_valid_hostname(domain):
        return None, "Invalid URL. Provide a valid domain name or IP address."

    score = 0
    reasons: list[str] = []

    if parsed.scheme != "https":
        score += 20
        reasons.append("HTTPS is not enabled")

    is_ip = _is_ip_address(domain)
    if is_ip:
        score += 30
        reasons.append("IP address used instead of domain")

    if "@" in parsed.netloc:
        score += 25
        reasons.append("Suspicious @ symbol found")

    if port is not None and port not in _STANDARD_PORTS:
        score += 10
        reasons.append(f"Non-standard port used: {port}")

    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL")

    lowered_url = url.lower()
    for word in SUSPICIOUS_WORDS:
        if word in lowered_url:
            score += 10
            reasons.append(f"Suspicious keyword: {word}")

    normalized_domain = domain.rstrip(".")
    if not is_ip:
        if normalized_domain.count("-") >= 2:
            score += 10
            reasons.append("Multiple hyphens in domain")

        labels = normalized_domain.split(".")
        if len(labels) >= 5:
            score += 10
            reasons.append("Excessive subdomains in domain")

        if any(label.startswith("xn--") for label in labels):
            score += 15
            reasons.append("Punycode (IDN) domain detected")

    score = min(score, 100)

    if score >= 60:
        status = "DANGEROUS"
    elif score >= 30:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"

    if not reasons:
        reasons.append("No obvious suspicious patterns detected")

    return {
        "url": url,
        "score": score,
        "status": status,
        "reasons": reasons,
    }, None


@app.after_request
def add_security_headers(response):
    """Apply baseline security headers to all HTTP responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:;",
    )
    return response


@app.errorhandler(413)
def payload_too_large(_error):
    return jsonify({"error": "Request payload is too large."}), 413


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith("/scan") or request.accept_mimetypes.best == "application/json":
        return jsonify({"error": "Resource not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({"error": "Method not allowed."}), 405


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Expected a JSON object with a 'url' field."}), 400

    raw_url = data.get("url")
    result, error = scan_url(raw_url)
    if error:
        return jsonify({"error": error}), 400

    return jsonify(result)


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    app.run(host=host, port=port, debug=debug)
