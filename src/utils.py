from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import unquote

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]

SUSPICIOUS_PATH_KEYWORDS = (
    "/admin",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "../",
    "..\\",
    "/etc/passwd",
    "cmd.exe",
    "powershell",
    "/.env",
    "/config",
    "/login",
    "/robots.txt",
)

AUTH_FAIL_KEYWORDS = (
    "failed password",
    "invalid password",
    "login failed",
    "authentication failure",
    "failed login",
)

AUTH_SUCCESS_KEYWORDS = (
    "accepted password",
    "accepted publickey",
    "accepted keyboard-interactive",
    "login successful",
    "success login",
    "successful login",
    "logged in",
)

AUTHENTICATED_REGEX = re.compile(r"(?<!not )(?<!never )\bauthenticated\b")

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_REGEX = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
SOURCE_IP_REGEX = re.compile(r"\bfrom\s+([0-9A-Fa-f:.]+)(?=[\s,;]|$)", re.IGNORECASE)
ISO_TS_REGEX = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
SYSLOG_TS_REGEX = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
NGINX_TS_REGEX = re.compile(r"\[(\d{1,2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})\s+[+-]\d{4}\]")
HTTP_METHOD_REGEX = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)", re.IGNORECASE)
STATUS_REGEX = re.compile(r'"\s+(\d{3})(?:\s|$)')
USER_AGENT_REGEX = re.compile(r'"[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"([^"]*)"')
USERNAME_PATTERNS = (
    re.compile(r"\buser(?:name)?[=:]\s*([A-Za-z0-9_.@-]+)", re.IGNORECASE),
    re.compile(r"invalid user\s+([A-Za-z0-9_.@=-]+)", re.IGNORECASE),
    re.compile(r"for\s+([A-Za-z0-9_.@=-]+)\s+from\s+", re.IGNORECASE),
)
EVENT_TYPE_ALIASES = {
    "authentication_failure": "AUTH_FAIL",
    "auth_failure": "AUTH_FAIL",
    "login_failure": "AUTH_FAIL",
    "failed_login": "AUTH_FAIL",
    "authentication_success": "AUTH_SUCCESS",
    "auth_success": "AUTH_SUCCESS",
    "login_success": "AUTH_SUCCESS",
    "successful_login": "AUTH_SUCCESS",
}


def extract_timestamp(line: str, default_year: int | None = None) -> datetime | None:
    match = ISO_TS_REGEX.search(line)
    if match:
        value = match.group(1).replace("T", " ")
        return _parse_datetime(value, "%Y-%m-%d %H:%M:%S")

    match = NGINX_TS_REGEX.search(line)
    if match:
        return _parse_datetime(match.group(1), "%d/%b/%Y:%H:%M:%S")

    match = SYSLOG_TS_REGEX.search(line)
    if match:
        now = datetime.now()
        parsed = _parse_datetime(f"{default_year or now.year} {match.group(1)}", "%Y %b %d %H:%M:%S")
        # Syslog omits the year, so a date well in the future belongs to last year.
        if parsed and default_year is None and parsed > now + timedelta(days=1):
            return _parse_datetime(f"{now.year - 1} {match.group(1)}", "%Y %b %d %H:%M:%S")
        return parsed

    return None


def extract_ip(line: str) -> str | None:
    json_value = _load_json(line)
    if json_value:
        for key in ("src_ip", "source_ip", "client_ip", "remote_addr", "ip"):
            value = normalize_ip(json_value.get(key))
            if value:
                return value

    # Auth logs put the attacker-chosen username before "from <source>", so the last
    # "from" address is the real one. Web access logs start with the client address.
    if not is_web_access_line(line):
        for candidate in reversed(SOURCE_IP_REGEX.findall(line)):
            value = normalize_ip(candidate.rstrip(".:")) or normalize_ip(candidate)
            if value:
                return value

    addresses = find_ips(line)
    return addresses[0] if addresses else None


def find_ips(line: str) -> list[str]:
    """Return valid IPv4 and IPv6 addresses in the order they appear."""
    matches = sorted(
        [*IP_REGEX.finditer(line), *IPV6_REGEX.finditer(line)],
        key=lambda match: match.start(),
    )
    return [value for match in matches if (value := normalize_ip(match.group(0)))]


def normalize_ip(value: object) -> str | None:
    """Return the canonical address, or None.

    IPv6 zone IDs ("fe80::1%eth0") may contain arbitrary text, including shell
    syntax, so they are refused rather than passed on as part of an address.
    """
    text = str(value or "").strip()
    if "%" in text or text == "::":
        return None
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def is_web_access_line(line: str) -> bool:
    return bool(NGINX_TS_REGEX.search(line) and HTTP_METHOD_REGEX.search(line))


def extract_username(line: str) -> str | None:
    json_value = _load_json(line)
    if json_value:
        for key in ("username", "user", "account", "principal"):
            value = json_value.get(key)
            if value:
                return str(value).strip().lower()

    for pattern in USERNAME_PATTERNS:
        match = pattern.search(line)
        if match:
            username = match.group(1).strip()
            if username.lower().startswith("user="):
                username = username.split("=", 1)[1]
            return username.lower()
    return None


def find_endpoint(line: str) -> str | None:
    json_value = _load_json(line)
    if json_value:
        for key in ("path", "url", "uri", "request_uri", "endpoint"):
            value = json_value.get(key)
            if value:
                return str(value)

    match = HTTP_METHOD_REGEX.search(line)
    return match.group(2) if match else None


def guess_event_type(line: str) -> str:
    json_value = _load_json(line)
    if json_value:
        event_name = str(json_value.get("event_type") or json_value.get("event") or json_value.get("action") or "")
        normalized = event_name.lower().replace(" ", "_").replace("-", "_")
        if normalized in EVENT_TYPE_ALIASES:
            return EVENT_TYPE_ALIASES[normalized]

    lowered = line.lower()
    if any(keyword in lowered for keyword in AUTH_FAIL_KEYWORDS):
        return "AUTH_FAIL"
    if any(keyword in lowered for keyword in AUTH_SUCCESS_KEYWORDS) or AUTHENTICATED_REGEX.search(lowered):
        return "AUTH_SUCCESS"
    return "OTHER"


def extract_status_code(line: str) -> int | None:
    json_value = _load_json(line)
    if json_value:
        for key in ("status", "status_code", "http_status"):
            value = json_value.get(key)
            if value is not None:
                try:
                    status = int(value)
                except (TypeError, ValueError, OverflowError):
                    return None
                return status if 100 <= status <= 599 else None

    match = STATUS_REGEX.search(line)
    if not match:
        return None
    return int(match.group(1))


def extract_user_agent(line: str) -> str | None:
    json_value = _load_json(line)
    if json_value:
        value = json_value.get("user_agent") or json_value.get("ua")
        return str(value) if value else None

    match = USER_AGENT_REGEX.search(line)
    return match.group(1) if match else None


def detect_log_format(line: str) -> str:
    if _load_json(line):
        return "json"
    if is_web_access_line(line):
        return "web_access"
    if "sshd" in line.lower() or SYSLOG_TS_REGEX.search(line):
        return "syslog"
    if ISO_TS_REGEX.search(line):
        return "iso_text"
    return "unknown"


def is_suspicious_endpoint(endpoint: str | None) -> bool:
    if not endpoint:
        return False
    # Decode twice so encoded and double-encoded traversal ("%252e%252e%252f") is caught.
    lowered = unquote(unquote(endpoint)).lower()
    return any(keyword in lowered for keyword in SUSPICIOUS_PATH_KEYWORDS)


def risk_label(score: int) -> str:
    if score >= 80:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def risk_color(label: str) -> str:
    return {"HIGH": "RED", "MEDIUM": "AMBER", "LOW": "GREEN"}.get(label, "GRAY")


def parse_log_text(log_text: str) -> pd.DataFrame:
    events = []

    for idx, line in enumerate(log_text.splitlines()):
        if not line.strip():
            continue

        events.append(
            {
                "line_no": idx + 1,
                "timestamp": extract_timestamp(line),
                "ip": extract_ip(line),
                "username": extract_username(line),
                "event_type": guess_event_type(line),
                "endpoint": find_endpoint(line),
                "status_code": extract_status_code(line),
                "user_agent": extract_user_agent(line),
                "format": detect_log_format(line),
                "raw": line,
            }
        )

    return pd.DataFrame(
        events,
        columns=[
            "line_no",
            "timestamp",
            "ip",
            "username",
            "event_type",
            "endpoint",
            "status_code",
            "user_agent",
            "format",
            "raw",
        ],
    )


def top_ip_counts(df: pd.DataFrame, limit: int = 5) -> pd.DataFrame:
    if df.empty or "ip" not in df:
        return pd.DataFrame(columns=["ip", "count"])

    top_ips = df["ip"].dropna().value_counts().head(limit).reset_index()
    top_ips.columns = ["ip", "count"]
    return top_ips


def load_text_file(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def _parse_datetime(value: str, fmt: str) -> datetime | None:
    try:
        return datetime.strptime(value, fmt)
    except ValueError:
        return None


def _load_json(line: str) -> dict[str, object] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        value = json.loads(stripped)
    except (ValueError, RecursionError):  # bad syntax, oversized integers, or extreme nesting
        return None
    return value if isinstance(value, dict) else None
