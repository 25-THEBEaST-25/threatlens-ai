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
    "failed keyboard-interactive",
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

IP_REGEX = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?![\w:]|\.\d)"  # IPv6
    r"|\b(?:\d{1,3}\.){3}\d{1,3}\b"  # IPv4
)
ZONE_ID_REGEX = re.compile(r"%[A-Za-z0-9._-]{1,15}\Z")
SOURCE_IP_REGEX = re.compile(r"\bfrom\s+\[?([0-9A-Fa-f:.]+)", re.IGNORECASE)
# Anchored to the syslog tag so text inside a username cannot imitate it.
SSHD_LINE_REGEX = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8}|\d{4}-\S+)\s+\S+\s+sshd[\w-]*(?:\[\d+\])?:")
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
    json_value = _load_json(line)
    if json_value:
        for key in ("timestamp", "@timestamp", "time", "datetime", "ts"):
            match = ISO_TS_REGEX.match(str(json_value.get(key) or ""))
            if match:
                return _parse_iso(match)

    # Check the line's own leading timestamp first: usernames and URLs later in the
    # line are attacker-controlled and may contain a date.
    match = ISO_TS_REGEX.match(line.lstrip(" ["))
    if match:
        return _parse_iso(match)

    match = SYSLOG_TS_REGEX.search(line)
    if match:
        now = datetime.now()
        parsed = _parse_datetime(f"{default_year or now.year} {match.group(1)}", "%Y %b %d %H:%M:%S")
        # Syslog omits the year, so a date well in the future belongs to last year.
        if parsed and default_year is None and parsed > now + timedelta(days=1):
            return _parse_datetime(f"{now.year - 1} {match.group(1)}", "%Y %b %d %H:%M:%S")
        return parsed

    match = NGINX_TS_REGEX.search(line)
    if match:
        return _parse_datetime(match.group(1), "%d/%b/%Y:%H:%M:%S")

    match = ISO_TS_REGEX.search(line)
    if match:
        return _parse_iso(match)

    return None


def extract_ip(line: str) -> str | None:
    json_value = _load_json(line)
    if json_value:
        for key in ("src_ip", "source_ip", "client_ip", "remote_addr", "ip"):
            value = normalize_ip(json_value.get(key))
            if value:
                return value

    is_sshd = bool(SSHD_LINE_REGEX.match(line))
    if not is_sshd and is_web_access_line(line):
        # The client address leads the line, optionally after a virtual host.
        client = find_ips(" ".join(line.split(maxsplit=2)[:2]))
        if client:
            return client[0]

    sources = [found[0] for token in SOURCE_IP_REGEX.findall(line) if (found := find_ips(token))]
    if sources:
        # sshd writes "from <source>" after the attacker-chosen username, so the last wins.
        # Other formats are ambiguous when several appear; prefer a public address so a
        # forged internal one cannot hide the event behind the default allowlist.
        public = [] if is_sshd else [source for source in sources if ip_address(source).is_global]
        return (public or sources)[-1]

    addresses = find_ips(line)
    return addresses[0] if addresses else None


def find_ips(line: str) -> list[str]:
    """Return valid IPv4 and IPv6 addresses in the order they appear."""
    return [value for match in IP_REGEX.finditer(line) if (value := normalize_ip(match.group(0)))]


def normalize_ip(value: object) -> str | None:
    """Return the canonical address, or None.

    Python accepts any text as an IPv6 zone ID ("fe80::1%eth0"), including shell
    syntax, so only a plain interface name is accepted, and it is dropped.
    IPv4-mapped IPv6 becomes IPv4 so allowlists and grouping see one address.
    """
    text = ZONE_ID_REGEX.sub("", str(value or "").strip())
    if "%" in text or text == "::":
        return None
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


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
                "username": _encodable(extract_username(line)),
                "event_type": guess_event_type(line),
                "endpoint": _encodable(find_endpoint(line)),
                "status_code": extract_status_code(line),
                "user_agent": _encodable(extract_user_agent(line)),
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


def _encodable(value: str | None) -> str | None:
    """Replace lone surrogates, which JSON escapes can produce but UTF-8 output cannot hold."""
    return value.encode("utf-8", errors="replace").decode("utf-8") if value else value


def _parse_iso(match: re.Match[str]) -> datetime | None:
    return _parse_datetime(match.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")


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
