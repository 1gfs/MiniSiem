import re
from datetime import datetime, timezone
from typing import Any

# Common log patterns
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?:(?P<process>\S+?)(?:\[\d+\])?:\s+)?"
    r"(?P<message>.+)$"
)

SSH_FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
SSH_ACCEPTED_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<username>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
SUDO_PATTERN = re.compile(
    r"(?P<username>\S+)\s+:\s+.*COMMAND=(?P<command>.+)$"
)


def parse_log_line(line: str, source: str = "syslog") -> dict[str, Any] | None:
    """Parse a raw log line into a normalized event dict."""
    line = line.strip()
    if not line:
        return None

    event: dict[str, Any] = {
        "source": source,
        "raw_log": line,
        "message": line,
        "event_type": "generic",
        "severity": "info",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    # Try SSH failed login
    match = SSH_FAILED_PATTERN.search(line)
    if match:
        event.update(
            {
                "event_type": "auth_failure",
                "severity": "medium",
                "username": match.group("username"),
                "source_ip": match.group("ip"),
                "message": f"Failed SSH login for user '{match.group('username')}' from {match.group('ip')}",
            }
        )
        return event

    # Try SSH accepted login
    match = SSH_ACCEPTED_PATTERN.search(line)
    if match:
        event.update(
            {
                "event_type": "auth_success",
                "severity": "info",
                "username": match.group("username"),
                "source_ip": match.group("ip"),
                "message": f"Successful SSH login for user '{match.group('username')}' from {match.group('ip')}",
            }
        )
        return event

    # Try sudo command
    match = SUDO_PATTERN.search(line)
    if match:
        event.update(
            {
                "event_type": "privilege_escalation",
                "severity": "medium",
                "username": match.group("username"),
                "message": f"Sudo command executed by {match.group('username')}: {match.group('command')}",
                "metadata": {"command": match.group("command")},
            }
        )
        return event

    # Detect suspicious keywords
    lower = line.lower()
    if any(kw in lower for kw in ("error", "denied", "unauthorized", "forbidden")):
        event["severity"] = "medium"
        event["event_type"] = "security_warning"
    elif any(kw in lower for kw in ("critical", "emergency", "alert")):
        event["severity"] = "high"
        event["event_type"] = "security_alert"

    # Try syslog format for timestamp
    match = SYSLOG_PATTERN.match(line)
    if match:
        event["message"] = match.group("message")

    return event


def parse_json_event(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize a JSON event from the API."""
    return {
        "timestamp": payload.get("timestamp"),
        "source": payload.get("source", "api"),
        "event_type": payload.get("event_type", "generic"),
        "severity": payload.get("severity", "info"),
        "source_ip": payload.get("source_ip") or payload.get("ip"),
        "username": payload.get("username") or payload.get("user"),
        "message": payload.get("message", "API event received"),
        "raw_log": payload.get("raw_log"),
        "metadata": payload.get("metadata", {}),
    }
