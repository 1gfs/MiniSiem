from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from siem import config
from siem.database import get_recent_events_by_ip, insert_alert


def load_rules(path: Path | None = None) -> list[dict[str, Any]]:
    rules_path = path or config.DEFAULT_RULES
    if not rules_path.exists():
        return []
    with open(rules_path) as f:
        data = yaml.safe_load(f) or []
    return data if isinstance(data, list) else []


def evaluate_rules(event: dict[str, Any], event_id: int) -> list[dict[str, Any]]:
    """Run all detection rules against a newly ingested event. Returns created alerts."""
    alerts: list[dict[str, Any]] = []
    rules = load_rules()

    for rule in rules:
        alert = _evaluate_rule(rule, event, event_id)
        if alert:
            alert_id = insert_alert(alert)
            alert["id"] = alert_id
            alerts.append(alert)

    return alerts


def _evaluate_rule(rule: dict, event: dict, event_id: int) -> dict | None:
    name = rule.get("name", "unknown")
    rule_event_type = rule.get("event_type")

    if rule_event_type and event.get("event_type") != rule_event_type:
        return None

    # Brute force detection
    if name == "brute_force_ssh" and event.get("source_ip"):
        threshold = rule.get("threshold", config.BRUTE_FORCE_THRESHOLD)
        window = rule.get("window_seconds", config.BRUTE_FORCE_WINDOW_SECONDS)
        since = (datetime.now(timezone.utc) - timedelta(seconds=window)).isoformat()
        recent = get_recent_events_by_ip(
            event["source_ip"], "auth_failure", since
        )
        if len(recent) >= threshold:
            return {
                "rule_name": name,
                "severity": rule.get("severity", "high"),
                "title": f"Brute force SSH attack from {event['source_ip']}",
                "description": (
                    f"{len(recent)} failed login attempts from {event['source_ip']} "
                    f"in the last {window} seconds."
                ),
                "event_ids": [e["id"] for e in recent],
            }

    # Privilege escalation
    if name == "privilege_escalation" and event.get("event_type") == "privilege_escalation":
        return {
            "rule_name": name,
            "severity": rule.get("severity", "medium"),
            "title": f"Privilege escalation by {event.get('username', 'unknown')}",
            "description": event.get("message", "Sudo command detected"),
            "event_ids": [event_id],
        }

    # Keyword matching on any log
    keywords = rule.get("keywords")
    if keywords:
        message = (event.get("message") or "").lower()
        raw = (event.get("raw_log") or "").lower()
        combined = f"{message} {raw}"
        for kw in keywords:
            if kw.lower() in combined:
                return {
                    "rule_name": name,
                    "severity": rule.get("severity", "high"),
                    "title": f"Suspicious activity detected: '{kw}'",
                    "description": f"Log matched keyword '{kw}': {event.get('message', '')[:200]}",
                    "event_ids": [event_id],
                }

    # Off-hours login
    if rule.get("off_hours") and event.get("event_type") == "auth_success":
        try:
            ts = datetime.fromisoformat(event.get("timestamp", ""))
            hour = ts.hour
            if hour < 6 or hour >= 22:
                return {
                    "rule_name": name,
                    "severity": rule.get("severity", "medium"),
                    "title": f"Off-hours login: {event.get('username', 'unknown')}",
                    "description": (
                        f"Successful login at {ts.strftime('%H:%M UTC')} "
                        f"from {event.get('source_ip', 'unknown')}"
                    ),
                    "event_ids": [event_id],
                }
        except (ValueError, TypeError):
            pass

    return None
