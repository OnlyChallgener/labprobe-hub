"""Shared firmware terminal presence normalization for Hub and Router Core."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

PRESENCE_KEYS = ("presenceState", "onlineState", "online_state", "onlineStatus", "status", "state")
NEW_TERMINAL_KEYS = ("ipv6List", "addresses", "devModel", "onlineDuration", "offlinetime", "switchPort", "port")
ONLINE_STATES = {"1", "online", "connected", "associated", "up", "reachable", "active", "on", "true"}
OFFLINE_STATES = {"3", "4", "offline", "disconnected", "down", "left", "inactive", "off", "false"}
UNKNOWN_STATES = {"0", "2", "online_unconfirm", "online_unconfirmed", "unconfirmed", "unknown", "sleeping", "sleep"}


def terminal_rows(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if not isinstance(payload, dict):
        return []
    rows = payload.get("list") or payload.get("user_list") or payload.get("userList")
    if isinstance(rows, dict):
        rows = rows.get("list") or rows.get("user_list") or rows.get("userList")
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _has_value(value: Any) -> bool:
    return value is not None and (not isinstance(value, str) or bool(value.strip()))


def _bool_value(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "on", "online", "connected"}:
        return True
    if text in {"0", "false", "no", "off", "offline", "disconnected"}:
        return False
    return None


def _normalized_state(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "online" if value else "offline"
    if isinstance(value, (int, float)):
        value = str(int(value))
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in ONLINE_STATES:
        return "online"
    if text in OFFLINE_STATES:
        return "offline"
    if text in UNKNOWN_STATES:
        return "unknown"
    return None


def strict_terminal_schema(payload: Any) -> bool:
    if isinstance(payload, dict):
        collection = payload.get("terminalCollection")
        if isinstance(collection, dict) and isinstance(collection.get("strictFirmwarePresence"), bool):
            return bool(collection["strictFirmwarePresence"])
    return any(
        any(key in row and _has_value(row.get(key)) for key in PRESENCE_KEYS)
        and any(key in row and _has_value(row.get(key)) for key in NEW_TERMINAL_KEYS)
        for row in terminal_rows(payload)
    )


def normalize_terminal_presence(row: Dict[str, Any], strict: bool = False) -> Tuple[bool, str]:
    if strict and _bool_value(row.get("changed")) is True:
        return False, "offline"
    for key in PRESENCE_KEYS:
        if key not in row or not _has_value(row.get(key)):
            continue
        state = _normalized_state(row.get(key))
        if state is not None:
            return state == "online", state
    if "online" in row:
        online = _bool_value(row.get("online"))
        if online is not None:
            return online, "online" if online else "offline"
    return (False, "unknown") if strict else (True, "online")


def terminal_presence_counts(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"total": 0, "online": 0, "offline": 0, "unknown": 0}
    for row in rows:
        counts["total"] += 1
        _online, state = normalize_terminal_presence(row, strict=True)
        counts[state] += 1
    return counts
