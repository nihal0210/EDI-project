"""Session feature vector and sequence extraction for Watchtower ML service."""

from __future__ import annotations

from datetime import datetime
import math
from typing import Any

SENSITIVE_KEYWORDS = ("config", "secret", "finance", "audit", "customer")


def parse_iso_ts(value: str) -> float:
    """Parse ISO-8601 UTC timestamp string into Unix seconds."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    return datetime.fromisoformat(normalized).timestamp()


def classify_resource(resource: str | None) -> str:
    """Classify resource path into none, sensitive, or normal."""
    if not resource:
        return "none"
    lower = resource.lower()
    if any(kw in lower for kw in SENSITIVE_KEYWORDS):
        return "sensitive"
    return "normal"


def extract_session_features(events: list[dict[str, Any]]) -> list[float]:
    """
    Compute the 9 session feature vector defined in PRD Section 9.7:
    [event_count, distinct_resources, distinct_ips, duration_seconds,
     failed_ratio, hour_sin, hour_cos, total_bytes, mean_gap_seconds].
    """
    if not events:
        return [0.0] * 9

    ordered = sorted(events, key=lambda e: parse_iso_ts(str(e.get("timestamp", "1970-01-01T00:00:00Z"))))
    timestamps = [parse_iso_ts(str(e["timestamp"])) for e in ordered]

    event_count = float(len(ordered))
    resources = {str(e["resource"]) for e in ordered if e.get("resource")}
    ips = {str(e["ip_hash"]) for e in ordered if e.get("ip_hash")}

    duration_seconds = max(0.0, timestamps[-1] - timestamps[0])
    failed_count = sum(
        1 for e in ordered if e.get("status") == "failed" or e.get("type") == "login_failed"
    )
    failed_ratio = failed_count / event_count

    first_dt = datetime.fromtimestamp(timestamps[0], tz=datetime.now().astimezone().tzinfo)
    # Use UTC hour for time-of-day encoding
    utc_hour = float(datetime.utcfromtimestamp(timestamps[0]).hour)
    angle = 2.0 * math.pi * (utc_hour / 24.0)
    hour_sin = math.sin(angle)
    hour_cos = math.cos(angle)
    _ = first_dt

    total_bytes = 0.0
    for e in ordered:
        meta = e.get("meta")
        if isinstance(meta, dict) and isinstance(meta.get("bytes"), (int, float)):
            total_bytes += float(meta["bytes"])
        elif isinstance(e.get("bytes"), (int, float)):
            total_bytes += float(e["bytes"])

    gaps = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
    mean_gap_seconds = sum(gaps) / len(gaps) if gaps else 0.0

    return [
        event_count,
        float(len(resources)),
        float(len(ips)),
        duration_seconds,
        failed_ratio,
        hour_sin,
        hour_cos,
        total_bytes,
        mean_gap_seconds,
    ]


def extract_sequence_tokens(events: list[dict[str, Any]]) -> list[str]:
    """Return ordered sequence tokens '<event_type>:<resource_class>' with START and optional END."""
    if not events:
        return []
    ordered = sorted(events, key=lambda e: parse_iso_ts(str(e.get("timestamp", "1970-01-01T00:00:00Z"))))
    tokens = ["<START>"]
    for e in ordered:
        ev_type = str(e.get("type", "unknown"))
        res_class = classify_resource(e.get("resource"))
        tokens.append(f"{ev_type}:{res_class}")
    # Only close with <END> once the session has logged out; in-progress prefixes should not be
    # penalized for a premature <END> transition.
    if ordered[-1].get("type") == "logout":
        tokens.append("<END>")
    return tokens
