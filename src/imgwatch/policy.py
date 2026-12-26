"""Which change events are worth an alert (SPEC section 5.4). Pure functions only."""

from imgwatch.scanner import Finding, Severity

ALERT_WHEN_RULE_MET = frozenset({"NEW", "KEV_ADDED", "FIX_AVAILABLE"})


def meets_alert_rule(f: Finding) -> bool:
    """Known-exploited, or Critical, or High with a fix available."""
    return (
        f.known_exploited
        or f.severity is Severity.CRITICAL
        or (f.severity is Severity.HIGH and f.fix_state == "fixed")
    )


def should_alert(event_type: str, now: Finding | None, before: Finding | None = None) -> bool:
    if event_type == "BASELINE":
        return True  # one summary line per image, never one line per finding
    if event_type == "RESOLVED" or now is None:
        return False
    if event_type in ALERT_WHEN_RULE_MET:
        return meets_alert_rule(now)
    if event_type == "SEVERITY_CHANGED":
        # Only when the change makes it cross into the rule; downgrades never alert.
        return before is not None and meets_alert_rule(now) and not meets_alert_rule(before)
    raise ValueError(f"unknown event type: {event_type}")
