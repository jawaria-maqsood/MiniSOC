"""
MiniSOC Risk Engine

Takes one or more raw alerts that fired for the *same* underlying event
(e.g. a port scan that also happens to be hitting a suspicious port) and
combines them into a single incident with a 0-100 risk score and severity.
"""

import config

# Maps a detector's alert_type string to the config.RISK_SCORES key
_ALERT_TYPE_TO_SCORE_KEY = {
    "Port Scan": "port_scan",
    "Traffic Spike": "traffic_spike",
    "Repeated Connection Attempts": "repeated_connection",
    "ML Anomaly": "ml_anomaly",
}


def score_alerts(alerts: list) -> int:
    """
    alerts: list of alert dicts (each has at least 'alert_type').
    Returns an integer risk score, capped at 100.

    Each alert_type is only counted once per incident, even if a detector's
    cooldown boundary lets it fire twice in the same combine window — the
    score should reflect which *kinds* of malicious behavior were observed,
    not be inflated by a single detector re-firing.
    """
    total = 0
    counted_types = set()
    suspicious_port_bonus_applied = False

    for alert in alerts:
        alert_type = alert["alert_type"]
        key = _ALERT_TYPE_TO_SCORE_KEY.get(alert_type)

        if key and alert_type not in counted_types:
            total += config.RISK_SCORES.get(key, 0)
            counted_types.add(alert_type)

        # Bonus points if the destination/observed port is in the
        # suspicious-ports list (telnet, RDP, SMB, etc.) — applied once
        # per incident, not once per alert.
        port = alert.get("port") or alert.get("dst_port")
        if port in config.SUSPICIOUS_PORTS and not suspicious_port_bonus_applied:
            total += config.RISK_SCORES.get("suspicious_port", 0)
            suspicious_port_bonus_applied = True

    return min(total, 100)


def severity_for_score(score: int) -> str:
    for low, high, label in config.SEVERITY_BANDS:
        if low <= score <= high:
            return label
    return "LOW"


def build_incident(alerts: list) -> dict:
    """
    alerts: list of one or more raw alert dicts that apply to the same
            source_ip (and usually the same destination).
    Returns a fully-formed incident dict ready for database.save_incident().
    """
    if not alerts:
        raise ValueError("build_incident requires at least one alert")

    score = score_alerts(alerts)
    severity = severity_for_score(score)

    primary = alerts[0]
    alert_types = ", ".join(sorted({a["alert_type"] for a in alerts}))
    descriptions = " | ".join(a["description"] for a in alerts)
    actions = " | ".join(sorted({a["recommended_action"] for a in alerts}))

    return {
        "source_ip": primary["source_ip"],
        "destination_ip": primary.get("destination_ip"),
        "alert_type": alert_types,
        "risk_score": score,
        "severity": severity,
        "description": descriptions,
        "recommended_action": actions,
    }
