"""
MiniSOC Port Scan Detector

Rule:
    IF one source IP contacts N+ unique destination ports
    within a T-second sliding window
    THEN raise a port scan alert.

State is kept in memory as:
    activity = {
        "192.168.1.50": [ (port, timestamp), (port, timestamp), ... ]
    }
Old entries fall out of the window automatically on each check.
"""

import time
import threading
import config


class PortScanDetector:
    def __init__(self, threshold=None, window=None):
        self.threshold = threshold or config.PORT_SCAN_THRESHOLD
        self.window = window or config.PORT_SCAN_WINDOW
        self.activity = {}   # src_ip -> list of (dst_port, timestamp)
        self.lock = threading.Lock()
        # Prevents re-alerting every single packet once a scan is already flagged
        self.recently_alerted = {}  # src_ip -> last_alert_timestamp
        self.realert_cooldown = self.window

    def process(self, features: dict):
        """
        Feed one feature dict in. Returns an alert dict if a port scan
        is currently detected for this source IP, else None.
        """
        if features.get("dst_port") is None:
            return None  # nothing to track (e.g. ICMP)

        src_ip = features["src_ip"]
        dst_port = features["dst_port"]
        now = features["timestamp"]

        with self.lock:
            events = self.activity.setdefault(src_ip, [])
            events.append((dst_port, now))

            # Drop anything outside the sliding window
            cutoff = now - self.window
            events = [e for e in events if e[1] >= cutoff]
            self.activity[src_ip] = events

            unique_ports = {p for p, t in events}

            if len(unique_ports) >= self.threshold:
                last_alert = self.recently_alerted.get(src_ip, 0)
                if now - last_alert >= self.realert_cooldown:
                    self.recently_alerted[src_ip] = now
                    return {
                        "alert_type": "Port Scan",
                        "source_ip": src_ip,
                        "destination_ip": features["dst_ip"],
                        "description": (
                            f"{len(unique_ports)} unique destination ports contacted "
                            f"by {src_ip} within {self.window} seconds."
                        ),
                        "recommended_action": (
                            "Investigate source activity and verify whether the "
                            "scan was authorized."
                        ),
                        "unique_ports": len(unique_ports),
                    }
        return None
