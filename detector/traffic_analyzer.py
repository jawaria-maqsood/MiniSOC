"""
MiniSOC Traffic Analyzer

Contains two related detectors:

1. TrafficSpikeDetector
   Rule: IF packet_count from one source IP > THRESHOLD within TIME_WINDOW
         THEN raise a traffic spike / possible DoS alert.

2. RepeatedConnectionDetector
   Rule: IF one source IP makes N+ connection attempts to the same
         destination_ip:destination_port within a time window
         THEN raise a "Repeated Connection Attempts" alert.

   Deliberately NOT called "brute force" — we are only observing packet-level
   connection attempts, not authentication outcomes. Calling it brute force
   without log-level evidence would overstate what the tool actually knows.
"""

import threading
import config


class TrafficSpikeDetector:
    def __init__(self, threshold=None, window=None):
        self.threshold = threshold or config.PACKET_THRESHOLD
        self.window = window or config.TRAFFIC_WINDOW
        self.activity = {}   # src_ip -> list of timestamps
        self.lock = threading.Lock()
        self.recently_alerted = {}
        self.realert_cooldown = self.window

    def process(self, features: dict):
        src_ip = features["src_ip"]
        now = features["timestamp"]

        with self.lock:
            timestamps = self.activity.setdefault(src_ip, [])
            timestamps.append(now)

            cutoff = now - self.window
            timestamps = [t for t in timestamps if t >= cutoff]
            self.activity[src_ip] = timestamps

            count = len(timestamps)

            if count > self.threshold:
                last_alert = self.recently_alerted.get(src_ip, 0)
                if now - last_alert >= self.realert_cooldown:
                    self.recently_alerted[src_ip] = now
                    return {
                        "alert_type": "Traffic Spike",
                        "source_ip": src_ip,
                        "destination_ip": features["dst_ip"],
                        "description": (
                            f"{count} packets received from {src_ip} within "
                            f"{self.window} seconds, exceeding the baseline threshold "
                            f"of {self.threshold}."
                        ),
                        "recommended_action": (
                            "Investigate for possible denial-of-service activity "
                            "or a misbehaving client."
                        ),
                        "packet_count": count,
                    }
        return None


class RepeatedConnectionDetector:
    def __init__(self, threshold=None, window=None):
        self.threshold = threshold or config.REPEATED_CONNECTION_THRESHOLD
        self.window = window or config.REPEATED_CONNECTION_WINDOW
        # key: (src_ip, dst_ip, dst_port) -> list of timestamps
        self.activity = {}
        self.lock = threading.Lock()
        self.recently_alerted = {}
        self.realert_cooldown = self.window

    def process(self, features: dict):
        if features.get("dst_port") is None:
            return None

        key = (features["src_ip"], features["dst_ip"], features["dst_port"])
        now = features["timestamp"]

        with self.lock:
            timestamps = self.activity.setdefault(key, [])
            timestamps.append(now)

            cutoff = now - self.window
            timestamps = [t for t in timestamps if t >= cutoff]
            self.activity[key] = timestamps

            count = len(timestamps)

            if count >= self.threshold:
                last_alert = self.recently_alerted.get(key, 0)
                if now - last_alert >= self.realert_cooldown:
                    self.recently_alerted[key] = now
                    src_ip, dst_ip, dst_port = key
                    return {
                        "alert_type": "Repeated Connection Attempts",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "description": (
                            f"{count} connection attempts from {src_ip} to "
                            f"{dst_ip}:{dst_port} within {self.window} seconds."
                        ),
                        "recommended_action": (
                            "Review the destination service's logs to determine "
                            "whether these attempts were authorized."
                        ),
                        "attempts": count,
                        "port": dst_port,
                    }
        return None
