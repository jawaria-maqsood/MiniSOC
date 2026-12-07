"""
MiniSOC ML Feature Aggregator

The Isolation Forest model expects a per-source-IP snapshot:
    [packet_size, packets_per_second, unique_ports, connection_count]

Raw packets arrive one at a time, so this class keeps a short sliding
window per source IP and computes that snapshot on every packet.
"""

import threading
import config


class MLFeatureAggregator:
    def __init__(self, window=None):
        self.window = window or config.TRAFFIC_WINDOW
        # src_ip -> list of (timestamp, dst_port, packet_size)
        self.activity = {}
        self.lock = threading.Lock()

    def update_and_get_snapshot(self, features: dict) -> dict:
        src_ip = features["src_ip"]
        now = features["timestamp"]

        with self.lock:
            events = self.activity.setdefault(src_ip, [])
            events.append((now, features.get("dst_port"), features["packet_size"]))

            cutoff = now - self.window
            events = [e for e in events if e[0] >= cutoff]
            self.activity[src_ip] = events

            unique_ports = len({e[1] for e in events if e[1] is not None})
            connection_count = len(events)
            packets_per_second = connection_count / self.window

            return {
                "packet_size": features["packet_size"],
                "packets_per_second": round(packets_per_second, 2),
                "unique_ports": unique_ports,
                "connection_count": connection_count,
            }
