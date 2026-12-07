"""
MiniSOC Alert Manager

The glue between "a detector fired" and "an incident exists everywhere it
needs to (DB + live dashboard)".

Includes an aggregation window: rule-based detectors and the ML detector
have different thresholds/cooldowns, so they rarely fire on the exact same
packet even when they're reacting to the same underlying attack. The
aggregator gives alerts for the same source IP a short window (default 4s)
to combine into ONE scored incident, instead of each detector creating its
own separate low-score incident.

Usage from app.py:

    alert_manager = AlertManager(socketio)
    ...
    alert_manager.file_alert(raw_alert)   # combines automatically
"""

import sys
import os
import threading

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import database
from detector.risk_engine import build_incident


class AlertManager:
    def __init__(self, socketio=None, combine_window_seconds=4):
        self.socketio = socketio
        self.combine_window = combine_window_seconds
        # src_ip -> {"alerts": [...], "timer": threading.Timer}
        self._pending = {}
        self._lock = threading.Lock()

    def file_alert(self, raw_alert: dict):
        """
        The preferred entry point for detectors: buffers this alert for its
        source IP and, if this is the first alert for that IP, starts a
        short timer. Any other alerts that fire for the same IP before the
        timer expires get combined into a single incident.
        """
        src_ip = raw_alert["source_ip"]

        with self._lock:
            pending = self._pending.get(src_ip)
            if pending is None:
                pending = {"alerts": [], "timer": None}
                self._pending[src_ip] = pending
                timer = threading.Timer(self.combine_window, self._flush, args=(src_ip,))
                timer.daemon = True
                pending["timer"] = timer
                timer.start()

            pending["alerts"].append(raw_alert)

    def _flush(self, src_ip):
        with self._lock:
            pending = self._pending.pop(src_ip, None)

        if not pending or not pending["alerts"]:
            return

        self.handle_alert(pending["alerts"][0], extra_alerts=pending["alerts"][1:])

    def handle_alert(self, raw_alert: dict, extra_alerts: list = None):
        """
        Immediately builds and saves an incident from one or more alerts.
        Most callers should use file_alert() instead so alerts from
        different detectors get a chance to combine; this is still exposed
        directly for tests/scripts that want to skip the combine window.
        """
        alerts = [raw_alert] + (extra_alerts or [])
        incident = build_incident(alerts)
        saved = database.save_incident(incident)

        if self.socketio:
            self.socketio.emit("new_incident", saved)

        return saved

    def handle_ml_anomaly(self, src_ip, dst_ip=None, details=""):
        """Convenience wrapper for the Isolation Forest output."""
        alert = {
            "alert_type": "ML Anomaly",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "description": details or (
                "Traffic pattern significantly deviates from the observed "
                "baseline according to the Isolation Forest model."
            ),
            "recommended_action": "Review the associated traffic for context "
                                   "before deciding whether action is needed.",
        }
        self.file_alert(alert)
