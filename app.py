"""
MiniSOC — Main Application

Run with (on Kali, needs root for raw sockets):
    sudo python3 app.py

Then open http://127.0.0.1:5000 in a browser.
"""

import threading
import config
from flask import Flask, jsonify, render_template, request
from flask_socketio import SocketIO

from database import database
from detector.packet_capture import start_capture
from detector.port_scan import PortScanDetector
from detector.traffic_analyzer import TrafficSpikeDetector, RepeatedConnectionDetector
from detector.ml_feature_aggregator import MLFeatureAggregator
from detector import anomaly_detector
from alerts.alert_manager import AlertManager

app = Flask(__name__)
app.config["SECRET_KEY"] = "minisoc-dev-key"
socketio = SocketIO(app, cors_allowed_origins="*")

# ---------- Wire up detection engine ----------
port_scan_detector = PortScanDetector()
traffic_spike_detector = TrafficSpikeDetector()
repeated_conn_detector = RepeatedConnectionDetector()
alert_manager = AlertManager(socketio)

ml_aggregator = MLFeatureAggregator()
try:
    ml_model = anomaly_detector.load_model()
    print("[MiniSOC] Isolation Forest model loaded.")
except FileNotFoundError:
    ml_model = None
    print("[MiniSOC] No trained ML model found — run `python3 models/train.py` "
          "to enable anomaly detection.")

# Cooldown so ML doesn't re-alert on every single packet from a noisy source
_ml_recent_alerts = {}
_ML_COOLDOWN_SECONDS = 10


def on_packet(features: dict):
    """
    Called once per captured packet (on the background sniffing thread).
    Runs every rule-based detector plus the ML anomaly check. Alerts for the
    same source IP are combined by the alert manager into one scored incident.
    """
    for detector in (port_scan_detector, traffic_spike_detector, repeated_conn_detector):
        alert = detector.process(features)
        if alert:
            alert_manager.file_alert(alert)

    if ml_model is not None:
        snapshot = ml_aggregator.update_and_get_snapshot(features)
        result = anomaly_detector.score_features(ml_model, snapshot)
        if result["is_anomaly"]:
            src_ip = features["src_ip"]
            now = features["timestamp"]
            last = _ml_recent_alerts.get(src_ip, 0)
            if now - last >= _ML_COOLDOWN_SECONDS:
                _ml_recent_alerts[src_ip] = now
                alert_manager.handle_ml_anomaly(
                    src_ip=src_ip,
                    dst_ip=features.get("dst_ip"),
                    details=(
                        f"Traffic from {src_ip} deviates from the observed baseline "
                        f"(packets/sec={snapshot['packets_per_second']}, "
                        f"unique_ports={snapshot['unique_ports']}, "
                        f"connections={snapshot['connection_count']})."
                    ),
                )


def start_background_capture():
    thread = threading.Thread(target=start_capture, args=(on_packet,), daemon=True)
    thread.start()
    print("[MiniSOC] Packet capture thread started.")


# ---------- Routes ----------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/incidents")
def api_incidents():
    severity = request.args.get("severity", "ALL")
    incidents = database.get_all_incidents(severity=severity)
    return jsonify(incidents)


@app.route("/api/incidents/<incident_id>")
def api_incident_detail(incident_id):
    incident = database.get_incident_by_id(incident_id)
    if not incident:
        return jsonify({"error": "not found"}), 404
    return jsonify(incident)


@app.route("/api/stats")
def api_stats():
    return jsonify(database.get_stats())


@app.route("/api/top-sources")
def api_top_sources():
    return jsonify(database.get_top_sources())


if __name__ == "__main__":
    database.init_db()
    start_background_capture()
    socketio.run(app, host=config.FLASK_HOST, port=config.FLASK_PORT, debug=config.FLASK_DEBUG,
                 use_reloader=False)
