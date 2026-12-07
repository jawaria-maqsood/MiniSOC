"""
MiniSOC Configuration
All tunable thresholds live here so nothing is hardcoded inside detectors.
"""

# ---------- Detection Thresholds ----------

# Port Scan Detection
PORT_SCAN_THRESHOLD = 10      # unique ports contacted
PORT_SCAN_WINDOW = 10         # seconds
# Traffic Spike / DoS Detection
PACKET_THRESHOLD = 100        # packets from a single source
TRAFFIC_WINDOW = 10           # seconds

# Repeated Connection Detection
REPEATED_CONNECTION_THRESHOLD = 15   # attempts to same dst_ip:dst_port
REPEATED_CONNECTION_WINDOW = 30      # seconds

# Suspicious / commonly-abused ports (telnet, ftp, rdp, smb, etc.)
SUSPICIOUS_PORTS = {21, 23, 135, 139, 445, 3389, 5900}

# ---------- Risk Scoring ----------

RISK_SCORES = {
    "port_scan": 30,
    "traffic_spike": 35,
    "repeated_connection": 20,
    "ml_anomaly": 25,
    "suspicious_port": 10,
}

SEVERITY_BANDS = [
    (0, 29, "LOW"),
    (30, 59, "MEDIUM"),
    (60, 79, "HIGH"),
    (80, 100, "CRITICAL"),
]

# ---------- Database ----------
DATABASE_PATH = "database/minisoc.db"

# ---------- ML Model ----------
MODEL_PATH = "models/isolation_forest.pkl"

# ---------- Flask / Networking ----------
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
FLASK_DEBUG = True

# Network interface to sniff on. None = Scapy picks the default interface.
# Set this explicitly if Scapy grabs the wrong one, e.g. "eth0" or "Wi-Fi".
SNIFF_INTERFACE = "lo"
# BPF filter passed to Scapy — keep it to IP traffic only by default.
SNIFF_FILTER = "ip and not port 5000"
