# MiniSOC

**Real-Time Network Threat Detection & Automated Risk Scoring System**

MiniSOC is a lightweight Security Operations Center (SOC) simulator. It captures live network traffic, runs it through a set of rule-based detectors plus an Isolation Forest anomaly model, scores every detection with a 0–100 risk engine, and streams the results to a real-time web dashboard.

Built as a portfolio project to demonstrate practical network security monitoring — packet analysis, detection logic, ML-assisted anomaly detection, and full-stack delivery.

## Features

- Real-time packet capture and feature extraction (Scapy)
- Port scan detection (unique ports per source IP in a sliding window)
- Traffic spike / possible-DoS detection (packet rate thresholding)
- Repeated connection attempt detection (per source → destination:port)
- Isolation Forest anomaly detection trained on baseline traffic behavior
- Automated 0–100 risk scoring with LOW / MEDIUM / HIGH / CRITICAL severity bands
- Incident correlation: alerts from different detectors for the same source IP are combined into one scored incident
- SQLite incident storage with a common incident schema across all detectors
- Real-time dashboard (Flask + Socket.IO) — live incident feed, risk distribution chart, top suspicious sources, and per-incident detail view
- Configurable thresholds — every detection parameter lives in one `config.py`

## Architecture

```
Network Traffic
      │
      ▼
Packet Capture (Scapy)
      │
      ▼
Feature Extraction (IP, ports, protocol, size, timestamp)
      │
      ▼
Detection Engine
  ├─ Port Scan Detector
  ├─ Traffic Spike Detector
  ├─ Repeated Connection Detector
  └─ Isolation Forest Anomaly Detector
      │
      ▼
Alert Manager (combines alerts per source IP within a short window)
      │
      ▼
Risk Engine (0–100 score → severity)
      │
      ├─→ SQLite (incident history)
      └─→ Socket.IO (real-time push)
              │
              ▼
        Dashboard (Flask + JS)
```

## Detection Logic

| Detector | Rule |
|---|---|
| Port Scan | One source IP contacts 10+ unique ports within 10 seconds |
| Traffic Spike | One source IP exceeds 100 packets within 10 seconds |
| Repeated Connection Attempts | 15+ connection attempts from one source to the same destination `ip:port` within 30 seconds |
| ML Anomaly | Isolation Forest flags a traffic pattern (packet size, packets/sec, unique ports, connection count) that deviates from the observed baseline |

Note: **"Repeated Connection Attempts"** is intentionally not labeled as brute-force detection. This project observes packet-level connection attempts, not authentication outcomes — labeling it brute-force would overstate what the tool actually knows without visibility into auth logs.

Similarly, the ML component is described as: *"An Isolation Forest model is used to identify traffic patterns that significantly deviate from the observed baseline"* — not as an AI system that "detects cyberattacks." It flags statistical outliers, which is what it actually does.

## Risk Scoring

| Detection | Points |
|---|---|
| Port scan | +30 |
| Traffic spike | +35 |
| Repeated connections | +20 |
| ML anomaly | +25 |
| Suspicious/high-risk port involved | +10 |

```
0–29   → LOW
30–59  → MEDIUM
60–79  → HIGH
80–100 → CRITICAL
```

Each detection type is counted once per incident, and detections from the same source IP within a 4-second window are merged, so a coordinated scan + connection flood from one host produces one high-scoring incident instead of several low ones.

## Dashboard

- **Top cards** — total threats, critical count, high-risk count, monitoring status
- **Live incident feed** — real-time table, filterable by severity
- **Risk distribution** — bar chart of incidents by severity
- **Top suspicious sources** — most active source IPs by incident count
- **Incident detail panel** — full breakdown of a selected incident, including recommended action

## Tech Stack

Python · Scapy · Flask · Flask-SocketIO · Scikit-learn (Isolation Forest) · SQLite · Chart.js · Vanilla JS

## Setup

```bash
git clone <your-repo-url>
cd MiniSOC
pip install -r requirements.txt

# Train the anomaly detection baseline (synthetic data by default)
python3 models/train.py

# Run (needs elevated privileges for raw packet capture)
sudo python3 app.py
```

Then open `http://127.0.0.1:5000`.

If Scapy grabs the wrong network interface, set it explicitly in `config.py` (`SNIFF_INTERFACE`).

## Testing / Demo

MiniSOC was tested in a controlled lab environment against a VM under my own control. **Do not run the attack simulator or any scanning tool against systems you do not own or have explicit authorization to test.**

```bash
# In one terminal: run MiniSOC
sudo python3 app.py

# In another terminal: generate controlled test traffic against your own VM
sudo python3 simulator/attack_simulator.py --target <your-vm-ip> --mode all
```

Watch the dashboard update in real time as each detector fires.

## Project Structure

```
MiniSOC/
├── app.py                     # Flask + Socket.IO entry point
├── config.py                  # All thresholds and settings
├── database/
│   └── database.py            # SQLite incident storage
├── detector/
│   ├── packet_capture.py
│   ├── feature_extractor.py
│   ├── port_scan.py
│   ├── traffic_analyzer.py    # traffic spike + repeated connections
│   ├── anomaly_detector.py    # Isolation Forest train/load/score
│   ├── ml_feature_aggregator.py
│   └── risk_engine.py
├── models/
│   ├── train.py
│   └── isolation_forest.pkl   # created by train.py
├── alerts/
│   └── alert_manager.py       # combines alerts, saves, pushes live
├── simulator/
│   ├── traffic_generator.py   # synthetic baseline data for ML training
│   └── attack_simulator.py    # controlled test traffic for demos
├── templates/
│   └── index.html
└── static/
    ├── css/style.css
    └── js/dashboard.js
```

## Disclaimer

This project is intended for defensive cybersecurity research and controlled lab environments only. It is not a production-grade IDS/IPS. Do not use it to monitor networks or systems you do not own or do not have explicit authorization to observe.
