"""
MiniSOC Traffic Generator

Two jobs:

1. generate_baseline_features(n) -> list of feature dicts
   Produces *synthetic* "normal" traffic feature vectors, used to train
   the Isolation Forest baseline. No network access required.

2. send_normal_traffic(target_ip, ...) [optional, real packets]
   Sends light, well-behaved traffic to a target you control, useful for
   demo videos to show the dashboard staying "quiet" under normal load.
   Only use this against systems you own (your own VM/lab).
"""

import random
import time
import csv
import os

COMMON_PORTS = [80, 443, 53, 22, 25, 110, 143, 3306, 8080]


def generate_baseline_features(n=2000, seed=42):
    """
    Returns a list of synthetic feature dicts that look like ordinary,
    everyday network usage: a handful of common ports, modest packet
    sizes, low connection counts, no scanning behavior.
    """
    rng = random.Random(seed)
    features = []
    base_time = time.time()

    for i in range(n):
        src_ip = f"192.168.1.{rng.randint(2, 60)}"
        dst_ip = f"192.168.1.{rng.randint(2, 60)}"
        dst_port = rng.choice(COMMON_PORTS)

        packet_size = max(40, int(rng.gauss(300, 120)))          # bytes
        packets_per_second = max(0.1, rng.gauss(3, 1.5))          # low rate
        unique_ports = rng.randint(1, 3)                          # very few ports
        connection_count = rng.randint(1, 5)                      # light usage

        features.append({
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "packet_size": packet_size,
            "packets_per_second": round(packets_per_second, 2),
            "unique_ports": unique_ports,
            "connection_count": connection_count,
            "timestamp": base_time + i,
        })

    return features


def save_features_csv(features, path):
    """Write feature dicts out to CSV, e.g. for inspection or reuse."""
    if not features:
        return
    if os.path.dirname(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
    keys = ["packet_size", "packets_per_second", "unique_ports", "connection_count"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for row in features:
            writer.writerow({k: row[k] for k in keys})


# ---------- Optional: light real traffic for demo purposes ----------
# Only run this against a target you own (your own VM/lab machine).

def send_normal_traffic(target_ip, count=20, delay=0.5):
    """
    Sends a small number of benign TCP packets to a single common port,
    spaced out, so the dashboard visibly stays calm/LOW during a demo.
    Requires Scapy + appropriate privileges.
    """
    from scapy.all import IP, TCP, send

    for _ in range(count):
        pkt = IP(dst=target_ip) / TCP(dport=80, flags="S")
        send(pkt, verbose=False)
        time.sleep(delay)


if __name__ == "__main__":
    feats = generate_baseline_features(10)
    for f in feats[:3]:
        print(f)
    print(f"... generated {len(feats)} baseline samples")
