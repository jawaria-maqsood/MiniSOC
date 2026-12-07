"""
MiniSOC Feature Extractor
Converts a raw Scapy packet into a normalized feature dictionary
that every downstream detector can consume.
"""

import time
from scapy.all import IP, TCP, UDP, ICMP


def extract_features(packet):
    """
    Returns a dict like:
    {
        "src_ip": "192.168.1.50",
        "dst_ip": "192.168.1.10",
        "src_port": 52341,
        "dst_port": 22,
        "protocol": "TCP",
        "packet_size": 74,
        "timestamp": 1725960000.123
    }
    Returns None if the packet has no IP layer (nothing to analyze).
    """
    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]

    src_port = None
    dst_port = None
    protocol = "OTHER"

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    return {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_size": len(packet),
        "timestamp": time.time(),
    }
