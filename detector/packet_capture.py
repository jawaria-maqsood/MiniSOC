"""
MiniSOC Packet Capture
Wraps Scapy's sniff() so the rest of the app just receives clean
feature dicts via a callback, one per packet.

NOTE: Live sniffing requires elevated privileges (root / sudo on Linux,
      or WinPcap/Npcap + admin on Windows) because it opens a raw socket.
"""

from scapy.all import sniff
from detector.feature_extractor import extract_features
import config


def start_capture(on_packet):
    """
    Starts sniffing indefinitely and calls on_packet(features_dict)
    for every IP packet captured.

    on_packet: callable that accepts one argument, a feature dict
               (see feature_extractor.extract_features).
    """

    def _handle(packet):
        features = extract_features(packet)
        if features:
            on_packet(features)

    sniff(
        iface=config.SNIFF_INTERFACE,
        filter=config.SNIFF_FILTER,
        prn=_handle,
        store=False,
    )


if __name__ == "__main__":
    # Quick manual test: run `sudo python3 detector/packet_capture.py`
    # from the MiniSOC/ root and generate some traffic (e.g. browse the web).
    print("Starting packet capture... Ctrl+C to stop.")

    def _print_packet(features):
        print(features)

    try:
        start_capture(_print_packet)
    except PermissionError:
        print("Permission denied. Packet capture needs elevated privileges "
              "(try: sudo python3 detector/packet_capture.py)")
    except KeyboardInterrupt:
        print("\nStopped.")
