"""
MiniSOC Attack Simulator

⚠ ONLY run this against a target you own or control (your own VM/lab
   machine). Running it against systems you don't own or don't have
   explicit authorization to test is illegal in most jurisdictions.

This does NOT use nmap or any external attack tool — it crafts simple
packets directly with Scapy so you can see exactly what it sends. For a
more realistic scan you can also just run nmap against your own VM
separately (nmap -p 1-100 <your-vm-ip>) while MiniSOC is capturing.

Usage:
    sudo python3 simulator/attack_simulator.py --target 192.168.56.10 --mode port_scan
    sudo python3 simulator/attack_simulator.py --target 192.168.56.10 --mode traffic_spike
    sudo python3 simulator/attack_simulator.py --target 192.168.56.10 --mode repeated_connection
    sudo python3 simulator/attack_simulator.py --target 192.168.56.10 --mode all
"""

import argparse
import time
from scapy.all import IP, TCP, send


def simulate_port_scan(target_ip, num_ports=30, delay=0.05):
    """Sends SYN packets to a range of ports in quick succession."""
    print(f"[*] Port scan simulation -> {target_ip} ({num_ports} ports)")
    start_port = 20
    for port in range(start_port, start_port + num_ports):
        pkt = IP(dst=target_ip) / TCP(dport=port, flags="S")
        send(pkt, verbose=False)
        time.sleep(delay)
    print("[*] Port scan simulation complete.")


def simulate_traffic_spike(target_ip, num_packets=150, delay=0.02):
    """Sends a burst of packets to one port, well above normal volume."""
    print(f"[*] Traffic spike simulation -> {target_ip} ({num_packets} packets)")
    for _ in range(num_packets):
        pkt = IP(dst=target_ip) / TCP(dport=80, flags="S")
        send(pkt, verbose=False)
        time.sleep(delay)
    print("[*] Traffic spike simulation complete.")


def simulate_repeated_connection(target_ip, port=22, attempts=20, delay=0.3):
    """Sends repeated connection attempts to a single service (e.g. SSH)."""
    print(f"[*] Repeated connection simulation -> {target_ip}:{port} ({attempts} attempts)")
    for _ in range(attempts):
        pkt = IP(dst=target_ip) / TCP(dport=port, flags="S")
        send(pkt, verbose=False)
        time.sleep(delay)
    print("[*] Repeated connection simulation complete.")


def main():
    parser = argparse.ArgumentParser(
        description="MiniSOC attack simulator — use only against a target you own/control."
    )
    parser.add_argument("--target", required=True, help="IP of your own VM/lab target")
    parser.add_argument(
        "--mode",
        choices=["port_scan", "traffic_spike", "repeated_connection", "all"],
        default="all",
    )
    args = parser.parse_args()

    print(f"[!] Target: {args.target}")
    print("[!] Only run this against a machine you own or control.\n")

    if args.mode in ("port_scan", "all"):
        simulate_port_scan(args.target)
        time.sleep(2)
    if args.mode in ("traffic_spike", "all"):
        simulate_traffic_spike(args.target)
        time.sleep(2)
    if args.mode in ("repeated_connection", "all"):
        simulate_repeated_connection(args.target)


if __name__ == "__main__":
    main()
