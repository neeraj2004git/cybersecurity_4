#!/usr/bin/env python3
"""
network_scanner.py - Port Scanner
CampusPe Cybersecurity Assignment
"""

import socket
import time
from datetime import datetime


COMMON_SERVICES = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt",
}


def scan_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if the port is open, False otherwise."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except (socket.error, OSError):
        return False


def scan_target(ip: str, ports: list) -> list:
    """Scan a list of ports on the given IP; return results."""
    results = []
    for port in ports:
        is_open = scan_port(ip, port)
        service = COMMON_SERVICES.get(port, "Unknown")
        results.append({
            "port":    port,
            "status":  "OPEN" if is_open else "CLOSED",
            "service": service,
        })
        status_str = "OPEN  " if is_open else "CLOSED"
        print(f"  Port {port:>5} ({service:<10}) : {status_str}")
    return results


def save_results(ip: str, results: list, duration: float, filename: str = "scan_results.txt"):
    """Save scan results to a text file."""
    with open(filename, "w") as f:
        f.write("=" * 50 + "\n")
        f.write(f"Scan Report\n")
        f.write(f"Target  : {ip}\n")
        f.write(f"Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Duration: {duration:.2f}s\n")
        f.write("=" * 50 + "\n\n")
        open_ports = [r for r in results if r["status"] == "OPEN"]
        f.write(f"Open ports ({len(open_ports)}/{len(results)} scanned):\n")
        for r in results:
            f.write(f"  Port {r['port']:>5} ({r['service']:<10}) : {r['status']}\n")
        f.write("\n" + "=" * 50 + "\n")
    print(f"\nResults saved to '{filename}'")


def main():
    print("=" * 50)
    print("  Network Port Scanner")
    print("=" * 50)

    target_ip = input("Enter target IP address: ").strip()

    # Validate IP
    try:
        socket.inet_aton(target_ip)
    except socket.error:
        print("Error: Invalid IP address.")
        return

    port_input = input("Enter ports to scan (comma-separated, e.g. 22,80,443): ").strip()
    try:
        ports = [int(p.strip()) for p in port_input.split(",") if p.strip()]
        if not ports:
            raise ValueError
    except ValueError:
        print("Error: Invalid port list.")
        return

    print(f"\nScanning {target_ip} on {len(ports)} port(s)...\n")
    start_time = time.time()
    results = scan_target(target_ip, ports)
    duration = time.time() - start_time

    open_count = sum(1 for r in results if r["status"] == "OPEN")
    print(f"\n{'='*50}")
    print(f"  Scan complete in {duration:.2f}s")
    print(f"  {open_count} open port(s) found out of {len(ports)} scanned.")
    print("=" * 50)

    save_results(target_ip, results, duration)


if __name__ == "__main__":
    main()
