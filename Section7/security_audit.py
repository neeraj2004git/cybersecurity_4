#!/usr/bin/env python3
"""
security_audit.py - Integrated Security Audit Tool
CampusPe Cybersecurity Assignment - Section 7 (Bonus)

Combines port scanning, service identification, and vulnerability checks
into a single HTML report.
"""

import socket
import time
from datetime import datetime
from html import escape


# ──────────────────────────────────────────────
# Hardcoded vulnerability database (simplified)
# ──────────────────────────────────────────────
VULN_DB = {
    21: [
        {
            "id": "CVE-2010-4221",
            "severity": "HIGH",
            "description": "ProFTPD 1.3.2 - 1.3.3c remote code execution via Telnet IAC buffer overflow.",
            "recommendation": "Upgrade ProFTPD to 1.3.4+. Prefer SFTP (port 22) over plain FTP.",
        }
    ],
    22: [
        {
            "id": "CVE-2008-0166",
            "severity": "MEDIUM",
            "description": "OpenSSH on Debian/Ubuntu: weak random number generation allowed predictable keys (2006-2008).",
            "recommendation": "Ensure OpenSSH is up to date. Disable password auth; use key-based login.",
        }
    ],
    80: [
        {
            "id": "GENERIC-HTTP-001",
            "severity": "INFO",
            "description": "Unencrypted HTTP traffic can be intercepted (Man-in-the-Middle).",
            "recommendation": "Redirect all HTTP to HTTPS. Obtain a TLS certificate (e.g., Let's Encrypt).",
        }
    ],
    443: [
        {
            "id": "CVE-2014-0160",
            "severity": "CRITICAL",
            "description": "Heartbleed — OpenSSL TLS heartbeat extension allows memory disclosure.",
            "recommendation": "Ensure OpenSSL >= 1.0.1g. Rotate all certificates and private keys.",
        }
    ],
}

SERVICE_NAMES = {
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

SEVERITY_COLOUR = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f1c40f",
    "LOW":      "#2ecc71",
    "INFO":     "#3498db",
}


# ──────────────────────────────────────────────
# Scanning helpers
# ──────────────────────────────────────────────

def scan_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def identify_service(port: int) -> str:
    return SERVICE_NAMES.get(port, "Unknown")


def check_vulnerabilities(port: int) -> list:
    return VULN_DB.get(port, [])


def run_audit(ip: str, ports: list) -> dict:
    findings = []
    start = time.time()

    for port in ports:
        is_open = scan_port(ip, port)
        service = identify_service(port)
        vulns = check_vulnerabilities(port) if is_open else []
        findings.append({
            "port":    port,
            "status":  "OPEN" if is_open else "CLOSED",
            "service": service,
            "vulns":   vulns,
        })
        status = "OPEN  " if is_open else "CLOSED"
        print(f"  Port {port:>5} ({service:<10}) : {status}  ({len(vulns)} finding(s))")

    duration = time.time() - start
    return {"ip": ip, "ports": findings, "duration": duration}


# ──────────────────────────────────────────────
# HTML Report Generator
# ──────────────────────────────────────────────

def generate_html_report(audit: dict, output_file: str = "sample_report.html"):
    ip       = audit["ip"]
    findings = audit["ports"]
    duration = audit["duration"]
    now      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    open_ports   = [f for f in findings if f["status"] == "OPEN"]
    total_vulns  = sum(len(f["vulns"]) for f in findings)

    rows = ""
    vuln_rows = ""

    for f in findings:
        colour = "#2ecc71" if f["status"] == "OPEN" else "#bdc3c7"
        v_count = len(f["vulns"])
        rows += f"""
        <tr>
          <td>{f['port']}</td>
          <td>{escape(f['service'])}</td>
          <td style="color:{colour}; font-weight:bold;">{f['status']}</td>
          <td>{v_count}</td>
        </tr>"""

        for v in f["vulns"]:
            sev_col = SEVERITY_COLOUR.get(v["severity"], "#999")
            vuln_rows += f"""
        <tr>
          <td>{f['port']} ({escape(f['service'])})</td>
          <td><span style="background:{sev_col}; color:white; padding:2px 8px; border-radius:4px;">{v['severity']}</span></td>
          <td><strong>{escape(v['id'])}</strong><br><small>{escape(v['description'])}</small></td>
          <td><small>{escape(v['recommendation'])}</small></td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>Security Audit Report – {escape(ip)}</title>
  <style>
    body {{ font-family: Arial, sans-serif; background:#f4f6f9; margin:0; padding:0; }}
    .container {{ max-width: 900px; margin: 40px auto; background: white;
                  border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.1); overflow: hidden; }}
    .header {{ background: #2c3e50; color: white; padding: 24px 32px; }}
    .header h1 {{ margin:0; font-size: 22px; }}
    .header p  {{ margin: 4px 0 0; opacity: .7; font-size: 14px; }}
    .stats {{ display: flex; gap: 0; border-bottom: 1px solid #eee; }}
    .stat {{ flex: 1; padding: 18px 24px; text-align: center; border-right: 1px solid #eee; }}
    .stat:last-child {{ border-right: none; }}
    .stat .num {{ font-size: 32px; font-weight: bold; color: #2c3e50; }}
    .stat .lbl {{ font-size: 12px; color: #888; margin-top: 4px; }}
    .section {{ padding: 24px 32px; }}
    h2 {{ color: #2c3e50; border-bottom: 2px solid #ecf0f1; padding-bottom: 8px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #ecf0f1; text-align: left; padding: 10px 12px; font-size: 13px; color: #555; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #f0f0f0; font-size: 13px; vertical-align: top; }}
    tr:last-child td {{ border-bottom: none; }}
    .footer {{ background: #ecf0f1; text-align: center; padding: 12px; font-size: 12px; color: #888; }}
  </style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🔒 Security Audit Report</h1>
    <p>Target: {escape(ip)} &nbsp;|&nbsp; Generated: {now} &nbsp;|&nbsp; Duration: {duration:.2f}s</p>
  </div>

  <div class="stats">
    <div class="stat"><div class="num">{len(findings)}</div><div class="lbl">Ports Scanned</div></div>
    <div class="stat"><div class="num">{len(open_ports)}</div><div class="lbl">Open Ports</div></div>
    <div class="stat"><div class="num">{total_vulns}</div><div class="lbl">Findings</div></div>
  </div>

  <div class="section">
    <h2>Port Summary</h2>
    <table>
      <thead><tr><th>Port</th><th>Service</th><th>Status</th><th>Findings</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Vulnerability Findings</h2>
    {'<p style="color:#888;">No vulnerabilities found on open ports.</p>' if not vuln_rows else f'''
    <table>
      <thead><tr><th>Port / Service</th><th>Severity</th><th>Finding</th><th>Recommendation</th></tr></thead>
      <tbody>{vuln_rows}</tbody>
    </table>'''}
  </div>

  <div class="footer">CampusPe Cybersecurity &mdash; Educational Use Only</div>
</div>
</body>
</html>"""

    with open(output_file, "w") as fh:
        fh.write(html)
    print(f"\nHTML report saved to: {output_file}")


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────

def main():
    print("=" * 50)
    print("  CampusPe Security Audit Tool")
    print("=" * 50)

    target = input("Enter target IP address: ").strip()
    try:
        socket.inet_aton(target)
    except socket.error:
        print("Error: Invalid IP address.")
        return

    ports = [21, 22, 80, 443]
    print(f"\nScanning ports {ports} on {target}...\n")

    audit = run_audit(target, ports)
    generate_html_report(audit)


if __name__ == "__main__":
    main()
