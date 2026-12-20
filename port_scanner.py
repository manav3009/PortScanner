#!/usr/bin/env python3
"""
PortScanner Pro — Multithreaded TCP Port Scanner, Banner Grabber & Service Version Fingerprinter
Author: Manav Mahesh Mundada
"""

from __future__ import annotations

import argparse
import html
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Any

COMMON_PORTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    2049: "NFS",
    2181: "ZooKeeper",
    3306: "MySQL",
    3389: "RDP",
    5000: "Flask/HTTP-Alt",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    9000: "Sonar/FastCGI",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

TOP_20_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 3306, 3389, 5432, 6379, 8080, 8443]

RISK_ASSESSMENTS: dict[int, tuple[str, str]] = {
    21: ("High", "FTP transmits credentials in cleartext; prefer SFTP/FTPS."),
    23: ("Critical", "Telnet is unencrypted and vulnerable to credential sniffing; replace with SSH."),
    135: ("Medium", "MSRPC exposed; restrict to internal management networks."),
    139: ("Medium", "NetBIOS exposed; verify firewall rules."),
    445: ("High", "SMB exposed; ensure SMBv1 is disabled and patched against lateral movement."),
    1433: ("High", "MSSQL database port exposed; restrict via firewall/VPN."),
    3306: ("High", "MySQL database port exposed; bind to localhost or private subnet."),
    3389: ("High", "RDP exposed; enforce NLA, MFA, and VPN/allowlist."),
    5432: ("High", "PostgreSQL port exposed; restrict external access."),
    5900: ("High", "VNC remote desktop exposed; tunnel over SSH/VPN."),
    6379: ("Critical", "Redis port exposed; unauthenticated Redis allows remote compromise."),
    27017: ("High", "MongoDB port exposed; verify authentication and network isolation."),
}

VERSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenSSH", re.compile(r"(OpenSSH[_\s/][^\s\r\n]+)", re.I)),
    ("Dropbear SSH", re.compile(r"(dropbear[_\s/][^\s\r\n]+)", re.I)),
    ("nginx", re.compile(r"(nginx(?:/[^\s\r\n;]+)?)", re.I)),
    ("Apache httpd", re.compile(r"(Apache(?:/[^\s\r\n(]+)?)", re.I)),
    ("Microsoft IIS", re.compile(r"(Microsoft-IIS(?:/[^\s\r\n]+)?)", re.I)),
    ("Werkzeug/Flask", re.compile(r"(Werkzeug(?:/[^\s\r\n]+)?)", re.I)),
    ("Gunicorn", re.compile(r"(gunicorn(?:/[^\s\r\n]+)?)", re.I)),
    ("Cloudflare", re.compile(r"(cloudflare)", re.I)),
    ("vsftpd", re.compile(r"(vsftpd\s+[^\s\r\n)]+)", re.I)),
    ("ProFTPD", re.compile(r"(ProFTPD\s+[^\s\r\n]+)", re.I)),
    ("Postfix SMTP", re.compile(r"(Postfix)", re.I)),
    ("Exim SMTP", re.compile(r"(Exim\s+[^\s\r\n]+)", re.I)),
    ("Redis", re.compile(r"(redis_version:[^\s\r\n]+|\+PONG)", re.I)),
    ("MySQL", re.compile(r"(\d+\.\d+\.\d+[^\s\x00]*mysql|MariaDB[^\s\x00]*)", re.I)),
]


@dataclass
class PortFinding:
    port: int
    protocol: str
    state: str
    service: str
    version: str
    banner: str
    rtt_ms: float
    tls_info: dict[str, Any] = field(default_factory=dict)
    risk_level: str = "Info"
    risk_note: str = "Standard service exposure; verify intended firewall policy."


def extract_service_version(port: int, banner: str, headers: dict[str, str] | None = None) -> str:
    """Fingerprint service software & version from banner or HTTP headers."""
    candidates = [banner or ""]
    if headers:
        for k in ("server", "x-powered-by"):
            if headers.get(k):
                candidates.insert(0, headers[k])
    combined = " | ".join(c for c in candidates if c)
    for label, pat in VERSION_PATTERNS:
        m = pat.search(combined)
        if m:
            return m.group(1).strip()
    if headers and headers.get("server"):
        return headers["server"][:60]
    return "Unidentified"


def _parse_http_headers(raw_text: str) -> tuple[str, dict[str, str]]:
    lines = raw_text.splitlines()
    status_line = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, headers


def _grab_tls_http_banner(target_host: str, target_ip: str, port: int, timeout: float) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Inspect TLS certificate & cipher, then send an HTTP HEAD probe inside TLS."""
    tls_info: dict[str, Any] = {}
    headers: dict[str, str] = {}
    banner = ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=target_host) as ssock:
                cipher = ssock.cipher()
                tls_info["tls_version"] = ssock.version() or ""
                tls_info["cipher"] = cipher[0] if cipher else ""
                cert = ssock.getpeercert()
                if cert:
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    iss = dict(x[0] for x in cert.get("issuer", ()))
                    tls_info["subject_cn"] = subj.get("commonName", "")
                    tls_info["issuer_cn"] = iss.get("commonName", "")
                    tls_info["not_after"] = cert.get("notAfter", "")
                probe = f"HEAD / HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
                ssock.sendall(probe)
                data = ssock.recv(2048).decode("utf-8", errors="ignore")
                status_line, headers = _parse_http_headers(data)
                server_hdr = headers.get("server", "")
                banner = f"{status_line} ({server_hdr})".strip() if server_hdr else status_line
    except Exception as exc:
        tls_info["error"] = str(exc)[:80]
    return banner, headers, tls_info


def scan_port(target_ip: str, port: int, timeout: float = 1.0, target_host: str | None = None) -> PortFinding | None:
    """Connect to TCP port, measure RTT, grab protocol banner, and fingerprint service version."""
    host_header = target_host or target_ip
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target_ip, port)) != 0:
                return None
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            service = COMMON_PORTS.get(port, "Unknown")
            banner = ""
            headers: dict[str, str] = {}
            tls_info: dict[str, Any] = {}

            if port in (443, 8443, 9443, 465, 993, 995):
                banner, headers, tls_info = _grab_tls_http_banner(host_header, target_ip, port, timeout)
            else:
                try:
                    if port in (80, 5000, 8000, 8080, 8888, 9000, 9200):
                        probe = f"HEAD / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
                        sock.sendall(probe)
                        raw = sock.recv(2048).decode("utf-8", errors="ignore")
                        status_line, headers = _parse_http_headers(raw)
                        srv = headers.get("server", "")
                        banner = f"{status_line} | Server: {srv}" if srv else status_line
                    elif port == 6379:
                        sock.sendall(b"PING\r\n")
                        banner = sock.recv(512).decode("utf-8", errors="ignore").strip().splitlines()[0]
                    else:
                        # Passive greeting first (SSH, FTP, SMTP, POP3, IMAP, MySQL)
                        sock.settimeout(min(timeout, 0.8))
                        try:
                            raw_bytes = sock.recv(1024)
                        except socket.timeout:
                            sock.sendall(b"\r\n")
                            raw_bytes = sock.recv(1024)
                        banner = raw_bytes.decode("utf-8", errors="ignore").strip().splitlines()[0] if raw_bytes else ""
                except Exception:
                    banner = ""

            version = extract_service_version(port, banner, headers)
            risk_level, risk_note = RISK_ASSESSMENTS.get(
                port, ("Info", "Verify service is intended to be reachable.")
            )
            if port in (80, 8080, 8000) and risk_level == "Info":
                risk_level = "Low"
                risk_note = "Cleartext HTTP detected; ensure sensitive traffic redirects to HTTPS."

            return PortFinding(
                port=port,
                protocol="tcp",
                state="open",
                service=service,
                version=version,
                banner=banner[:200] if banner else "N/A",
                rtt_ms=rtt_ms,
                tls_info=tls_info,
                risk_level=risk_level,
                risk_note=risk_note,
            )
    except Exception:
        return None


def run_port_scan(
    target_host: str,
    ports: list[int] | None = None,
    start_port: int = 1,
    end_port: int = 1024,
    max_threads: int = 100,
    timeout: float = 0.8,
) -> dict[str, Any]:
    """Scan specified ports concurrently and return structured recon findings + performance metrics."""
    target_ip = socket.gethostbyname(target_host)
    port_list = sorted(set(ports)) if ports is not None else list(range(start_port, end_port + 1))

    t_start = time.perf_counter()
    findings: list[PortFinding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(max_threads, 300))) as executor:
        futures = {
            executor.submit(scan_port, target_ip, p, timeout, target_host): p for p in port_list
        }
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                findings.append(res)

    findings.sort(key=lambda f: f.port)
    elapsed_s = max(time.perf_counter() - t_start, 0.0001)
    ports_per_sec = round(len(port_list) / elapsed_s, 1)

    return {
        "target_host": target_host,
        "target_ip": target_ip,
        "ports_scanned": len(port_list),
        "open_ports_count": len(findings),
        "threads_used": max_threads,
        "timeout_seconds": timeout,
        "elapsed_seconds": round(elapsed_s, 3),
        "throughput_ports_per_sec": ports_per_sec,
        "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "findings": [asdict(f) for f in findings],
    }


def render_html_report(report: dict[str, Any]) -> str:
    rows = "\n".join(
        f"<tr><td>{f['port']}/tcp</td><td>{html.escape(f['service'])}</td>"
        f"<td>{html.escape(f['version'])}</td><td>{f['rtt_ms']} ms</td>"
        f"<td>{html.escape(f['risk_level'])}</td><td><code>{html.escape(f['banner'])}</code></td></tr>"
        for f in report["findings"]
    ) or '<tr><td colspan="6">No open ports detected.</td></tr>'
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>PortScanner Pro Report - {html.escape(report['target_host'])}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}
table{{width:100%;border-collapse:collapse;margin-top:16px}}th,td{{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}}
th{{background:#1e293b;color:#38bdf8}}</style></head>
<body><h2>PortScanner Pro — Reconnaissance Report</h2>
<p>Target: <strong>{html.escape(report['target_host'])}</strong> ({html.escape(report['target_ip'])}) |
Scanned: {report['ports_scanned']} ports in {report['elapsed_seconds']}s ({report['throughput_ports_per_sec']} ports/sec) |
Open Ports: {report['open_ports_count']}</p>
<table><thead><tr><th>Port</th><th>Service</th><th>Version</th><th>RTT</th><th>Risk</th><th>Banner</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""


def _print_cli_report(report: dict[str, Any]) -> None:
    print("=" * 84)
    print(" PORT SCANNER PRO - MULTITHREADED RECON & SERVICE VERSION ENUMERATION")
    print("=" * 84)
    print(f"[*] Target Host   : {report['target_host']} ({report['target_ip']})")
    print(f"[*] Ports Scanned : {report['ports_scanned']} | Threads: {report['threads_used']}")
    print(f"[*] Throughput    : {report['throughput_ports_per_sec']} ports/sec ({report['elapsed_seconds']}s)")
    print("-" * 84)
    print(f"{'PORT':<10} {'SERVICE':<15} {'VERSION':<24} {'RTT(ms)':<9} {'RISK':<9} {'BANNER'}")
    print("-" * 84)
    for f in report["findings"]:
        print(
            f"{f['port']}/tcp    {f['service']:<15} {f['version'][:22]:<24} "
            f"{str(f['rtt_ms']):<9} {f['risk_level']:<9} {f['banner'][:42]}"
        )
    if not report["findings"]:
        print("No open ports found in selected range.")
    print("=" * 84)


def main() -> None:
    parser = argparse.ArgumentParser(description="PortScanner Pro: Multithreaded TCP Scanner & Banner Grabber")
    parser.add_argument("--target", help="Target hostname or IP address")
    parser.add_argument("--start", type=int, default=1, help="Start port (default: 1)")
    parser.add_argument("--end", type=int, default=1024, help="End port (default: 1024)")
    parser.add_argument("--top20", action="store_true", help="Scan top 20 common ports only")
    parser.add_argument("--threads", type=int, default=100, help="Worker thread count (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.8, help="Socket timeout in seconds (default: 0.8)")
    parser.add_argument("--json-out", help="Optional path to save JSON report")
    parser.add_argument("--html-out", help="Optional path to save HTML report")
    args = parser.parse_args()

    target = args.target
    if not target and sys.stdin.isatty():
        target = input("Enter Target Host/IP (Default: 127.0.0.1): ").strip() or "127.0.0.1"
    target = target or "127.0.0.1"

    try:
        report = run_port_scan(
            target_host=target,
            ports=TOP_20_PORTS if args.top20 else None,
            start_port=args.start,
            end_port=args.end,
            max_threads=args.threads,
            timeout=args.timeout,
        )
    except socket.gaierror:
        print(f"[!] Could not resolve target '{target}'.", file=sys.stderr)
        sys.exit(1)

    _print_cli_report(report)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as jf:
            json.dump(report, jf, indent=2)
    if args.html_out:
        with open(args.html_out, "w", encoding="utf-8") as hf:
            hf.write(render_html_report(report))


if __name__ == "__main__":
    main()
