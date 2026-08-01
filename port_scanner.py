#!/usr/bin/env python3
"""
=============================================================================
High-Performance Multi-Threaded Port Scanner
Author: Manav Mahesh Mundada
Tech Stack: Python 3, Socket Programming, Concurrent Futures
Description: A lightweight, fast network scanner designed to detect open TCP 
             ports and service banners on a target host for network diagnostics.
=============================================================================
"""

import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# Common TCP Ports & Service Names Mapping
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy"
}

def scan_port(target_ip: str, port: int, timeout: float = 1.0) -> tuple:
    """
    Attempt to connect to a specific TCP port on the target IP.
    Returns (port, status, service_name, banner).
    """
    try:
        # Create a TCP socket instance
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            
            # Connect to target IP and port
            result = sock.connect_ex((target_ip, port))
            
            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown Service")
                banner = ""
                
                # Attempt service banner grab (if target responds)
                try:
                    sock.send(b"HEAD / HTTP/1.1\r\n\r\n" if port in (80, 8080) else b"\r\n")
                    banner_bytes = sock.recv(1024)
                    banner = banner_bytes.decode('utf-8', errors='ignore').strip().split('\n')[0]
                except Exception:
                    banner = "N/A"
                    
                return (port, True, service, banner)
    except Exception:
        pass
    
    return (port, False, "", "")


def run_port_scan(target_host: str, start_port: int = 1, end_port: int = 1024, max_threads: int = 50):
    """
    Scans a range of ports on the target host using ThreadPoolExecutor for high performance.
    """
    print("=" * 65)
    print(f" 🛡️  PORT SCANNER - TARGET RECONNAISSANCE")
    print("=" * 65)

    # Resolve target domain to IP address
    try:
        target_ip = socket.gethostbyname(target_host)
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname '{target_host}'.")
        return

    print(f"[*] Target Host   : {target_host}")
    print(f"[*] Target IP     : {target_ip}")
    print(f"[*] Port Range    : {start_port} - {end_port}")
    print(f"[*] Threads Count : {max_threads}")
    print(f"[*] Scan Started  : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)
    print(f"{'PORT':<10} {'STATUS':<10} {'SERVICE':<18} {'BANNER/HEADER'}")
    print("-" * 65)

    start_time = time.time()
    open_ports_count = 0

    # Execute multi-threaded scan using ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [
            executor.submit(scan_port, target_ip, port)
            for port in range(start_port, end_port + 1)
        ]

        for future in futures:
            port, is_open, service, banner = future.result()
            if is_open:
                open_ports_count += 1
                banner_str = banner[:30] if banner else "N/A"
                print(f"{port:<10}/tcp OPEN {'':<4} {service:<18} {banner_str}")

    elapsed_time = time.time() - start_time
    print("=" * 65)
    print(f"[*] Scan Completed in {elapsed_time:.2f} seconds.")
    print(f"[*] Total Open Ports Found: {open_ports_count}")
    print("=" * 65)


if __name__ == "__main__":
    # Default target: local loopback address for testing
    # You can change this to 'scanme.nmap.org' or pass arguments
    target = input("Enter Target Host/IP (Default: 127.0.0.1): ").strip()
    if not target:
        target = "127.0.0.1"

    try:
        start_p = int(input("Enter Start Port (Default: 1): ") or "1")
        end_p = int(input("Enter End Port (Default: 1024): ") or "1024")
    except ValueError:
        print("[!] Invalid port number. Using default 1-1024.")
        start_p, end_p = 1, 1024

    run_port_scan(target_host=target, start_port=start_p, end_port=end_p, max_threads=50)
