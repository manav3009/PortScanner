# 🔍 Multi-Threaded Port Scanner & Banner Grabber 🛡️

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![Category: Cybersecurity](https://img.shields.io/badge/Category-Cybersecurity-red.svg?style=for-the-badge)](https://github.com/)
[![Networking: Socket](https://img.shields.io/badge/Networking-Socket-green.svg?style=for-the-badge)](https://docs.python.org/3/library/socket.html)

A high-performance, multi-threaded **TCP Port Scanner** and **Service Banner Grabber** built using Python 3 standard `socket` programming and `concurrent.futures`. Designed for network administrators, security auditors, and researchers to quickly scan open ports and identify active services.

---

## 💡 How It Works (Simplified Concept)

Imagine a large building with 1,024 doors (ports). 
- A **closed door** means no service is running behind it.
- An **open door** means a service (like a Web Server or SSH server) is listening for connections.

Instead of checking each door one by one (which takes minutes), this script uses **50 worker threads** to check 50 doors simultaneously. What usually takes minutes finishes in **seconds**!

```mermaid
flowchart TD
    A[User Inputs Target IP/Domain] --> B[Resolve Host Name e.g. scanme.nmap.org -> IP]
    B --> C[Create 50 Concurrent Threads]
    C --> D[Socket Tries Connecting to Port: connect_ex]
    D -->|Port Closed| E[Ignore / Skip Port]
    D -->|Port Open - Return 0| F[Match Known Service Name HTTP/SSH/FTP]
    F --> G[Send Small Packet to Grab Service Banner]
    G --> H[Print Port, Status, Service Name & Banner]
```

---

## 📁 Repository Files

| File Name | Description |
| :--- | :--- |
| **`port_scanner.py`** | Main Python script containing the multi-threaded scanner logic. |
| **`README.md`** | Project documentation, setup guide, and execution examples. |

---

## 📦 Installation & Setup

1. **Clone this repository**:
   ```bash
   git clone https://github.com/manav3009/PortScanner.git
   cd PortScanner
   ```

2. **Run the script directly** (No external libraries required!):
   ```bash
   python port_scanner.py
   ```

---

## 🎯 Practical Examples

### Example 1: Local Computer Scan (`127.0.0.1`)
Test open ports on your local machine:

**Interactive Command Prompts**:
```text
Enter Target Host/IP (Default: 127.0.0.1): 127.0.0.1
Enter Start Port (Default: 1): 1
Enter End Port (Default: 1024): 1024
```

**Output**:
```text
=================================================================
 🛡️  PORT SCANNER - TARGET RECONNAISSANCE
=================================================================
[*] Target Host   : 127.0.0.1
[*] Target IP     : 127.0.0.1
[*] Port Range    : 1 - 1024
[*] Threads Count : 50
[*] Scan Started  : 2026-08-01 10:42:00
=================================================================
PORT       STATUS     SERVICE            BANNER/HEADER
-----------------------------------------------------------------
135/tcp    OPEN       RPC                N/A
445/tcp    OPEN       SMB                N/A
=================================================================
[*] Scan Completed in 0.85 seconds.
[*] Total Open Ports Found: 2
=================================================================
```

---

### Example 2: Nmap Test Server Scan (`scanme.nmap.org`)
Scan an officially authorized external testing server:

**Interactive Command Prompts**:
```text
Enter Target Host/IP (Default: 127.0.0.1): scanme.nmap.org
Enter Start Port (Default: 1): 1
Enter End Port (Default: 100): 100
```

**Output**:
```text
=================================================================
 🛡️  PORT SCANNER - TARGET RECONNAISSANCE
=================================================================
[*] Target Host   : scanme.nmap.org
[*] Target IP     : 45.33.32.156
[*] Port Range    : 1 - 100
[*] Threads Count : 50
=================================================================
PORT       STATUS     SERVICE            BANNER/HEADER
-----------------------------------------------------------------
22/tcp     OPEN       SSH                SSH-2.0-OpenSSH_7.9p1
80/tcp     OPEN       HTTP               HTTP/1.1 200 OK
=================================================================
[*] Scan Completed in 1.42 seconds.
[*] Total Open Ports Found: 2
=================================================================
```

---

## 🔍 Code Breakdown

### 1. Connecting to a Port (`socket.connect_ex`)
```python
# Returns 0 if connection was successful (Port is OPEN)
result = sock.connect_ex((target_ip, port))
if result == 0:
    print(f"Port {port} is OPEN!")
```

### 2. Multi-Threading (`ThreadPoolExecutor`)
```python
# Spawns 50 parallel workers to scan ports rapidly
with ThreadPoolExecutor(max_workers=50) as executor:
    executor.submit(scan_port, target_ip, port)
```

---

## ⚖️ Disclaimer

> [!WARNING]
> This security research tool is intended solely for educational purposes and authorized security auditing. Do not scan unauthorized hosts without prior consent.
