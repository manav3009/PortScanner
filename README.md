# PortScanner Pro — Multithreaded Network Recon & Service Version Fingerprinter

A high-speed, multithreaded **TCP Port Scanner**, **Active Banner Grabber**, **TLS Certificate Inspector**, and **Service Version Fingerprinter** built in Python with both a CLI (`port_scanner.py`) and a dark-theme **Flask Web UI** (`app.py`, deployable to Vercel).

---

## Key Capabilities

- **Multithreaded Scanning (`ThreadPoolExecutor`):** Scans up to 200+ concurrent TCP ports (measured **472.0 ports/sec**, 1,024 ports in **2.17s** on localhost with 150 threads).
- **Active Protocol Probes & Banner Grabbing:** Sends protocol-aware probes for HTTP (`HEAD /`), HTTPS/TLS (`443`, `8443`), Redis (`PING`), and passive greetings for SSH, FTP, SMTP, POP3, IMAP, and MySQL.
- **Service Version Fingerprinting:** Regex engine extracts software product & version strings (e.g., `OpenSSH_8.9p1`, `nginx/1.24.0`, `Apache`, `Microsoft-IIS`, `Werkzeug`, `vsFTPd`, `Redis`).
- **TLS/SSL Certificate Inspection:** Extracts TLS protocol version, cipher suite, Subject CN, Issuer CN, and certificate expiration on TLS ports.
- **Security Risk Assessment & Exports:** Flags risky exposed ports (FTP, Telnet, SMB, MySQL, RDP, PostgreSQL, Redis) and exports structured **JSON** and **HTML** reports.
- **Web UI + Serverless Ready:** Interactive Flask UI (`app.py`) with `api/index.py` and `vercel.json`.

---

## CLI Usage

```bash
# Scan Top 20 common ports on an authorized target
python port_scanner.py --target scanme.nmap.org --top20

# Custom range with 150 threads + JSON & HTML report export
python port_scanner.py --target 127.0.0.1 --start 1 --end 1024 --threads 150 --json-out scan.json --html-out scan.html
```

## Web UI & Tests

```bash
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:5001

# Run automated tests
pytest -v
```
