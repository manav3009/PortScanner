import json
import socket
import threading

import pytest

from app import app
from port_scanner import extract_service_version, render_html_report, run_port_scan


def _start_mock_server(banner_bytes: bytes):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def handler():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.sendall(banner_bytes)
        except Exception:
            pass

    t = threading.Thread(target=handler, daemon=True)
    t.start()
    return srv, port


def test_multithreaded_scan_and_banner_version_detection():
    srv, port = _start_mock_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
    try:
        report = run_port_scan("127.0.0.1", ports=[port, port + 1], max_threads=10, timeout=0.5)
        assert report["ports_scanned"] == 2
        assert report["open_ports_count"] == 1
        finding = report["findings"][0]
        assert finding["port"] == port
        assert "OpenSSH_8.9p1" in finding["version"]
        assert "OpenSSH_8.9p1" in finding["banner"]
        html_out = render_html_report(report)
        assert "OpenSSH_8.9p1" in html_out
    finally:
        srv.close()


def test_http_version_extraction():
    v = extract_service_version(80, "HTTP/1.1 200 OK", {"server": "nginx/1.24.0"})
    assert v == "nginx/1.24.0"


def test_web_ui_and_api():
    srv, port = _start_mock_server(b"220 vsFTPd 3.0.5\r\n")
    try:
        client = app.test_client()
        r_idx = client.get("/")
        assert r_idx.status_code == 200

        r_scan = client.post(
            "/api/scan",
            json={"target": "127.0.0.1", "preset": "custom", "start_port": port, "end_port": port, "threads": 10},
        )
        assert r_scan.status_code == 200
        data = r_scan.get_json()
        assert data["open_ports_count"] == 1
        assert "vsFTPd" in data["findings"][0]["banner"]
    finally:
        srv.close()
