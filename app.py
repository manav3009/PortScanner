"""Flask Web UI & API for PortScanner Pro."""

from __future__ import annotations

import io
import json
import os
import re
import socket
from flask import Flask, jsonify, render_template, request, send_file

from port_scanner import TOP_20_PORTS, render_html_report, run_port_scan

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))

HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    target = str(data.get("target", "")).strip()
    if not target or not HOST_RE.match(target):
        return jsonify({"error": "Enter a valid hostname or IPv4 address."}), 400

    preset = str(data.get("preset", "top20")).lower()
    threads = max(10, min(int(data.get("threads", 100)), 200))
    timeout = max(0.2, min(float(data.get("timeout", 0.6)), 2.0))

    try:
        if preset == "top20":
            report = run_port_scan(target, ports=TOP_20_PORTS, max_threads=threads, timeout=timeout)
        else:
            start_p = max(1, min(int(data.get("start_port", 1)), 65535))
            end_p = max(start_p, min(int(data.get("end_port", 1024)), 65535))
            if end_p - start_p > 1024:
                return jsonify({"error": "Web scan range is capped at 1024 ports per request."}), 400
            report = run_port_scan(target, start_port=start_p, end_port=end_p, max_threads=threads, timeout=timeout)
    except socket.gaierror:
        return jsonify({"error": f"Could not resolve hostname '{target}'."}), 400

    return jsonify(report)


@app.route("/api/export/html", methods=["POST"])
def api_export_html():
    report = request.get_json(silent=True) or {}
    if "findings" not in report:
        return jsonify({"error": "Invalid report payload"}), 400
    html_str = render_html_report(report)
    return send_file(
        io.BytesIO(html_str.encode("utf-8")),
        mimetype="text/html",
        as_attachment=True,
        download_name="portscanner_report.html",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5001")), debug=False)
