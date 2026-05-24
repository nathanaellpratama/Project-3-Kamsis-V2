#!/usr/bin/env python3
# ============================================================
#  SNORT REAL-TIME MONITORING DASHBOARD
#  Flask + SocketIO — Port 8888
#  Streams live alerts, blocked IPs, stats, and rule management
# ============================================================

import os
import re
import json
import time
import subprocess
import threading
from datetime import datetime, timedelta
from collections import defaultdict, deque

from flask import Flask, render_template, jsonify, request, Response
from flask_socketio import SocketIO, emit

# ─────────────────────────────────────────────────────────────
#  Configuration
# ─────────────────────────────────────────────────────────────
ALERT_FILE       = "/var/log/snort/alert"
BLOCKED_FILE     = "/var/log/snort/blocked_ips.log"
MONITOR_LOG      = "/var/log/snort/monitor.log"
STARTUP_LOG      = "/var/log/snort/startup.log"
RULES_DIR        = "/etc/snort/rules"
SNORT_CONF       = "/etc/snort/snort.conf"
WHITELIST_FILE   = "/acl/whitelist.txt"
MAX_ALERTS       = 500     # Keep in memory
STATS_INTERVAL   = 3       # Seconds between stats push

app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = "snortlab-2024-secret"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ─────────────────────────────────────────────────────────────
#  In-memory state
# ─────────────────────────────────────────────────────────────
recent_alerts    = deque(maxlen=MAX_ALERTS)
alert_stats      = defaultdict(int)          # category → count
ip_hit_counts    = defaultdict(int)          # src_ip → alert count
alerts_per_min   = deque(maxlen=60)          # rolling 60-min histogram
minute_counts    = defaultdict(int)          # minute_str → count
state_lock       = threading.Lock()

# ─────────────────────────────────────────────────────────────
#  Parse Snort fast-alert line
# ─────────────────────────────────────────────────────────────
ALERT_RE = re.compile(
    r'(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+'
    r'\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+'
    r'(?P<msg>.+?)\s+\[\*\*\]\s+'
    r'(?:\[Classification:\s*(?P<cls>[^\]]+)\]\s*)?'
    r'(?:\[Priority:\s*(?P<pri>\d+)\]\s*)?'
    r'\{(?P<proto>\w+)\}\s+'
    r'(?P<src>[\d.]+)(?::(?P<sport>\d+))?\s+->\s+'
    r'(?P<dst>[\d.]+)(?::(?P<dport>\d+))?'
)

def parse_alert_line(line):
    m = ALERT_RE.search(line)
    if not m:
        return None
    now = datetime.now()
    msg = m.group("msg").strip()
    # Determine severity from message and SID
    severity = "info"
    if any(k in msg for k in ["BLOCKED", "IPS", "DROP"]):
        severity = "critical"
    elif any(k in msg for k in ["Brute Force", "SQL Injection", "Command Injection", "LFI"]):
        severity = "high"
    elif any(k in msg for k in ["Scan", "XSS", "Path Traversal", "Scanner"]):
        severity = "medium"

    category = "OTHER"
    if "IPS" in msg or "BLOCKED" in msg:      category = "IPS-BLOCK"
    elif "SQL" in msg:                        category = "SQL-INJECT"
    elif "XSS" in msg:                        category = "XSS"
    elif "Brute Force" in msg:                category = "BRUTE-FORCE"
    elif "Scan" in msg or "NMAP" in msg:      category = "SCAN"
    elif "DoS" in msg or "Flood" in msg:      category = "DOS"
    elif "Command" in msg or "LFI" in msg:    category = "EXPLOIT"
    elif "Backdoor" in msg or "Trojan" in msg: category = "MALWARE"
    elif "Scanner" in msg or "Nikto" in msg:  category = "SCANNER"
    elif "Community" in msg or "COMMUNITY" in msg: category = "COMMUNITY"

    return {
        "id":        f"{m.group('sid')}-{int(time.time()*1000)}",
        "timestamp": now.isoformat(),
        "display_ts": now.strftime("%H:%M:%S"),
        "raw_ts":    m.group("ts"),
        "gid":       m.group("gid"),
        "sid":       m.group("sid"),
        "rev":       m.group("rev"),
        "msg":       msg,
        "category":  category,
        "severity":  severity,
        "proto":     m.group("proto"),
        "src_ip":    m.group("src"),
        "src_port":  m.group("sport") or "",
        "dst_ip":    m.group("dst"),
        "dst_port":  m.group("dport") or "",
        "classification": m.group("cls") or "N/A",
        "priority":  m.group("pri") or "3",
    }

# ─────────────────────────────────────────────────────────────
#  Background: tail Snort alert file
# ─────────────────────────────────────────────────────────────
def tail_alerts():
    """Continuously tail the Snort alert file and emit events."""
    while not os.path.exists(ALERT_FILE):
        time.sleep(2)

    with open(ALERT_FILE, "r") as f:
        f.seek(0, 2)                           # jump to end
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                # Reopen if file rotated
                try:
                    if os.stat(ALERT_FILE).st_ino != os.fstat(f.fileno()).st_ino:
                        f = open(ALERT_FILE, "r")
                except Exception:
                    pass
                continue

            line = line.strip()
            if not line or "[**]" not in line:
                continue

            alert = parse_alert_line(line)
            if not alert:
                continue

            with state_lock:
                recent_alerts.appendleft(alert)
                alert_stats[alert["category"]] += 1
                ip_hit_counts[alert["src_ip"]] += 1
                minute_key = datetime.now().strftime("%H:%M")
                minute_counts[minute_key] += 1

            # Emit to all connected WebSocket clients
            socketio.emit("new_alert", alert)

# ─────────────────────────────────────────────────────────────
#  Background: push stats every N seconds
# ─────────────────────────────────────────────────────────────
def push_stats():
    while True:
        time.sleep(STATS_INTERVAL)
        stats = build_stats()
        socketio.emit("stats_update", stats)

def build_stats():
    with state_lock:
        alerts_copy = list(recent_alerts)
        stats_copy  = dict(alert_stats)
        ip_copy     = dict(ip_hit_counts)
        min_copy    = dict(minute_counts)

    # Top attackers
    top_ips = sorted(ip_copy.items(), key=lambda x: x[1], reverse=True)[:10]

    # Activity chart (last 15 minutes)
    now = datetime.now()
    chart_data = []
    for i in range(14, -1, -1):
        minute = (now - timedelta(minutes=i)).strftime("%H:%M")
        chart_data.append({"minute": minute, "count": min_copy.get(minute, 0)})

    # Current blocked IPs
    blocked = get_blocked_ips()

    # Snort process status
    snort_running = check_process("snort")
    dash_running  = True

    return {
        "total_alerts":   len(alerts_copy),
        "categories":     stats_copy,
        "top_ips":        [{"ip": ip, "count": c} for ip, c in top_ips],
        "chart_data":     chart_data,
        "blocked_count":  len(blocked),
        "blocked_ips":    blocked[:20],
        "snort_running":  snort_running,
        "dashboard_up":   dash_running,
        "timestamp":      now.isoformat(),
        "severity_counts": {
            "critical": sum(1 for a in alerts_copy if a["severity"] == "critical"),
            "high":     sum(1 for a in alerts_copy if a["severity"] == "high"),
            "medium":   sum(1 for a in alerts_copy if a["severity"] == "medium"),
            "info":     sum(1 for a in alerts_copy if a["severity"] == "info"),
        }
    }

# ─────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────
def check_process(name):
    try:
        result = subprocess.run(["pgrep", "-x", name], capture_output=True)
        return result.returncode == 0
    except Exception:
        return False

def get_blocked_ips():
    try:
        result = subprocess.run(
            ["iptables", "-L", "BLACKLIST", "-n"],
            capture_output=True, text=True
        )
        ips = []
        for line in result.stdout.splitlines():
            if "DROP" in line:
                parts = line.split()
                if len(parts) >= 4:
                    ips.append(parts[3])
        return ips
    except Exception:
        return []

def get_rule_stats():
    stats = {}
    if os.path.isdir(RULES_DIR):
        for fname in os.listdir(RULES_DIR):
            if fname.endswith(".rules"):
                fpath = os.path.join(RULES_DIR, fname)
                try:
                    with open(fpath) as f:
                        lines = f.readlines()
                    stats[fname] = {
                        "total":  sum(1 for l in lines if l.strip() and not l.startswith("#")),
                        "alerts": sum(1 for l in lines if l.startswith("alert")),
                        "drops":  sum(1 for l in lines if l.startswith("drop") or l.startswith("reject")),
                    }
                except Exception:
                    pass
    return stats

# ─────────────────────────────────────────────────────────────
#  REST API Endpoints
# ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/api/alerts")
def api_alerts():
    limit  = int(request.args.get("limit", 100))
    offset = int(request.args.get("offset", 0))
    cat    = request.args.get("category", "")
    sev    = request.args.get("severity", "")

    with state_lock:
        alerts = list(recent_alerts)

    if cat:
        alerts = [a for a in alerts if a.get("category") == cat]
    if sev:
        alerts = [a for a in alerts if a.get("severity") == sev]

    return jsonify({
        "alerts": alerts[offset:offset+limit],
        "total":  len(alerts),
        "offset": offset,
        "limit":  limit,
    })

@app.route("/api/stats")
def api_stats():
    return jsonify(build_stats())

@app.route("/api/blocked")
def api_blocked():
    return jsonify({"blocked_ips": get_blocked_ips()})

@app.route("/api/block", methods=["POST"])
def api_block():
    data   = request.get_json() or {}
    ip     = data.get("ip", "").strip()
    reason = data.get("reason", "manual-block-via-dashboard")
    if not ip:
        return jsonify({"error": "IP required"}), 400
    try:
        subprocess.run(
            ["/scripts/manage-ips.sh", "block", ip, reason],
            capture_output=True, text=True
        )
        socketio.emit("ip_blocked", {"ip": ip, "reason": reason})
        return jsonify({"success": True, "ip": ip})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    data = request.get_json() or {}
    ip   = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "IP required"}), 400
    try:
        subprocess.run(
            ["/scripts/manage-ips.sh", "unblock", ip],
            capture_output=True, text=True
        )
        socketio.emit("ip_unblocked", {"ip": ip})
        return jsonify({"success": True, "ip": ip})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/rules")
def api_rules():
    return jsonify(get_rule_stats())

@app.route("/api/rules/update", methods=["POST"])
def api_rules_update():
    data     = request.get_json() or {}
    ruleset  = data.get("ruleset", "all")
    cmd_map  = {
        "community": ["--community"],
        "et-open":   ["--et-open"],
        "local":     ["--local"],
        "all":       [],
    }
    args = cmd_map.get(ruleset, [])

    def run_update():
        result = subprocess.run(
            ["/scripts/update-rules.sh"] + args,
            capture_output=True, text=True, timeout=300
        )
        socketio.emit("rules_updated", {
            "ruleset": ruleset,
            "success": result.returncode == 0,
            "output":  result.stdout[-2000:],
        })

    threading.Thread(target=run_update, daemon=True).start()
    return jsonify({"success": True, "message": f"Update started for: {ruleset}"})

@app.route("/api/rules/add", methods=["POST"])
def api_rules_add():
    data = request.get_json() or {}
    rule = data.get("rule", "").strip()
    if not rule:
        return jsonify({"error": "Rule required"}), 400
    # Basic validation
    if not re.match(r'^(alert|drop|reject|pass)\s', rule):
        return jsonify({"error": "Rule must start with: alert/drop/reject/pass"}), 400
    try:
        rules_path = os.path.join(RULES_DIR, "local.rules")
        with open(rules_path, "a") as f:
            f.write(f"\n# Added via dashboard {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(rule + "\n")
        subprocess.run(["pkill", "-HUP", "snort"], capture_output=True)
        return jsonify({"success": True, "message": "Rule added to local.rules"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/log/stream")
def api_log_stream():
    """SSE stream of Snort alert log."""
    def generate():
        if not os.path.exists(ALERT_FILE):
            yield f"data: {json.dumps({'line': 'Alert file not found yet...'})}\n\n"
            return
        with open(ALERT_FILE, "r") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if line:
                    yield f"data: {json.dumps({'line': line.rstrip()})}\n\n"
                else:
                    time.sleep(0.2)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.route("/api/whitelist", methods=["GET"])
def api_whitelist_get():
    ips = []
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    ips.append(line)
    return jsonify({"whitelist": ips})

@app.route("/api/whitelist", methods=["POST"])
def api_whitelist_add():
    data = request.get_json() or {}
    ip   = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "IP required"}), 400
    subprocess.run(["/scripts/manage-ips.sh", "whitelist-add", ip])
    return jsonify({"success": True, "ip": ip})

# ─────────────────────────────────────────────────────────────
#  WebSocket Events
# ─────────────────────────────────────────────────────────────
@socketio.on("connect")
def on_connect():
    stats = build_stats()
    emit("stats_update", stats)
    with state_lock:
        alerts = list(recent_alerts)[:50]
    emit("alert_history", {"alerts": alerts})

@socketio.on("request_stats")
def on_request_stats():
    emit("stats_update", build_stats())

# ─────────────────────────────────────────────────────────────
#  Start background threads
# ─────────────────────────────────────────────────────────────
def start_background_tasks():
    t1 = threading.Thread(target=tail_alerts, daemon=True, name="AlertTailer")
    t2 = threading.Thread(target=push_stats,  daemon=True, name="StatsPusher")
    t1.start()
    t2.start()

if __name__ == "__main__":
    start_background_tasks()
    socketio.run(app, host="0.0.0.0", port=8888, debug=False, allow_unsafe_werkzeug=True)
