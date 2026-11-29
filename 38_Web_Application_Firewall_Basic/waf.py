#!/usr/bin/env python3
import json
import re
import time
from collections import defaultdict, deque
from urllib.parse import unquote_plus

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
LOG = "waf_blocked.log"
RULES = [
    ("SQLi", re.compile(r"(\bunion\b.*\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*--|;\s*drop\s+table|\bsleep\s*\(|benchmark\s*\(|information_schema)", re.I)),
    ("XSS", re.compile(r"(<\s*script|javascript\s*:|on(error|load|click|mouseover)\s*=|<\s*iframe|<\s*svg|document\.cookie)", re.I)),
    ("Path Traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|c:\\windows)", re.I)),
    ("Command Injection", re.compile(r"([;&|`]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b|\$\()", re.I)),
    ("RFI/LFI", re.compile(r"(=\s*(https?|ftp|php|file|data)://)", re.I)),
]
BAD_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|acunetix|dirbuster|gobuster|wpscan)", re.I)
RATE_LIMIT, RATE_WINDOW, BAN_AFTER, BAN_SECONDS = 30, 10, 5, 120
hits, strikes, banned, stats = defaultdict(deque), defaultdict(int), {}, defaultdict(int)


def decode(s, rounds=3):
    for _ in range(rounds):
        d = unquote_plus(s)
        if d == s: break
        s = d
    return s


def block(ip, reason, payload):
    stats[reason] += 1; strikes[ip] += 1
    if strikes[ip] >= BAN_AFTER: banned[ip] = time.time() + BAN_SECONDS
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "ip": ip, "reason": reason, "path": request.path, "payload": payload[:200]}
    with open(LOG, "a") as f: f.write(json.dumps(entry) + "\n")
    g.waf_reason = reason
    abort(403)


@app.before_request
def waf():
    if request.path.startswith("/waf/"): return
    ip = request.remote_addr or "?"; now = time.time()
    if banned.get(ip, 0) > now: stats["Banned IP"] += 1; g.waf_reason = "IP temporarily banned"; abort(403)
    q = hits[ip]; q.append(now)
    while q and now - q[0] > RATE_WINDOW: q.popleft()
    if len(q) > RATE_LIMIT: stats["Rate limit"] += 1; abort(429)
    if BAD_UA.search(request.headers.get("User-Agent", "")): block(ip, "Scanner User-Agent", request.headers.get("User-Agent", ""))
    parts = [request.full_path] + [f"{k}={v}" for k, v in request.values.items()] + [request.get_data(as_text=True) or ""]
    parts += [v for k, v in request.cookies.items()]
    for raw in parts:
        val = decode(raw)
        for name, rx in RULES:
            if rx.search(val): block(ip, name, val)
    stats["Allowed"] += 1


@app.errorhandler(403)
def forbidden(_):
    return f"<h1>403 Forbidden</h1><p>Request blocked by WAF: {getattr(g, 'waf_reason', 'policy')}</p>", 403


@app.errorhandler(429)
def too_many(_): return "<h1>429 Too Many Requests</h1>", 429


@app.route("/")
def home(): return "<h1>Protected shop</h1><form action=/search><input name=q><button>Search</button></form>"


@app.route("/search")
def search(): return f"Results for: {request.args.get('q', '')}"


@app.route("/file")
def file(): return f"Would read file: {request.args.get('name', '')}"


@app.route("/waf/dashboard")
def dashboard():
    rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in sorted(stats.items(), key=lambda x: -x[1]))
    bans = "".join(f"<li>{ip} (for {int(t - time.time())}s)</li>" for ip, t in banned.items() if t > time.time())
    return f"<h1>WAF dashboard</h1><table border=1>{rows}</table><h3>Banned IPs</h3><ul>{bans or 'none'}</ul>"


@app.route("/waf/stats")
def stats_json(): return jsonify(stats)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5038)
