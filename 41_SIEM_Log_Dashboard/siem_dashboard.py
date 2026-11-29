#!/usr/bin/env python3
import argparse
import datetime as dt
import os
import random
import re
from collections import Counter, defaultdict

from flask import Flask, render_template_string, request

HERE = os.path.dirname(os.path.abspath(__file__))
LOGDIR = os.path.join(HERE, "logs")
app = Flask(__name__)
EVENTS, ALERTS = [], []


def generate(n=600):
    os.makedirs(LOGDIR, exist_ok=True); random.seed(3)
    base = dt.datetime(2026, 11, 25, 0, 0)
    users, good = ["alice", "bob", "carol", "admin"], ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
    with open(os.path.join(LOGDIR, "auth.log"), "w") as a, open(os.path.join(LOGDIR, "web.log"), "w") as w, open(os.path.join(LOGDIR, "fw.log"), "w") as f:
        for i in range(n):
            t = base + dt.timedelta(minutes=random.randint(0, 24 * 60 - 1)); ts = t.strftime("%Y-%m-%dT%H:%M:%S")
            r = random.random()
            if r < 0.3: a.write(f"{ts} srv1 sshd: Accepted password for {random.choice(users[:3])} from {random.choice(good)}\n")
            elif r < 0.4: a.write(f"{ts} srv1 sshd: Failed password for {random.choice(users)} from {random.choice(good)}\n")
            elif r < 0.8: w.write(f"{ts} web1 {random.choice(good)} GET /{random.choice(['', 'shop', 'cart', 'about'])} 200\n")
            else: f.write(f"{ts} fw1 ALLOW TCP {random.choice(good)} -> 10.0.0.80:443\n")
        bt = base + dt.timedelta(hours=2, minutes=13)
        for k in range(25): a.write(f"{(bt + dt.timedelta(seconds=k * 3)).strftime('%Y-%m-%dT%H:%M:%S')} srv1 sshd: Failed password for admin from 203.0.113.50\n")
        a.write(f"{(bt + dt.timedelta(seconds=80)).strftime('%Y-%m-%dT%H:%M:%S')} srv1 sshd: Accepted password for admin from 203.0.113.50\n")
        a.write(f"{(bt + dt.timedelta(seconds=140)).strftime('%Y-%m-%dT%H:%M:%S')} srv1 sudo: admin : COMMAND=/bin/bash\n")
        st = base + dt.timedelta(hours=14, minutes=5)
        for p in range(1, 60): f.write(f"{(st + dt.timedelta(seconds=p)).strftime('%Y-%m-%dT%H:%M:%S')} fw1 DENY TCP 198.51.100.23 -> 10.0.0.80:{p}\n")
        wt = base + dt.timedelta(hours=16)
        for q in ["/item?id=1'%20OR%201=1--", "/search?q=<script>alert(1)</script>", "/dl?f=../../etc/passwd", "/item?id=1%20UNION%20SELECT%20*"]:
            for k in range(4): w.write(f"{(wt + dt.timedelta(seconds=k * 7)).strftime('%Y-%m-%dT%H:%M:%S')} web1 192.0.2.99 GET {q} 500\n")
    print(f"[+] sample logs written to {LOGDIR}")


PARSERS = [
    ("auth", re.compile(r"^(\S+) (\S+) sshd: (Accepted|Failed) password for (\S+) from (\S+)"),
     lambda m: dict(time=m[1], host=m[2], action="login_success" if m[3] == "Accepted" else "login_failure", user=m[4], ip=m[5], severity="info" if m[3] == "Accepted" else "low")),
    ("auth", re.compile(r"^(\S+) (\S+) sudo: (\S+) : COMMAND=(.*)"),
     lambda m: dict(time=m[1], host=m[2], action="privilege_use", user=m[3], ip="-", detail=m[4], severity="medium")),
    ("web", re.compile(r"^(\S+) (\S+) (\S+) (\S+) (\S+) (\d{3})"),
     lambda m: dict(time=m[1], host=m[2], ip=m[3], action="web_attack" if re.search(r"('|%27|<script|\.\./|union)", m[5], re.I) else "web_request",
                    user="-", detail=f"{m[4]} {m[5]} {m[6]}", severity="high" if re.search(r"('|%27|<script|\.\./|union)", m[5], re.I) else "info")),
    ("firewall", re.compile(r"^(\S+) (\S+) (ALLOW|DENY) (\S+) (\S+) -> (\S+)"),
     lambda m: dict(time=m[1], host=m[2], action=f"fw_{m[3].lower()}", ip=m[5], user="-", detail=f"{m[4]} -> {m[6]}", severity="low" if m[3] == "DENY" else "info")),
]


def ingest():
    EVENTS.clear(); ALERTS.clear()
    if not os.path.isdir(LOGDIR): generate()
    for name in os.listdir(LOGDIR):
        for line in open(os.path.join(LOGDIR, name)):
            for src, rx, fn in PARSERS:
                if m := rx.match(line.strip()):
                    e = fn(m); e["source"] = src; e["dt"] = dt.datetime.fromisoformat(e["time"]); e.setdefault("detail", ""); EVENTS.append(e); break
    EVENTS.sort(key=lambda e: e["dt"]); correlate()


def alert(sev, rule, e, msg): ALERTS.append({"time": e["time"], "severity": sev, "rule": rule, "ip": e["ip"], "msg": msg})


def correlate():
    fails = defaultdict(list); denies = defaultdict(list); webatk = defaultdict(list); fired = set()
    for e in EVENTS:
        if e["action"] == "login_failure":
            w = [t for t in fails[e["ip"]] if (e["dt"] - t).seconds < 300] + [e["dt"]]; fails[e["ip"]] = w
            if len(w) >= 10 and ("bf", e["ip"]) not in fired: fired.add(("bf", e["ip"])); alert("high", "Brute force", e, f"{len(w)} failed logins in 5 min")
        elif e["action"] == "login_success":
            if ("bf", e["ip"]) in fired: alert("critical", "Brute force then success", e, f"user {e['user']} logged in from attacking IP")
            if e["user"] == "admin" and not 8 <= e["dt"].hour < 19: alert("medium", "After-hours admin login", e, f"admin login at {e['dt']:%H:%M}")
        elif e["action"] == "privilege_use" and "bash" in e["detail"]:
            alert("high", "Privilege escalation", e, f"{e['user']} spawned root shell: {e['detail']}")
        elif e["action"] == "fw_deny":
            w = [t for t in denies[e["ip"]] if (e["dt"] - t).seconds < 120] + [e["dt"]]; denies[e["ip"]] = w
            if len(w) >= 30 and ("scan", e["ip"]) not in fired: fired.add(("scan", e["ip"])); alert("high", "Port scan", e, f"{len(w)} denied connections in 2 min")
        elif e["action"] == "web_attack":
            webatk[e["ip"]].append(e)
            if len(webatk[e["ip"]]) == 5: alert("high", "Web attack burst", e, f"5+ injection attempts e.g. {e['detail'][:50]}")


TPL = """<!doctype html><title>SIEM Dashboard</title><meta http-equiv=refresh content=60>
<style>body{font-family:Arial;background:#0f172a;color:#e2e8f0;margin:0;padding:20px}h1{margin:0 0 10px}
.k{display:inline-block;background:#1e293b;padding:14px 22px;margin:6px;border-radius:10px;min-width:150px}
.k b{font-size:28px;display:block}.card{background:#1e293b;border-radius:10px;padding:14px;margin:8px 0}
.grid{display:grid;grid-template-columns:2fr 1fr 1fr;gap:12px}table{width:100%;border-collapse:collapse}td,th{padding:4px 6px;border-bottom:1px solid #334155;text-align:left;font-size:13px}
.critical{color:#f87171;font-weight:bold}.high{color:#fb923c}.medium{color:#facc15}.low{color:#93c5fd}.info{color:#94a3b8}
.bar{background:#38bdf8;display:inline-block;vertical-align:bottom;width:3.6%;margin-right:.3%}input{padding:6px;width:300px}</style>
<h1>SIEM Log Dashboard</h1>
<div><div class=k>Events<b>{{ ev|length }}</b></div><div class=k>Alerts<b>{{ al|length }}</b></div>
<div class=k>Critical<b class=critical>{{ al|selectattr('severity','eq','critical')|list|length }}</b></div>
<div class=k>Failed logins<b>{{ ev|selectattr('action','eq','login_failure')|list|length }}</b></div>
<div class=k>Unique IPs<b>{{ ips|length }}</b></div></div>
<div class=grid><div class=card><h3>Events per hour</h3><div style="height:140px">{% for h in range(24) %}<div class=bar title="{{h}}:00 - {{ hours[h] }}" style="height:{{ (hours[h] / maxh * 130)|int }}px"></div>{% endfor %}</div>
<small>00h ... 23h (hover bars)</small></div>
<div class=card><h3>Top source IPs</h3><table>{% for ip,n in ips.most_common(7) %}<tr><td>{{ip}}</td><td>{{n}}</td></tr>{% endfor %}</table></div>
<div class=card><h3>By severity</h3><table>{% for s,n in sev.most_common() %}<tr><td class={{s}}>{{s}}</td><td>{{n}}</td></tr>{% endfor %}</table></div></div>
<div class=card><h3>Correlated alerts</h3><table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>IP</th><th>Detail</th></tr>
{% for a in al %}<tr><td>{{a.time}}</td><td class={{a.severity}}>{{a.severity|upper}}</td><td>{{a.rule}}</td><td>{{a.ip}}</td><td>{{a.msg}}</td></tr>{% endfor %}</table></div>
<div class=card><h3>Event search</h3><form><input name=q value="{{ q }}" placeholder="ip, user, action, text..."> <button>Search</button></form>
<table><tr><th>Time</th><th>Source</th><th>Action</th><th>IP</th><th>User</th><th>Detail</th></tr>
{% for e in found %}<tr><td>{{e.time}}</td><td>{{e.source}}</td><td class={{e.severity}}>{{e.action}}</td><td>{{e.ip}}</td><td>{{e.user}}</td><td>{{e.detail}}</td></tr>{% endfor %}</table></div>"""


@app.route("/")
def dash():
    q = request.args.get("q", "").lower()
    found = [e for e in EVENTS if q in " ".join(str(v) for v in e.values()).lower()][-100:] if q else EVENTS[-25:]
    hours = Counter(e["dt"].hour for e in EVENTS)
    return render_template_string(TPL, ev=EVENTS, al=ALERTS, ips=Counter(e["ip"] for e in EVENTS if e["ip"] != "-"),
                                  sev=Counter(e["severity"] for e in EVENTS), hours=hours, maxh=max(hours.values() or [1]), q=q, found=found)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--generate", action="store_true"); a = ap.parse_args()
    if a.generate: generate()
    ingest(); print(f"[+] {len(EVENTS)} events, {len(ALERTS)} alerts -> http://127.0.0.1:5041")
    app.run(host="127.0.0.1", port=5041)
