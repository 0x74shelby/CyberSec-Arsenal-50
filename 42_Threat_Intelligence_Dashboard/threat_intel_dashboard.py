#!/usr/bin/env python3
import argparse
import csv
import io
import json
import os
import re
import time
from collections import Counter

import requests
from flask import Flask, render_template_string, request

HERE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
IOCS, META = [], {"updated": None, "sources": {}}
AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "")
FEEDS = {
    "URLhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "FeodoTracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
}


def fetch_urlhaus():
    if not AUTH_KEY: raise PermissionError("set ABUSECH_AUTH_KEY (free key from auth.abuse.ch)")
    r = requests.get(FEEDS["URLhaus"].format(key=AUTH_KEY), timeout=15); r.raise_for_status()
    txt = r.text
    rows = csv.reader(l for l in io.StringIO(txt) if not l.startswith("#"))
    return [{"type": "url", "value": r[2], "threat": r[5] or "malware_download", "tags": r[6], "first_seen": r[1], "source": "URLhaus"}
            for r in list(rows)[:500] if len(r) > 6]


def fetch_feodo():
    data = requests.get(FEEDS["FeodoTracker"], timeout=15).json()
    return [{"type": "ip", "value": d["ip_address"], "threat": f"botnet_c2 ({d.get('malware', '?')})", "tags": str(d.get("port", "")),
             "first_seen": d.get("first_seen", ""), "source": "FeodoTracker"} for d in data[:500]]


def load(offline=False):
    IOCS.clear()
    if not offline:
        for name, fn in [("URLhaus", fetch_urlhaus), ("FeodoTracker", fetch_feodo)]:
            try:
                items = fn(); IOCS.extend(items); META["sources"][name] = f"{len(items)} live"
            except Exception as e:
                META["sources"][name] = f"unavailable ({e if isinstance(e, PermissionError) else e.__class__.__name__})"
    if not IOCS:
        sample = json.load(open(os.path.join(HERE, "offline_feed.json"))); IOCS.extend(sample)
        META["sources"]["Offline sample"] = f"{len(sample)} bundled"
    custom = os.path.join(HERE, "custom_iocs.txt")
    if os.path.exists(custom):
        for l in open(custom):
            if l.strip() and not l.startswith("#"):
                v = l.strip(); t = "ip" if re.fullmatch(r"[\d.]+", v) else "hash" if re.fullmatch(r"[a-f0-9]{32,64}", v) else "domain"
                IOCS.append({"type": t, "value": v, "threat": "internal watchlist", "tags": "", "first_seen": "", "source": "Custom"})
    META["updated"] = time.ctime()


def lookup(value):
    v = value.strip().lower()
    return [i for i in IOCS if v and (v == i["value"].lower() or v in i["value"].lower())]


TPL = """<!doctype html><title>Threat Intel Dashboard</title><style>body{font-family:Arial;margin:0;padding:20px;background:#111827;color:#e5e7eb}
.k{display:inline-block;background:#1f2937;border-radius:10px;padding:12px 20px;margin:5px}.k b{display:block;font-size:26px;color:#f87171}
.card{background:#1f2937;border-radius:10px;padding:14px;margin:10px 0}table{border-collapse:collapse;width:100%}td,th{padding:4px;border-bottom:1px solid #374151;font-size:13px;text-align:left;word-break:break-all}
.bar{background:#ef4444;height:14px;display:inline-block}input,textarea{width:60%;padding:6px}.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
.hit{color:#f87171;font-weight:bold}.ok{color:#34d399}</style>
<h1>Threat Intelligence Dashboard</h1><p>Updated {{ meta.updated }} | Sources: {% for s,v in meta.sources.items() %}{{s}}: {{v}}; {% endfor %} <a style=color:#93c5fd href="/?refresh=1">refresh</a></p>
<div class=k>Total IOCs<b>{{ iocs|length }}</b></div>{% for t,n in types.most_common() %}<div class=k>{{t|upper}}<b>{{n}}</b></div>{% endfor %}
<div class=grid>{% for title, c in [('Top threats', threats), ('By source', sources), ('Top tags', tags)] %}<div class=card><h3>{{title}}</h3><table>
{% set mx = (c.most_common(1)[0][1] if c else 1) %}{% for k,n in c.most_common(8) %}<tr><td>{{k[:38]}}</td><td><span class=bar style="width:{{ (n/mx*120)|int }}px"></span> {{n}}</td></tr>{% endfor %}</table></div>{% endfor %}</div>
<div class=card><h3>IOC lookup</h3><form><input name=q value="{{q}}" placeholder="IP, URL, domain or hash"> <button>Check</button></form>
{% if q %}{% if hits %}<p class=hit>{{hits|length}} match(es) - KNOWN MALICIOUS</p>{% else %}<p class=ok>No match in current feeds</p>{% endif %}{% endif %}</div>
<div class=card><h3>Match your logs against threat intel</h3><form method=post action=/match><textarea name=log rows=4 placeholder="paste log lines here"></textarea><br><button>Scan log</button></form>
{% if matches is not none %}<p>{{ matches|length }} IOC hit(s)</p><table>{% for m in matches %}<tr><td class=hit>{{m[0]}}</td><td>{{m[1].threat}} ({{m[1].source}})</td></tr>{% endfor %}</table>{% endif %}</div>
<div class=card><h3>{{ 'Lookup results' if q else 'Latest indicators' }}</h3><table><tr><th>Type</th><th>Indicator</th><th>Threat</th><th>Tags</th><th>First seen</th><th>Source</th></tr>
{% for i in rows %}<tr><td>{{i.type}}</td><td>{{i.value}}</td><td>{{i.threat}}</td><td>{{i.tags}}</td><td>{{i.first_seen}}</td><td>{{i.source}}</td></tr>{% endfor %}</table></div>"""


def render(matches=None):
    q = request.values.get("q", ""); hits = lookup(q) if q else []
    return render_template_string(TPL, iocs=IOCS, meta=META, types=Counter(i["type"] for i in IOCS), threats=Counter(i["threat"] for i in IOCS),
                                  sources=Counter(i["source"] for i in IOCS), tags=Counter(t for i in IOCS for t in i["tags"].split(",") if t),
                                  q=q, hits=hits, rows=hits if q else IOCS[:50], matches=matches)


@app.route("/")
def index():
    if request.args.get("refresh"): load(app.config.get("OFFLINE", False))
    return render()


@app.route("/match", methods=["POST"])
def match():
    text = request.form.get("log", "")
    tokens = set(re.findall(r"https?://\S+|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[a-f0-9]{32,64}\b|\b[\w.-]+\.[a-z]{2,}\b", text, re.I))
    index_ = {i["value"].lower(): i for i in IOCS}
    return render(matches=[(t, index_[t.lower()]) for t in tokens if t.lower() in index_])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--offline", action="store_true"); a = ap.parse_args()
    app.config["OFFLINE"] = a.offline; load(a.offline)
    print(f"[+] {len(IOCS)} IOCs loaded {META['sources']} -> http://127.0.0.1:5042")
    app.run(host="127.0.0.1", port=5042)
