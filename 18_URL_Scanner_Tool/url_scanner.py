#!/usr/bin/env python3
import argparse
import os
import re
from urllib.parse import urljoin, urlparse

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
JS_PATTERNS = {
    r"eval\s*\(": "eval() - executes dynamically built code",
    r"atob\s*\(|fromCharCode": "base64 / char-code decoding (obfuscation)",
    r"document\.write\s*\(\s*unescape": "document.write(unescape(...)) classic obfuscation",
    r"window\.location\s*=|location\.replace": "JavaScript redirect",
    r"\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){10,}": "long hex-escaped string",
    r"crypto(night|-?miner)|coinhive": "in-browser crypto-miner",
}


def load_blocklist():
    path = os.path.join(HERE, "blocklist.txt")
    return {l.strip().lower() for l in open(path) if l.strip() and not l.startswith("#")} if os.path.exists(path) else set()


def scan_html(html: str, base: str):
    f = []
    host = urlparse(base).hostname or ""
    for rx, why in JS_PATTERNS.items():
        if re.search(rx, html, re.I): f.append(("HIGH" if "eval" in rx or "miner" in rx else "MEDIUM", why))
    for m in re.finditer(r"<iframe[^>]*>", html, re.I):
        tag = m.group(0)
        if re.search(r"(width|height)\s*=\s*['\"]?0|display\s*:\s*none|visibility\s*:\s*hidden", tag, re.I):
            f.append(("HIGH", f"Hidden iframe: {tag[:80]}"))
    for m in re.finditer(r"<form[^>]*action\s*=\s*['\"]?([^'\" >]+)", html, re.I):
        action = urljoin(base, m.group(1)); ah = urlparse(action).hostname
        if ah and ah != host: f.append(("HIGH", f"Form submits data to another domain: {ah}"))
        if action.startswith("http://"): f.append(("MEDIUM", "Form submits over plain HTTP"))
    if re.search(r"type\s*=\s*['\"]?password", html, re.I):
        f.append(("INFO", "Page contains a password field - verify the domain is genuine"))
    for m in re.finditer(r"href\s*=\s*['\"]?([^'\" >]+\.(exe|scr|apk|bat|ps1|vbs|jar|msi))", html, re.I):
        f.append(("HIGH", f"Executable download link: {m.group(1)[:70]}"))
    if re.search(r"<meta[^>]+http-equiv\s*=\s*['\"]?refresh", html, re.I): f.append(("MEDIUM", "Meta-refresh redirect"))
    return f


def scan_url(url: str, blocklist):
    f = []
    try:
        r = requests.get(url, timeout=8, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0 URLScanner"})
    except requests.RequestException as e:
        return [("ERROR", f"Could not fetch: {e}")], ""
    chain = [h.url for h in r.history] + [r.url]
    if len(chain) > 1: f.append(("MEDIUM" if len(chain) > 3 else "INFO", "Redirect chain: " + " -> ".join(chain)))
    for u in chain:
        h = (urlparse(u).hostname or "").lower()
        if h in blocklist or any(h.endswith("." + b) for b in blocklist): f.append(("CRITICAL", f"Domain on blocklist: {h}"))
    if urlparse(r.url).scheme != "https": f.append(("MEDIUM", "Final page is not HTTPS"))
    ctype = r.headers.get("Content-Type", "")
    if "application/" in ctype and "json" not in ctype: f.append(("HIGH", f"URL serves a file download ({ctype})"))
    return f + scan_html(r.text, r.url), r.url


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Scan a URL for malicious patterns")
    ap.add_argument("url", nargs="?"); ap.add_argument("--html", help="scan a saved HTML file offline")
    ap.add_argument("--base", default="http://unknown.local", help="base URL for --html")
    a = ap.parse_args()
    if a.html:
        findings = scan_html(open(a.html, encoding="utf-8", errors="ignore").read(), a.base)
        bl = load_blocklist(); h = urlparse(a.base).hostname or ""
        if h in bl: findings.insert(0, ("CRITICAL", f"Domain on blocklist: {h}"))
    elif a.url:
        findings, _ = scan_url(a.url if "://" in a.url else "http://" + a.url, load_blocklist())
    else:
        ap.error("give a URL or --html file")
    weight = {"CRITICAL": 50, "HIGH": 25, "MEDIUM": 10, "INFO": 0, "ERROR": 0}
    score = min(100, sum(weight[s] for s, _ in findings))
    print(f"Risk score: {score}/100 -> {'MALICIOUS' if score >= 50 else 'SUSPICIOUS' if score >= 20 else 'CLEAN'}")
    for s, why in findings: print(f"  [{s:<8}] {why}")
