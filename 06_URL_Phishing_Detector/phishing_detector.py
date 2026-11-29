#!/usr/bin/env python3
import argparse
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "update", "secure", "account", "bank", "signin", "confirm",
                    "password", "wallet", "free", "bonus", "suspend", "unlock", "billing", "paypal"]
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work"}
BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "facebook", "netflix", "instagram", "sbi", "hdfc"]


def entropy(s):
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0


def analyze(url: str):
    if not re.match(r"^[a-z]+://", url, re.I): url = "http://" + url
    p = urlparse(url); host = (p.hostname or "").lower()
    findings = []
    try:
        ipaddress.ip_address(host); findings.append((25, "Host is a raw IP address"))
    except ValueError:
        pass
    if "@" in p.netloc: findings.append((25, "'@' in URL - browser ignores everything before it"))
    if len(url) > 75: findings.append((10, f"Long URL ({len(url)} chars)"))
    if host.count(".") >= 4: findings.append((15, f"Many sub-domains ({host.count('.')} dots)"))
    if host.count("-") >= 2: findings.append((10, "Multiple hyphens in domain"))
    if p.scheme != "https": findings.append((10, "Not using HTTPS"))
    if host in SHORTENERS: findings.append((15, "URL shortener hides the real destination"))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS: findings.append((15, f"Commonly abused TLD .{tld}"))
    if host.startswith("xn--") or ".xn--" in host: findings.append((20, "Punycode (possible homograph attack)"))
    if p.port and p.port not in (80, 443): findings.append((10, f"Unusual port {p.port}"))
    if "//" in p.path: findings.append((10, "Redirect-style '//' in path"))
    words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if words: findings.append((min(5 * len(words), 20), f"Suspicious keywords: {', '.join(words)}"))
    registered = ".".join(host.split(".")[-2:])
    for b in BRANDS:
        if b in host and not registered.startswith(b):
            findings.append((25, f"Brand '{b}' used outside its real domain ({registered})"))
    if re.search(r"[0-9]", host.split(".")[0]) and re.search(r"(0|1|3|4|5)", host) and any(b in host.replace("0", "o").replace("1", "l") for b in BRANDS):
        findings.append((15, "Look-alike characters (e.g. 0 for o, 1 for l)"))
    if entropy(host) > 4.0: findings.append((10, "Random-looking domain (high entropy)"))
    score = min(100, sum(pts for pts, _ in findings))
    verdict = "PHISHING" if score >= 50 else "SUSPICIOUS" if score >= 25 else "LIKELY SAFE"
    return score, verdict, findings


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Detect suspicious / phishing URLs")
    ap.add_argument("urls", nargs="*"); ap.add_argument("-f", "--file", help="file with one URL per line")
    a = ap.parse_args()
    urls = list(a.urls)
    if a.file: urls += [l.strip() for l in open(a.file) if l.strip()]
    if not urls: urls = [input("URL: ")]
    for u in urls:
        s, v, f = analyze(u)
        print(f"\n{u}\n  Verdict: {v} (risk score {s}/100)")
        for pts, why in f: print(f"   +{pts:<3} {why}")
