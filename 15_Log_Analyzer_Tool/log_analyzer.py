#!/usr/bin/env python3
import argparse
import re
from collections import Counter, defaultdict

AUTH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
AUTH_OK = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
SUDO = re.compile(r"sudo: +(\S+) : .*COMMAND=(.*)")
ACCESS = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
WEB_ATTACKS = {
    "SQL Injection": re.compile(r"(union.+select|' ?or ?'?1'?=|%27|--|sleep\()", re.I),
    "XSS": re.compile(r"(<script|%3cscript|onerror=|javascript:)", re.I),
    "Path Traversal": re.compile(r"(\.\./|%2e%2e%2f|/etc/passwd)", re.I),
    "Command Injection": re.compile(r"(;|\|)\s*(cat|wget|curl|nc|bash)\b|%3b", re.I),
    "Sensitive file probe": re.compile(r"/(\.env|\.git|wp-admin|phpmyadmin|backup)", re.I),
}
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|dirbuster|gobuster|wpscan|masscan)", re.I)


def analyze(paths, threshold):
    fails, success, alerts = defaultdict(list), [], []
    hits404, ip_requests = Counter(), Counter()
    for path in paths:
        for n, line in enumerate(open(path, errors="ignore"), 1):
            if m := AUTH_FAIL.search(line): fails[m.group(2)].append(m.group(1))
            elif m := AUTH_OK.search(line):
                success.append((m.group(2), m.group(1)))
            elif m := SUDO.search(line):
                alerts.append(("MEDIUM", f"sudo by {m.group(1)}: {m.group(2).strip()}"))
            elif m := ACCESS.search(line):
                ip, _, method, url, status, ua = m.groups()
                ip_requests[ip] += 1
                if status == "404": hits404[ip] += 1
                for name, rx in WEB_ATTACKS.items():
                    if rx.search(url): alerts.append(("HIGH", f"{name} attempt from {ip}: {method} {url[:70]}"))
                if ua and SCANNER_UA.search(ua): alerts.append(("MEDIUM", f"Scanner tool user-agent from {ip}: {ua[:40]}"))
    for ip, users in fails.items():
        if len(users) >= threshold:
            alerts.append(("HIGH", f"SSH brute force: {len(users)} failed logins from {ip} (users: {', '.join(sorted(set(users)))[:60]})"))
            if any(s_ip == ip for s_ip, _ in success):
                alerts.append(("CRITICAL", f"Successful login from brute-forcing IP {ip} - possible compromise!"))
    for ip, n in hits404.items():
        if n >= threshold: alerts.append(("MEDIUM", f"Directory scanning: {n} x 404 from {ip}"))
    return list(dict.fromkeys(alerts)), fails, success, ip_requests


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Security log analyzer")
    ap.add_argument("logs", nargs="+"); ap.add_argument("-t", "--threshold", type=int, default=5)
    a = ap.parse_args()
    alerts, fails, success, reqs = analyze(a.logs, a.threshold)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    print(f"=== {len(alerts)} ALERTS ===")
    for sev, msg in sorted(alerts, key=lambda x: order[x[0]]): print(f"[{sev:<8}] {msg}")
    print("\nFailed logins per IP:", {ip: len(u) for ip, u in fails.items()})
    print("Successful logins:", success)
    print("Top web clients:", reqs.most_common(5))
