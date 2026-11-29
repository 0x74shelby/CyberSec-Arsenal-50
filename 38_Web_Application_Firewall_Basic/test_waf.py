#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import waf

c = waf.app.test_client()
tests = [
    ("benign search", "/search?q=running+shoes", {}),
    ("SQLi", "/search?q=1' OR '1'='1' --", {}),
    ("SQLi (URL-encoded twice)", "/search?q=%2527%2520UNION%2520SELECT%2520password%2520FROM%2520users", {}),
    ("XSS", "/search?q=<script>alert(1)</script>", {}),
    ("XSS event handler", "/search?q=<img src=x onerror=alert(1)>", {}),
    ("Path traversal", "/file?name=../../../../etc/passwd", {}),
    ("Command injection", "/file?name=report.txt;cat /etc/shadow", {}),
    ("RFI", "/file?name=http://evil.example/shell.txt", {}),
    ("Scanner UA", "/", {"User-Agent": "sqlmap/1.7"}),
    ("benign file", "/file?name=report.pdf", {}),
]
for i, (name, url, headers) in enumerate(tests):
    r = c.get(url, headers=headers, environ_base={"REMOTE_ADDR": f"10.0.0.{10 + i}"})
    print(f"{r.status_code}  {'BLOCKED' if r.status_code >= 400 else 'allowed'}  {name:<28} {url[:60]}")

print("\nAuto-ban demo: one attacker IP sends 5 attacks, then a harmless request")
for _ in range(5): c.get("/search?q=<script>x</script>", environ_base={"REMOTE_ADDR": "203.0.113.7"})
r = c.get("/search?q=hello", environ_base={"REMOTE_ADDR": "203.0.113.7"})
print(f"{r.status_code}  harmless request from banned IP -> {'BLOCKED (temporary ban)' if r.status_code == 403 else 'allowed'}")
print("\nStats:", dict(waf.stats), "\nBanned:", list(waf.banned))
