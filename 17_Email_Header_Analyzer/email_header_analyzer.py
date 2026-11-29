#!/usr/bin/env python3
import argparse
import re
import sys
from email import policy
from email.parser import Parser
from email.utils import parseaddr

IP_RX = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")


def domain(addr):
    return parseaddr(addr or "")[1].rsplit("@", 1)[-1].lower() if "@" in (addr or "") else ""


def analyze(raw: str):
    msg = Parser(policy=policy.default).parsestr(raw, headersonly=True)
    out = {"Subject": msg["Subject"], "From": msg["From"], "To": msg["To"], "Date": msg["Date"],
           "Return-Path": msg["Return-Path"], "Reply-To": msg["Reply-To"], "Message-ID": msg["Message-ID"]}
    hops = msg.get_all("Received") or []
    warnings = []
    auth = " ".join(msg.get_all("Authentication-Results") or []).lower()
    results = {k: (re.search(rf"{k}=(\w+)", auth).group(1) if re.search(rf"{k}=(\w+)", auth) else "none")
               for k in ("spf", "dkim", "dmarc")}
    for k, v in results.items():
        if v not in ("pass",): warnings.append(f"{k.upper()} result is '{v}'")
    fd, rp, rt = domain(msg["From"]), domain(msg["Return-Path"]), domain(msg["Reply-To"])
    if rp and fd and rp != fd: warnings.append(f"Return-Path domain ({rp}) differs from From domain ({fd})")
    if rt and fd and rt != fd: warnings.append(f"Reply-To domain ({rt}) differs from From domain ({fd}) - replies go elsewhere")
    mid = domain("x" + (msg["Message-ID"] or "").strip("<>"))
    if mid and fd and not mid.endswith(fd) and not fd.endswith(mid): warnings.append(f"Message-ID domain ({mid}) does not match sender")
    disp = parseaddr(msg["From"] or "")[0]
    if re.search(r"(paypal|bank|microsoft|apple|amazon|support|security)", disp, re.I) and disp.split()[0].lower() not in fd:
        warnings.append(f"Display name '{disp}' impersonates a brand not matching {fd}")
    if msg["X-Mailer"]: out["X-Mailer"] = msg["X-Mailer"]
    if re.search(r"(urgent|suspend|verify|action required|password)", msg["Subject"] or "", re.I):
        warnings.append("Urgent / credential-themed subject line")
    return out, hops, results, warnings


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Analyze email headers")
    ap.add_argument("file", nargs="?", help=".eml file (or pipe headers on stdin)")
    a = ap.parse_args()
    raw = open(a.file, encoding="utf-8", errors="ignore").read() if a.file else sys.stdin.read()
    info, hops, auth, warns = analyze(raw)
    print("=== Basic headers ===")
    for k, v in info.items(): print(f"{k:<12}: {v}")
    print(f"\n=== Delivery path ({len(hops)} hops, oldest first) ===")
    for i, h in enumerate(reversed(hops), 1):
        h = " ".join(h.split()); ips = IP_RX.findall(h)
        print(f" {i}. {h[:110]}{'...' if len(h) > 110 else ''}" + (f"\n    IPs: {', '.join(ips)}" if ips else ""))
    print("\n=== Authentication ===", {k.upper(): v for k, v in auth.items()})
    print(f"\n=== Verdict: {'SUSPICIOUS' if len(warns) >= 2 else 'Looks OK'} ({len(warns)} warnings) ===")
    for w in warns: print(" !", w)
