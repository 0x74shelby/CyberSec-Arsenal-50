# 38 · Web Application Firewall (Basic)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Web Security  |  **Stack:** Python 3, Flask, re

> Filter malicious requests

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

A WAF sits in front of a web app and blocks attacks before they reach the code. This one decodes requests, matches attack rules, rate-limits, auto-bans repeat offenders and shows a live dashboard.

## Key concepts

- **Request inspection**: URL, parameters, body and cookies
- **Decoding**: multi-round URL-decoding defeats evasion
- **Rule sets**: SQLi, XSS, traversal, command injection, RFI
- **Rate limit & ban**: 30 requests/10 s; 5 strikes means a 2-minute ban

## How it works

1. **Hook**: Flask before_request runs on every request
2. **Ban / rate check**: Per-IP deque of timestamps
3. **Normalise**: Decode every input up to 3 times
4. **Match rules**: Regex per attack class, then 403 + JSON log
5. **Dashboard**: Statistics and banned IPs at /waf/dashboard

## Files

| File | Purpose |
|---|---|
| `waf.py` | WAF middleware + demo app |
| `test_waf.py` | Benign vs malicious request tests |

## How to run

```bash
cd 38_Web_Application_Firewall_Basic
pip install -r requirements.txt   # if not already installed
python3 test_waf.py
python3 waf.py   →  http://127.0.0.1:5038
```

## Security lessons / defences

- A WAF is a layer, not a fix: blocklist rules can be bypassed with other event handlers (`onfocus=`) or HTML entity encoding, so the app must still escape its output
- Tune rules against false positives
- Keep the rulesets (e.g. OWASP CRS) updated

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
