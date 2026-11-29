# 32 · Web App Security Testing Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Web Security  |  **Stack:** Python 3, requests, html.parser

> Automate testing for XSS/SQLi

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It automates what a penetration tester does by hand: crawl the site, find every form and parameter, inject XSS and SQLi payloads, and confirm vulnerabilities from the responses.

## Key concepts

- **Crawling**: follow same-origin links and collect forms
- **Payload injection**: one field at a time
- **Detection**: reflection, SQL errors, boolean and time differences
- **DAST**: black-box testing of a running app

## How it works

1. **Crawl**: BFS over links; HTMLParser extracts forms and inputs
2. **Targets**: Deduplicate URL + method + parameter sets
3. **XSS**: Send payloads; a raw reflection means vulnerable
4. **SQLi**: Error-based, then boolean (1=1 vs 1=2), then time-based
5. **Report**: Print findings and save findings.json

## Files

| File | Purpose |
|---|---|
| `webapp_tester.py` | Parser, Tester (crawl, test) |
| `lab_app.py` | Vulnerable + safe local pages |

## How to run

```bash
cd 32_Web_App_Security_Testing_Tool
pip install -r requirements.txt   # if not already installed
python3 lab_app.py &
python3 webapp_tester.py http://127.0.0.1:5032
```

## Security lessons / defences

- Output encoding & parameterised queries
- Run DAST in CI
- Authorised targets only

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
