# 13 · XSS Attack Demo

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3, Flask, Jinja2

> Demonstrate cross-site scripting attacks

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

XSS lets an attacker run JavaScript in a victim's browser and steal cookies. The demo shows reflected and stored XSS, then the same pages protected by output encoding, HttpOnly cookies and CSP.

## Key concepts

- **Reflected XSS**: the payload in a URL is echoed straight back
- **Stored XSS**: the payload is saved and served to every visitor
- **Output encoding**: < becomes &lt;, so it is shown, not run
- **CSP + HttpOnly**: browser-side safety nets

## How it works

1. **Inject**: Submit a <script> payload that reads document.cookie
2. **Vulnerable page**: Inserts the raw HTML, so the script runs
3. **Stored**: A guestbook keeps the payload for every visitor
4. **Secure page**: Jinja auto-escaping renders it as text
5. **Defence**: CSP blocks inline script and HttpOnly hides the cookie

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask routes /vuln/* and /safe/* |

## How to run

```bash
cd 13_XSS_Attack_Demo
pip install -r requirements.txt   # if not already installed
python3 app.py   →  http://127.0.0.1:5013
```

## Security lessons / defences

- Context-aware output encoding
- Content Security Policy (CSP) header
- HttpOnly + SameSite cookies
- Validate input length/type

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
