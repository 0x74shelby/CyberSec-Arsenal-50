# 18 · URL Scanner Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3, requests, re

> Check URLs for malicious patterns

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Project 06 only looks at the URL text. This scanner fetches the page and inspects its content: redirect chains, blocklisted domains, off-site login forms, hidden iframes, obfuscated JavaScript and executable downloads.

## Key concepts

- **Redirect chains**: the link may lead somewhere else
- **Blocklists**: known-bad domains from threat feeds
- **Credential harvesting**: a form posting to another domain
- **JS obfuscation**: eval, atob, fromCharCode

## How it works

1. **Fetch**: requests.get follows redirects and records each hop
2. **Blocklist**: Check every host in the chain
3. **HTML analysis**: Regex scan for forms, iframes, scripts and links
4. **Content-Type**: Detect direct file downloads
5. **Score**: Weighted findings give CLEAN, SUSPICIOUS or MALICIOUS

## Files

| File | Purpose |
|---|---|
| `url_scanner.py` | scan_url(), scan_html() |
| `blocklist.txt` | Bad domains |
| `sample_page.html` | Offline demo page |

## How to run

```bash
cd 18_URL_Scanner_Tool
pip install -r requirements.txt   # if not already installed
python3 url_scanner.py --html sample_page.html --base http://login-verify.example.xyz
python3 url_scanner.py https://example.com
```

## Security lessons / defences

- Use a sandboxed fetcher
- Feed blocklists from URLhaus
- Browser isolation
- Combine with project 06

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
