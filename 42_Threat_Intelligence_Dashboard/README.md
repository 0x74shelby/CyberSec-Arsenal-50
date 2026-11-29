# 42 · Threat Intelligence Dashboard

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3, Flask, requests

> Display threat feeds

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It pulls public threat feeds (malicious URLs and botnet C2 IPs) into one dashboard. It shows statistics, lets you check whether an IP, URL or hash is known-bad, and scans your own logs for matching IOCs.

## Key concepts

- **IOCs**: indicators of compromise: IPs, URLs, domains, hashes
- **Threat feeds**: abuse.ch URLhaus and Feodo Tracker
- **Enrichment**: match logs against the IOCs
- **Offline fallback**: a bundled sample feed for demos

## How it works

1. **Fetch**: Download the URLhaus CSV and Feodo JSON (with timeouts)
2. **Normalise**: Convert to {type, value, threat, tags, source}
3. **Merge**: Add the custom watch-list
4. **Lookup**: Search box flags known-malicious indicators
5. **Match logs**: Extract tokens from pasted logs and compare

## Files

| File | Purpose |
|---|---|
| `threat_intel_dashboard.py` | Feed loaders + Flask UI |
| `offline_feed.json` | Sample IOCs |
| `custom_iocs.txt` | Your watch-list |

## How to run

```bash
cd 42_Threat_Intelligence_Dashboard
pip install -r requirements.txt   # if not already installed
python3 threat_intel_dashboard.py   →  http://127.0.0.1:5042
python3 threat_intel_dashboard.py --offline
export ABUSECH_AUTH_KEY=<free key from auth.abuse.ch>   # enables the URLhaus feed
```

## Security lessons / defences

- Automate blocking of fresh IOCs
- IOCs age quickly, so expire them
- Share intel (MISP)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
