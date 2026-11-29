# 17 · Email Header Analyzer

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Malware & Threats  |  **Stack:** Python 3 email, re

> Extract and analyze email headers

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Email headers reveal where a message really came from. This tool traces the delivery hops, reads SPF, DKIM and DMARC results and flags spoofing signs such as Reply-To and Return-Path mismatches.

## Key concepts

- **Received chain**: each mail server adds a hop, read bottom-up
- **SPF / DKIM / DMARC**: sender authentication results
- **Header mismatches**: From vs Return-Path vs Reply-To
- **Display-name spoofing**: "PayPal" <x@evil>

## How it works

1. **Parse**: Python's email parser reads the .eml file
2. **Hops**: List the Received headers oldest-first with their IPs
3. **Authentication**: Extract spf=, dkim= and dmarc= results
4. **Compare domains**: From, Return-Path, Reply-To, Message-ID
5. **Verdict**: 2+ warnings means SUSPICIOUS

## Files

| File | Purpose |
|---|---|
| `email_header_analyzer.py` | analyze() |
| `sample_phish.eml` | Demo spoofed email |

## How to run

```bash
cd 17_Email_Header_Analyzer
pip install -r requirements.txt   # if not already installed
python3 email_header_analyzer.py sample_phish.eml
```

## Security lessons / defences

- Publish SPF, DKIM, DMARC (p=reject)
- Banner external emails
- Train users (project 36)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
