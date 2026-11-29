# 06 · URL Phishing Detector

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3 urllib, ipaddress, re

> Detect suspicious URLs using patterns

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Phishing links imitate real sites. This detector scores a URL on 15+ lexical red flags without visiting it, so the check is completely safe.

## Key concepts

- **Lexical features**: length, dots, hyphens, @, IP address hosts
- **Brand abuse**: 'paypal' outside paypal.com
- **Homographs**: punycode and look-alike characters (0 for o)
- **Risk scoring**: weighted points mapped to a verdict

## How it works

1. **Normalise**: Add a scheme and parse with urlparse
2. **Extract features**: Host, TLD, port, path, keywords
3. **Apply rules**: Each red flag adds weighted points
4. **Score**: Cap at 100 and assign a verdict
5. **Explain**: Print every reason

## Files

| File | Purpose |
|---|---|
| `phishing_detector.py` | analyze() with all rules |
| `sample_urls.txt` | Demo safe and phishing URLs |

## How to run

```bash
cd 06_URL_Phishing_Detector
pip install -r requirements.txt   # if not already installed
python3 phishing_detector.py -f sample_urls.txt
python3 phishing_detector.py http://paypal-login.example.xyz
```

## Security lessons / defences

- Hover before you click
- Check the registered domain, not the sub-domain
- Use browser safe-browsing
- Report phishing to IT

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
