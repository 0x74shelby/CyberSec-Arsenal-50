# 36 · Phishing Awareness Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Malware & Threats  |  **Stack:** Python 3, Tkinter, json

> Simulate phishing detection

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

People are the main target of phishing. This training tool shows realistic fictional emails and SMS, asks 'phishing or legit?' and explains the red flags after each answer. Scores are saved so improvement can be tracked.

## Key concepts

- **Social engineering**: urgency, fear, authority, greed
- **Red flags**: look-alike domains, mismatched links, attachments
- **BEC / CEO fraud**: gift-card and payment requests
- **Measurement**: scores tracked over time

## How it works

1. **Load**: Read the scenarios from scenarios.json
2. **Shuffle**: Randomise the question order
3. **Ask**: Show sender, subject and body; the user decides
4. **Feedback**: Correct or wrong, plus the list of red flags
5. **Score**: Save the result to scores.json

## Files

| File | Purpose |
|---|---|
| `phishing_awareness.py` | GUI + CLI quiz |
| `scenarios.json` | Editable training scenarios |

## How to run

```bash
cd 36_Phishing_Awareness_Tool
pip install -r requirements.txt   # if not already installed
python3 phishing_awareness.py
python3 phishing_awareness.py --cli
```

## Security lessons / defences

- Regular awareness training
- Easy 'report phish' button
- Technical controls: SPF/DMARC, filtering

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
