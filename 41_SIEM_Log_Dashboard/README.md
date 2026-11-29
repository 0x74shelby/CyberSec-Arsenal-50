# 41 · SIEM Log Dashboard

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3, Flask, Jinja2

> Visualize security logs

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

A SIEM collects logs from many systems, correlates them and shows threats on one screen. This one ingests auth, web and firewall logs, applies 6 correlation rules and serves a dark-theme dashboard with search.

## Key concepts

- **Normalisation**: every log becomes one event schema
- **Correlation**: multi-event rules, e.g. brute force then success
- **Severity**: info, low, medium, high, critical
- **Dashboard**: KPIs, charts, alerts, search

## How it works

1. **Collect**: Read the auth, web and firewall logs (sample generator included)
2. **Parse**: A regex per source becomes a normalised event
3. **Correlate**: Time-window rules per IP and user
4. **Alert**: Create alerts with a severity
5. **Visualise**: Flask dashboard at :5041

## Files

| File | Purpose |
|---|---|
| `siem_dashboard.py` | generate(), ingest(), correlate(), dashboard |

## How to run

```bash
cd 41_SIEM_Log_Dashboard
pip install -r requirements.txt   # if not already installed
python3 siem_dashboard.py --generate   →  http://127.0.0.1:5041
```

## Security lessons / defences

- Centralise all logs
- Tune rules
- Assign alert owners and playbooks
- Retain logs securely

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
