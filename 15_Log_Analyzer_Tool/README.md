# 15 · Log Analyzer Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3 re, collections

> Analyze logs for suspicious activity

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Servers write thousands of log lines, and attacks hide in them. This analyzer parses SSH auth logs and web access logs and raises alerts for brute force, injection and scanning.

## Key concepts

- **Log parsing**: regular expressions extract the fields
- **Thresholds**: 5+ failures from one IP = brute force
- **Signatures**: SQLi, XSS, traversal and command-injection patterns
- **Correlation**: brute force then success = compromise

## How it works

1. **Read logs**: Process auth.log and access.log line by line
2. **Parse**: Match the regexes for SSH, sudo and HTTP
3. **Detect**: Check web attack patterns and scanner user-agents
4. **Aggregate**: Count failures and 404s per IP
5. **Alert**: Sort alerts by severity: CRITICAL, HIGH, MEDIUM

## Files

| File | Purpose |
|---|---|
| `log_analyzer.py` | analyze() and the rule regexes |
| `sample_auth.log / sample_access.log` | Demo logs containing attacks |

## How to run

```bash
cd 15_Log_Analyzer_Tool
pip install -r requirements.txt   # if not already installed
python3 log_analyzer.py sample_auth.log sample_access.log
sudo python3 log_analyzer.py /var/log/auth.log
```

## Security lessons / defences

- Centralise logs (SIEM, project 41)
- fail2ban for SSH
- Alert on success after failures
- Protect log integrity

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
