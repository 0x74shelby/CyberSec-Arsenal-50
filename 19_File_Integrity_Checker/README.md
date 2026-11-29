# 19 · File Integrity Checker

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3 hashlib, hmac, os

> Detect file tampering using hashes

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Attackers modify system files and plant backdoors. Like Tripwire or AIDE, this tool records a trusted SHA-256 baseline and later reports every MODIFIED, ADDED, DELETED or permission-changed file.

## Key concepts

- **Baseline**: a snapshot of known-good hashes
- **SHA-256**: any change gives a different digest
- **HMAC on baseline**: the baseline itself cannot be forged
- **Continuous watch**: re-check every N seconds

## How it works

1. **Walk**: os.walk lists every file in the folder
2. **Hash**: SHA-256 plus size, mode and mtime
3. **Sign**: Save the baseline JSON with its HMAC
4. **Compare**: Diff the baseline against the current snapshot
5. **Report**: Print MODIFIED, ADDED, DELETED and PERMS changes

## Files

| File | Purpose |
|---|---|
| `integrity_checker.py` | snapshot(), save_baseline(), check() |

## How to run

```bash
cd 19_File_Integrity_Checker
pip install -r requirements.txt   # if not already installed
python3 integrity_checker.py baseline /etc
python3 integrity_checker.py check /etc
python3 integrity_checker.py watch ./site -i 5
```

## Security lessons / defences

- Store the baseline offline or read-only
- Monitor critical paths
- Alert to a SIEM

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
