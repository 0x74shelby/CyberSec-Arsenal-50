# 46 · Ransomware Simulation (Safe)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Malware & Threats  |  **Stack:** Python 3, cryptography (RSA-OAEP, AES-GCM)

> Demonstrate encryption attack concept

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It explains how ransomware works and how to detect and recover from it, using only dummy files inside a marked sandbox folder. The private key is kept, so everything can be restored.

## Key concepts

- **Hybrid encryption**: AES key per file, wrapped with RSA-2048
- **Entropy jump**: about 3.5 → 7.9 when files are encrypted
- **Canary files**: decoy files that trigger an alert
- **Recovery**: offline backups, not paying the ransom

## How it works

1. **Setup**: Create a sandbox with a marker file, dummy files and RSA keys
2. **Guard**: Refuse any path except the sandbox (50-file cap)
3. **Encrypt**: AES-GCM the file, RSA-OAEP wrap the key, rename to .simlocked
4. **Detect**: Canary alert + entropy scan
5. **Decrypt**: Unwrap the keys with the private key and restore

## Files

| File | Purpose |
|---|---|
| `ransomware_sim.py` | setup, encrypt, decrypt, detect + safety guard |

## How to run

```bash
cd 46_Ransomware_Simulation_Safe
pip install -r requirements.txt   # if not already installed
python3 ransomware_sim.py setup
python3 ransomware_sim.py encrypt
python3 ransomware_sim.py detect
python3 ransomware_sim.py decrypt
```

## Security lessons / defences

- 3-2-1 offline backups
- EDR with canaries & behaviour rules
- Least privilege
- Patch + email filtering

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
