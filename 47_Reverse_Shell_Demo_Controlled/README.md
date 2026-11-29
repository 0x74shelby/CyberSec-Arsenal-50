# 47 · Reverse Shell Demo (Controlled)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Malware & Threats  |  **Stack:** Python 3 socket, threading

> Simulate remote access concept

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It explains why attackers use connect-back connections, which slip out through firewalls that block inbound traffic. The demo is locked to localhost and to harmless allow-listed actions, so it can't run arbitrary commands.

## Key concepts

- **Bind vs reverse**: inbound is blocked, outbound is often allowed
- **Listener / agent**: the agent connects out to the listener
- **Allow-listing**: only whoami, date, os, ls...
- **Detection**: unexpected outbound connections

## How it works

1. **Listen**: The listener binds 127.0.0.1:8547
2. **Connect back**: The agent opens an outbound TCP connection and sends a token
3. **Request**: The listener sends an action name
4. **Execute safely**: Allow-list lookup; anything else is REFUSED
5. **Detect**: Print hunting tips (ss -tnp, egress filtering)

## Files

| File | Purpose |
|---|---|
| `reverse_shell_demo.py` | listener(), agent(), ACTIONS allow-list |

## How to run

```bash
cd 47_Reverse_Shell_Demo_Controlled
pip install -r requirements.txt   # if not already installed
python3 reverse_shell_demo.py demo
python3 reverse_shell_demo.py listener  |  python3 reverse_shell_demo.py agent
```

## Security lessons / defences

- Egress filtering
- EDR: spot odd parent→child processes
- Network monitoring of outbound connections

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
