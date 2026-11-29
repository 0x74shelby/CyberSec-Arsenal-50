# 16 · Firewall Rule Simulator

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3 ipaddress, json

> Simulate allow/deny rules

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Firewalls decide packet by packet using ordered rules. This simulator lets you edit a JSON rule set and test traffic, to learn first-match logic, CIDR ranges and default-deny.

## Key concepts

- **First match wins**: rule order matters
- **5-tuple**: protocol, source, destination, port
- **CIDR**: 10.0.0.0/8 matches the whole range
- **Default deny**: anything not allowed is blocked

## How it works

1. **Load rules**: Read the ordered rules and default policy from rules.json
2. **Packet**: Take protocol, source, destination and port
3. **Match**: Compare each rule's protocol, IP network and port range
4. **Decide**: The first match's action, else the default
5. **Explain**: Print ALLOW or DENY and which rule fired

## Files

| File | Purpose |
|---|---|
| `firewall_sim.py` | evaluate(), ip_match(), port_match() |
| `rules.json` | Editable rule set |
| `sample_traffic.json` | Test packets |

## How to run

```bash
cd 16_Firewall_Rule_Simulator
pip install -r requirements.txt   # if not already installed
python3 firewall_sim.py
python3 firewall_sim.py --test tcp 10.0.0.9 10.0.0.5 22
python3 firewall_sim.py --interactive
```

## Security lessons / defences

- Default deny, both inbound and outbound
- Specific rules first
- Review rules regularly
- Log denied traffic

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
