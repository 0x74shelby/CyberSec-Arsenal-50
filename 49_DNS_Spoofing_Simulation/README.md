# 49 · DNS Spoofing Simulation

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Network Security  |  **Stack:** Python 3 (simulation), hmac

> Demonstrate DNS attacks

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

This in-memory model of DNS cache poisoning sends no real packets. An attacker races forged answers against the real server, and the success rate is measured against 5 levels of defence, up to DNSSEC.

## Key concepts

- **Cache poisoning**: a forged answer gets cached for everyone
- **Transaction ID**: a 16-bit guess, 1 in 65,536
- **Kaminsky attack**: random sub-domains give unlimited tries
- **DNSSEC**: signed records cannot be forged

## How it works

1. **Query**: The resolver creates a TXID, source port and qname
2. **Race**: The attacker sends N forged replies first
3. **Accept?**: TXID, port, 0x20 case and DNSSEC signature must match
4. **Real answer**: Cached only if nothing forged was accepted
5. **Statistics**: Poison rate per defence, compared with theory

## Files

| File | Purpose |
|---|---|
| `dns_spoofing_sim.py` | Resolver, race(), scenario() |

## How to run

```bash
cd 49_DNS_Spoofing_Simulation
pip install -r requirements.txt   # if not already installed
python3 dns_spoofing_sim.py
python3 dns_spoofing_sim.py --trials 1000 --forged 500
```

## Security lessons / defences

- Source-port randomisation
- DNSSEC validation
- DNS over HTTPS/TLS
- Monitor for odd answers

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
