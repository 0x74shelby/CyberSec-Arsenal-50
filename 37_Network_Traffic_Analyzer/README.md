# 37 · Network Traffic Analyzer

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3, Scapy

> Analyze packets and patterns

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It turns a packet capture into insight: protocol mix, top talkers, top ports and DNS queries. It detects port scans, DNS tunnelling and clear-text credentials, and produces an HTML report with charts.

## Key concepts

- **Flow statistics**: who talks to whom, and how much
- **DNS tunnelling**: data hidden in long random sub-domains
- **Clear-text protocols**: FTP, Telnet and HTTP leak passwords
- **Scan detection**: SYNs to many ports

## How it works

1. **Input**: pcap file, live capture or the sample generator
2. **Dissect**: Count protocols, IPs, ports and sizes
3. **Extract**: DNS query names and raw payloads
4. **Detect**: Long labels, PASS commands, SYN fan-out
5. **Report**: Console summary plus traffic_report.html

## Files

| File | Purpose |
|---|---|
| `traffic_analyzer.py` | make_sample(), analyze(), report() |

## How to run

```bash
cd 37_Network_Traffic_Analyzer
pip install -r requirements.txt   # if not already installed
python3 traffic_analyzer.py --make-sample
python3 traffic_analyzer.py capture.pcap
```

## Security lessons / defences

- Encrypt protocols
- Monitor DNS (DNS firewall)
- Baseline normal traffic

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
