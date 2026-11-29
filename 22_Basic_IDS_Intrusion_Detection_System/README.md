# 22 · Basic IDS (Intrusion Detection System)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Monitoring & Detection  |  **Stack:** Python 3, Scapy

> Detect suspicious network activity

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

This intrusion detection system watches packets and alerts on port scans, SYN floods, ICMP floods, ARP spoofing and attack payloads. A simulation mode creates attack traffic so it can be demonstrated anywhere.

## Key concepts

- **Sliding window**: count events within the last 10 s
- **Anomaly detection**: too many ports or SYNs from one source
- **Signature detection**: byte patterns such as 'union select'
- **ARP spoofing**: an IP's MAC suddenly changes

## How it works

1. **Capture**: Live sniff, a pcap file or the --simulate generator
2. **Track**: Per-source deques of ports, SYNs and pings
3. **Thresholds**: 15 ports, 100 SYNs or 50 pings in 10 s
4. **Inspect payloads**: Match the signature list
5. **Alert**: Raise a deduplicated alert with a severity

## Files

| File | Purpose |
|---|---|
| `basic_ids.py` | IDS.inspect(), simulated_traffic() |

## How to run

```bash
cd 22_Basic_IDS_Intrusion_Detection_System
pip install -r requirements.txt   # if not already installed
python3 basic_ids.py --simulate
sudo python3 basic_ids.py -i eth0
```

## Security lessons / defences

- Tune thresholds to cut false positives
- Pair the IDS with a firewall (IPS)
- Send alerts to a SIEM

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
