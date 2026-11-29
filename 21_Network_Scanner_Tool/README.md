# 21 · Network Scanner Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, Scapy, socket

> Scan devices in a network

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

You can't protect devices you don't know about. This scanner discovers live hosts on a LAN with an ARP sweep (or ping), then shows MAC, vendor, hostname and common open ports.

## Key concepts

- **ARP**: maps IP addresses to MAC addresses inside a LAN
- **Broadcast**: one who-has request reaches every host
- **OUI**: the first 3 MAC bytes identify the vendor
- **Ping sweep**: ICMP fallback that needs no root

## How it works

1. **Input**: Take a CIDR such as 192.168.1.0/24
2. **ARP sweep**: Scapy srp() broadcast; collect the replies
3. **Enrich**: Vendor from the OUI, plus reverse-DNS hostname
4. **Ports**: Optionally check 22, 80, 443, 445, 3389
5. **Table**: Print the sorted device inventory

## Files

| File | Purpose |
|---|---|
| `network_scanner.py` | arp_scan(), ping(), quick_ports() |

## How to run

```bash
cd 21_Network_Scanner_Tool
pip install -r requirements.txt   # if not already installed
sudo python3 network_scanner.py 192.168.1.0/24 --ports
python3 network_scanner.py 192.168.1.0/24 --ping
```

## Security lessons / defences

- Asset inventory
- NAC to block unknown devices
- Network segmentation / VLANs

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
