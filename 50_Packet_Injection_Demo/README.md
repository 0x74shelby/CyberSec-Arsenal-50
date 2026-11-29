# 50 · Packet Injection Demo

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Network Security  |  **Stack:** Python 3, Scapy

> Simulate packet manipulation

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It shows how packets are crafted and modified field by field, and why TCP injection needs exact sequence numbers. Real sending is optional and hard-locked to 127.0.0.1.

## Key concepts

- **Layered crafting**: Ether()/IP()/TCP()/Raw()
- **Checksums**: recomputed after modifying a packet
- **TCP sequence numbers**: the receiver accepts only SEQ == rcv_nxt
- **Encryption**: TLS rejects injected bytes

## How it works

1. **Craft**: Build TCP, ICMP and DNS packets in Scapy
2. **Modify**: Change the payload and TTL; delete checksums so they're recomputed
3. **Inspect**: Summary + hexdump + optional pcap for Wireshark
4. **Injection model**: Blind random SEQ vs on-path sniffed SEQ
5. **Loopback send**: sr1/send to 127.0.0.1 only (root)

## Files

| File | Purpose |
|---|---|
| `packet_injection_demo.py` | part1() crafting, part2() TCP model, part3() loopback send |

## How to run

```bash
cd 50_Packet_Injection_Demo
pip install -r requirements.txt   # if not already installed
python3 packet_injection_demo.py --pcap crafted.pcap
sudo python3 packet_injection_demo.py --send
```

## Security lessons / defences

- Random initial sequence numbers
- TLS/SSH/IPsec integrity
- Anti-spoofing filters (BCP 38)
- IDS anomaly rules

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
