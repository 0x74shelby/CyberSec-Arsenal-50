# 09 · Network Packet Sniffer (Basic)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, Scapy

> Capture packets using tools like Scapy

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It shows what travels across a network: ARP, DNS, TCP, UDP and ICMP packets, and even plain-text HTTP requests. It works live or on saved pcap files.

## Key concepts

- **Promiscuous capture**: the network card passes up every frame
- **Protocol layers**: Ether / IP / TCP / payload
- **BPF filters**: for example 'tcp port 80'
- **pcap files**: open the capture in Wireshark

## How it works

1. **Capture**: scapy.sniff() live (needs root) or rdpcap()
2. **Dissect**: Check which layers each packet has
3. **Describe**: Print a one-line summary per protocol
4. **Extract**: Show HTTP request lines and DNS queries
5. **Summarise**: Count packets by protocol and save a pcap

## Files

| File | Purpose |
|---|---|
| `packet_sniffer.py` | describe(), handle(), live or offline mode |

## How to run

```bash
cd 09_Network_Packet_Sniffer_Basic
pip install -r requirements.txt   # if not already installed
sudo python3 packet_sniffer.py -i eth0 -c 50
python3 packet_sniffer.py --read capture.pcap
```

## Security lessons / defences

- Encrypt traffic (HTTPS, SSH, VPN)
- Switches plus port security
- Detect ARP spoofing (project 22)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
