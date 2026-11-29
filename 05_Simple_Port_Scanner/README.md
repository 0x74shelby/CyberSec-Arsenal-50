# 05 · Simple Port Scanner

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3 socket, concurrent.futures

> Scan open ports on a target system

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It finds which network services a host exposes, the first step in both attacking and hardening a system. It uses multi-threaded TCP connect scans and grabs service banners.

## Key concepts

- **TCP handshake**: SYN → SYN/ACK → ACK means the port is open
- **connect_ex()**: returns 0 when a connection succeeds
- **Threading**: 200 workers scan in parallel
- **Banner grabbing**: services often reveal their version

## How it works

1. **Parse target**: Resolve the hostname and parse a range like 1-1024
2. **Thread pool**: Hand ports to worker threads
3. **Connect**: Attempt TCP with a timeout
4. **Banner**: Read the first response line from open ports
5. **Report**: List port, service name and banner

## Files

| File | Purpose |
|---|---|
| `port_scanner.py` | parse_ports(), scan_port(), ThreadPoolExecutor |

## How to run

```bash
cd 05_Simple_Port_Scanner
pip install -r requirements.txt   # if not already installed
python3 port_scanner.py 127.0.0.1 -p 1-1024
python3 port_scanner.py scanme.nmap.org -p 22,80,443
```

## Security lessons / defences

- Close unused services
- Firewall: default deny
- Hide version banners
- Use an IDS to detect scans (project 22)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
