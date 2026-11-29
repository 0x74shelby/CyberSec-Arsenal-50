# 08 · IP Info Finder

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, requests, socket, ipaddress

> Fetch location and details of an IP address

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Incident responders need to know who is behind an IP address. This tool classifies the IP, does a reverse DNS lookup and fetches geolocation, ISP and ASN data.

## Key concepts

- **IP classes**: public, private, loopback, multicast
- **Reverse DNS**: a PTR record maps the IP to a hostname
- **Geo-IP**: country, city, ISP and ASN from public databases
- **OSINT**: open-source intelligence gathering

## How it works

1. **Resolve**: Convert a hostname to an IP (or fetch your public IP)
2. **Classify**: The ipaddress module flags private or public
3. **Reverse DNS**: Look up the PTR record using the socket module
4. **Geolocate**: Query ip-api.com, with ipinfo.io as fallback
5. **Print**: Show the result as JSON

## Files

| File | Purpose |
|---|---|
| `ip_info.py` | local_info(), geo_lookup() |

## How to run

```bash
cd 08_IP_Info_Finder
pip install -r requirements.txt   # if not already installed
python3 ip_info.py 8.8.8.8
python3 ip_info.py --offline 192.168.1.1
```

## Security lessons / defences

- Geo-IP is approximate: VPNs and proxies hide users
- Use the results to enrich alerts
- Respect privacy laws

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
