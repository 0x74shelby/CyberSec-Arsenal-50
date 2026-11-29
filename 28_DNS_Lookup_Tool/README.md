# 28 · DNS Lookup Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, dnspython

> Query DNS records

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

DNS is the internet's phone book and a key source of reconnaissance. This tool queries A, AAAA, MX, NS, TXT, CNAME, SOA and CAA records, does reverse lookups and checks the SPF and DMARC email-security records.

## Key concepts

- **Record types**: A/AAAA = IP, MX = mail, NS = nameservers
- **TTL**: how long resolvers cache an answer
- **Reverse DNS**: PTR record in in-addr.arpa
- **SPF / DMARC**: TXT records against email spoofing

## How it works

1. **Resolver**: System resolver or a custom server (--server)
2. **Query**: dnspython resolves each record type; DNS-over-HTTPS fallback
3. **Handle errors**: NXDOMAIN, NoAnswer, timeout
4. **Email security**: Look up the SPF and _dmarc TXT records
5. **Print**: Records with their TTLs

## Files

| File | Purpose |
|---|---|
| `dns_lookup.py` | query() and the main report |

## How to run

```bash
cd 28_DNS_Lookup_Tool
pip install -r requirements.txt   # if not already installed
python3 dns_lookup.py example.com
python3 dns_lookup.py 8.8.8.8 --reverse
```

## Security lessons / defences

- Publish SPF/DMARC
- DNSSEC (project 49)
- Monitor for look-alike domains

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
