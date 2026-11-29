# 25 · HTTPS vs HTTP Demo

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, ssl, http.server, cryptography

> Show difference in secure communication

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It proves why HTTPS matters. The same login request goes through an eavesdropping relay twice. Over HTTP the password is readable; over HTTPS the relay sees only TLS ciphertext.

## Key concepts

- **Man-in-the-middle**: a relay can see every byte that passes
- **TLS**: encryption + server authentication
- **Certificates**: a self-signed certificate is generated for localhost
- **Handshake**: ClientHello, then encrypted records

## How it works

1. **Certificate**: Generate an RSA key and self-signed X.509 certificate
2. **Servers**: HTTP on 8401, HTTPS on 8403
3. **Relay**: Forward bytes and record what the client sends
4. **Client**: POST username and password through the relay
5. **Compare**: Print the eavesdropper's view for both

## Files

| File | Purpose |
|---|---|
| `https_vs_http.py` | make_cert(), relay(), run() |

## How to run

```bash
cd 25_HTTPS_vs_HTTP_Demo
pip install -r requirements.txt   # if not already installed
python3 https_vs_http.py
```

## Security lessons / defences

- HTTPS everywhere + HSTS
- Valid CA certificates
- Never ignore certificate warnings

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
