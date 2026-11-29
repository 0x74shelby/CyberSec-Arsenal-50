# 29 · VPN Simulation Demo

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Cryptography  |  **Stack:** Python 3, cryptography, socket

> Show encrypted communication concept

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It builds a mini VPN tunnel on localhost, like WireGuard. Key exchange, key derivation and authenticated encryption protect each packet, and a wire log shows an eavesdropper sees only random bytes.

## Key concepts

- **X25519 ECDH**: both sides compute the same secret without sending it
- **HKDF**: derive separate keys for each direction
- **ChaCha20-Poly1305**: fast authenticated encryption
- **Key pinning**: the server fingerprint stops a MITM

## How it works

1. **Handshake**: Exchange ephemeral public keys plus the server's static key
2. **Authenticate**: Client checks the pinned server fingerprint
3. **Derive keys**: HKDF-SHA256 gives one key per direction
4. **Tunnel**: Encrypt each inner packet with a counter nonce
5. **Forward**: Server decrypts and forwards to the 'internet' service

## Files

| File | Purpose |
|---|---|
| `vpn_simulation.py` | vpn_server(), vpn_client(), Channel class |

## How to run

```bash
cd 29_VPN_Simulation_Demo
pip install -r requirements.txt   # if not already installed
python3 vpn_simulation.py
```

## Security lessons / defences

- Use vetted VPNs (WireGuard/IPsec)
- Kill-switch to stop leaks
- A VPN does not stop malware or phishing

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
