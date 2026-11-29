# 35 · Secure Chat Application

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Cryptography  |  **Stack:** Python 3, cryptography, socket, threading

> Encrypted messaging system

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

This is end-to-end encrypted chat in the style of Signal. Clients agree on keys through an untrusted relay server, which only ever sees ciphertext. A safety number helps users detect a man-in-the-middle.

## Key concepts

- **End-to-end**: only the two endpoints hold the keys
- **X25519 + HKDF**: shared AES key from a key exchange
- **AES-GCM + AAD**: the sender and recipient are bound into each ciphertext
- **Safety number**: fingerprint of both public keys

## How it works

1. **Connect**: Each client sends hello + its public key
2. **Key exchange**: The server swaps public keys between peers
3. **Derive**: ECDH → HKDF → per-pair AES-256 key
4. **Send**: Encrypt with a random nonce; the server relays the ciphertext
5. **Receive**: Decrypt and verify, then display

## Files

| File | Purpose |
|---|---|
| `secure_chat.py` | server(), Client class, demo mode |

## How to run

```bash
cd 35_Secure_Chat_Application
pip install -r requirements.txt   # if not already installed
python3 secure_chat.py demo
python3 secure_chat.py server  |  python3 secure_chat.py client --name alice
```

## Security lessons / defences

- Verify safety numbers
- Forward secrecy (ratchets) in production
- Protect devices: the endpoints are the weak spot

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
