# 45 · Secure File Sharing System

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Cryptography  |  **Stack:** Python 3, Flask, cryptography, bcrypt, requests

> Encrypted file transfer

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Share a file so that even the server cannot read it. The client encrypts locally and the server stores only ciphertext, with an expiry time and a download limit. The key travels in the link fragment, which browsers never send to the server.

## Key concepts

- **Client-side encryption**: AES-256-GCM before upload
- **Zero-knowledge server**: it stores only ciphertext and a bcrypt access hash
- **URL fragment**: #key is never sent to the server
- **Burn after reading**: expiry and download limits

## How it works

1. **Encrypt**: Random key; the filename is encrypted too
2. **Upload**: Ciphertext + expiry + max downloads + access token
3. **Share link**: Link = file ID + #key and access token
4. **Download**: Token check, decrement the counter, send the SHA-256
5. **Decrypt**: Verify integrity, then the GCM tag, and save

## Files

| File | Purpose |
|---|---|
| `share_server.py` | Flask storage server |
| `share_client.py` | send / receive commands |

## How to run

```bash
cd 45_Secure_File_Sharing_System
pip install -r requirements.txt   # if not already installed
python3 share_server.py
python3 share_client.py send report.pdf --downloads 1
python3 share_client.py receive '<link>'
```

## Security lessons / defences

- Send the link over a different channel
- Short expiry
- HTTPS for transport
- Audit-log every access

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
