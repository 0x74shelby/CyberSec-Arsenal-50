# 20 · Secure Notes App

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Cryptography  |  **Stack:** Python 3, cryptography, Tkinter

> Notes app with encryption

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Notes often contain secrets. This app encrypts every title and body with AES-256-GCM. The file on disk holds only a salt and ciphertext, so it is useless without the master password.

## Key concepts

- **Master password**: never stored; only used to derive the key
- **scrypt**: slow key derivation stops guessing
- **Per-note nonce**: a unique random nonce for each encryption
- **Check value**: detects a wrong password safely

## How it works

1. **Unlock**: Master password + salt → scrypt → key
2. **Verify**: Decrypt the check value 'vault-ok'
3. **Add note**: Encrypt the title and body separately
4. **Save**: Atomic write of the JSON vault, chmod 600
5. **Read**: Decrypt the note in memory only

## Files

| File | Purpose |
|---|---|
| `secure_notes.py` | Vault class + Tkinter GUI + CLI |

## How to run

```bash
cd 20_Secure_Notes_App
pip install -r requirements.txt   # if not already installed
python3 secure_notes.py
python3 secure_notes.py --cli
```

## Security lessons / defences

- Strong master password
- Back up the vault file
- Lock the screen when away

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
