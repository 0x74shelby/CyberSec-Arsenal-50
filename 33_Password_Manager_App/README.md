# 33 · Password Manager App

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Cryptography  |  **Stack:** Python 3, cryptography, Tkinter

> Store passwords securely

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

A password manager lets users have a unique strong password for every site. This one encrypts the whole vault with AES-256-GCM under a master key, generates passwords, auto-locks and clears the clipboard.

## Key concepts

- **Zero-knowledge**: the master password is never stored
- **Vault encryption**: AES-GCM over the JSON entries
- **CSPRNG generator**: the secrets module, 20+ characters
- **Auto-lock**: 120 s idle; clipboard cleared after 20 s

## How it works

1. **Unlock**: scrypt(master, salt) → key → decrypt the vault
2. **Tamper check**: A GCM tag failure means a wrong password
3. **Manage**: Add, copy, delete entries; generate passwords
4. **Save**: Re-encrypt with a fresh nonce, atomic write
5. **Protect**: Inactivity timer locks the app

## Files

| File | Purpose |
|---|---|
| `password_manager.py` | Vault, generate(), strength(), Tkinter GUI + CLI |

## How to run

```bash
cd 33_Password_Manager_App
pip install -r requirements.txt   # if not already installed
python3 password_manager.py
python3 password_manager.py --cli
```

## Security lessons / defences

- Strong unique master password
- Back up the vault
- Enable MFA on accounts too

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
