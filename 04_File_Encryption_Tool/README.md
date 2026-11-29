# 04 · File Encryption Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Cryptography  |  **Stack:** Python 3, cryptography (AESGCM, Scrypt)

> Encrypt/decrypt files using AES

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It protects any file with a password using AES-256-GCM, the same algorithm used in TLS and disk encryption. A wrong password or a tampered file is detected.

## Key concepts

- **AES-256-GCM**: authenticated encryption: secrecy plus integrity
- **scrypt KDF**: turns a password into a 256-bit key, slowly
- **Salt & nonce**: random values, so identical files encrypt differently
- **Auth tag**: any modified byte makes decryption fail

## How it works

1. **Password**: Prompt for the password twice
2. **Derive key**: scrypt(password, random 16-byte salt)
3. **Encrypt**: AES-GCM with a random 12-byte nonce
4. **Write file**: MAGIC | salt | nonce | ciphertext+tag
5. **Decrypt**: Re-derive the key and verify the tag, or reject

## Files

| File | Purpose |
|---|---|
| `file_encryptor.py` | encrypt_file(), decrypt_file(), derive_key() |

## How to run

```bash
cd 04_File_Encryption_Tool
pip install -r requirements.txt   # if not already installed
python3 file_encryptor.py encrypt secret.pdf
python3 file_encryptor.py decrypt secret.pdf.enc
```

## Security lessons / defences

- Use long passphrases
- Keep encrypted backups offline
- Never reuse a nonce with the same key

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
