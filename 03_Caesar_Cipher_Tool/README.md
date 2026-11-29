# 03 · Caesar Cipher Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Cryptography  |  **Stack:** Python 3 standard library

> Encrypt/decrypt text using basic cryptography

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It introduces encryption with the oldest cipher there is, then breaks it by brute force and frequency analysis to show why modern ciphers need huge key spaces.

## Key concepts

- **Substitution**: each letter shifts by k positions
- **Modular arithmetic**: C = (P + k) mod 26
- **Brute force**: only 26 keys, so try them all
- **Frequency analysis**: 'e' is the most common English letter

## How it works

1. **Choose mode**: encrypt, decrypt or crack
2. **Shift**: Shift letters by the key, keeping case
3. **Brute force**: Decrypt with all 26 keys
4. **Score**: Rank candidates by English-letter frequency
5. **Output**: Show the best key and plaintext

## Files

| File | Purpose |
|---|---|
| `caesar.py` | encrypt(), decrypt(), brute_force(), frequency_crack() |

## How to run

```bash
cd 03_Caesar_Cipher_Tool
pip install -r requirements.txt   # if not already installed
python3 caesar.py encrypt 'attack at dawn' -k 3
python3 caesar.py crack 'dwwdfn dw gdzq'
```

## Security lessons / defences

- Small key spaces are always breakable
- Use AES-256 instead (see project 04)
- Never invent your own crypto

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
