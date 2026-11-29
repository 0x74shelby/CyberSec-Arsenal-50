# 01 · Password Strength Checker

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Authentication  |  **Stack:** Python 3 standard library (re, math, getpass)

> Analyze password strength using rules and entropy logic

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Users pick weak passwords that attackers crack in seconds. This tool scores a password from 0 to 100 and explains exactly why it is weak or strong.

## Key concepts

- **Entropy**: bits = length × log2(character-set size)
- **Rule checks**: length, upper, lower, digit, symbol
- **Pattern penalties**: common words, repeats, keyboard runs, years
- **Crack-time estimate**: 2^bits ÷ 2 ÷ 10 billion guesses/s

## How it works

1. **Input**: Read the password from a hidden getpass prompt
2. **Rule checks**: Test length and the four character classes
3. **Pattern scan**: Penalise common passwords, repeats, keyboard sequences
4. **Entropy**: Compute bits of entropy and estimated crack time
5. **Report**: Show the score bar, label and suggestions

## Files

| File | Purpose |
|---|---|
| `password_checker.py` | All logic: analyze(), entropy_bits(), crack_time() |

## How to run

```bash
cd 01_Password_Strength_Checker
pip install -r requirements.txt   # if not already installed
python3 password_checker.py
python3 password_checker.py 'Tr0ub4dor&3xyz!'
```

## Security lessons / defences

- Use passphrases of 4+ random words
- Block known-breached passwords
- Use a password manager
- Enable MFA everywhere

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
