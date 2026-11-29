# 14 · Password Cracker (Dictionary Attack)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Authentication  |  **Stack:** Python 3 hashlib, itertools

> Simulate brute-force/dictionary attack

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It shows how attackers crack leaked password hashes offline. Weak passwords, and their common variations, fall in milliseconds. A strong random password survives.

## Key concepts

- **Offline attack**: hash every guess and compare
- **Wordlists**: leaked real-world passwords
- **Mangling rules**: Capitalise, l33t-speak, add 123 or ! suffixes
- **Hash speed**: fast MD5 makes cracking easy

## How it works

1. **Target**: Take a hash; detect the algorithm from its length
2. **Wordlist**: Stream candidate words
3. **Mutate**: Generate variations of each word (--rules)
4. **Hash & compare**: hashlib.new(algo, guess) == target
5. **Report**: Show the password, number of guesses and speed

## Files

| File | Purpose |
|---|---|
| `dictionary_attack.py` | mutations(), crack() |
| `wordlist.txt` | Small demo wordlist |

## How to run

```bash
cd 14_Password_Cracker_Dictionary_Attack
pip install -r requirements.txt   # if not already installed
python3 dictionary_attack.py --demo
python3 dictionary_attack.py <hash> -w wordlist.txt --rules
```

## Security lessons / defences

- Long random passwords
- Slow salted hashes (bcrypt)
- Breached-password blocklists
- Only crack hashes you own

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
