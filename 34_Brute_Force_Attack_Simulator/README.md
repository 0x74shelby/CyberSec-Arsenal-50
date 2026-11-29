# 34 · Brute Force Attack Simulator

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Authentication  |  **Stack:** Python 3 (pure simulation, no network)

> Simulate login attack attempts

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It compares login defences scientifically. A simulated attacker runs the same dictionary against no defence, lockout, rate limiting, CAPTCHA, IP blocking (with and without IP rotation) and MFA.

## Key concepts

- **Online attack**: each guess is a login request
- **Lockout & back-off**: make every guess slow
- **IP blocking**: beaten by botnets that rotate IPs
- **MFA**: a correct password is still not enough

## How it works

1. **Server model**: LoginServer with the selected defence
2. **Attacker**: Iterate the wordlist, waiting out lockouts
3. **Clock**: Simulated time adds delays and lockouts
4. **Outcome**: CRACKED, BLOCKED or gave up
5. **Compare**: Table of attempts and time per defence

## Files

| File | Purpose |
|---|---|
| `bruteforce_sim.py` | LoginServer, attack() |

## How to run

```bash
cd 34_Brute_Force_Attack_Simulator
pip install -r requirements.txt   # if not already installed
python3 bruteforce_sim.py
python3 bruteforce_sim.py --password dragon --wordlist ../14_*/wordlist.txt
```

## Security lessons / defences

- Layer the defences: rate limit + lockout + MFA
- Monitor failed logins
- Credential-stuffing protection

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
