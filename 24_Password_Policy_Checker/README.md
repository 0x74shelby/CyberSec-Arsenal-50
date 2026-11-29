# 24 · Password Policy Checker

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Authentication  |  **Stack:** Python 3 hashlib (PBKDF2), json

> Enforce password security rules

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Organisations need passwords that follow a written policy. This checker enforces a configurable policy covering length, character classes, banned words, no username, password history and maximum age, and it can audit many accounts.

## Key concepts

- **Policy as config**: rules live in policy.json
- **Password history**: last 5 passwords stored as PBKDF2 hashes
- **Password age**: expires after 90 days
- **Audit mode**: report the compliance of every user

## How it works

1. **Load policy**: Read the JSON policy
2. **Check rules**: Length, classes, banned words, username, repeats
3. **History**: Hash with each stored salt and compare
4. **Accept / reject**: List every violation
5. **Audit**: Mark each account COMPLIANT or VIOLATION

## Files

| File | Purpose |
|---|---|
| `policy_checker.py` | check(), change_password(), audit() |
| `policy.json` | Editable policy |
| `users_audit.json` | Demo accounts |

## How to run

```bash
cd 24_Password_Policy_Checker
pip install -r requirements.txt   # if not already installed
python3 policy_checker.py --audit users_audit.json
python3 policy_checker.py --user alice
```

## Security lessons / defences

- Follow NIST 800-63B: favour length over complexity
- Block breached passwords
- Add MFA

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
