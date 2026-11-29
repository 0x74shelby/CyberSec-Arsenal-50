# 07 · Login System with Hashing

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Authentication  |  **Stack:** Python 3, bcrypt, sqlite3

> Store passwords securely using hashing

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Databases leak, so passwords must never be stored in plain text. This login system stores salted bcrypt hashes and locks accounts after repeated failures.

## Key concepts

- **Hashing**: a one-way function: you cannot reverse it
- **Salt**: random per user, defeats rainbow tables
- **bcrypt cost**: deliberately slow, which hurts attackers
- **Lockout**: 5 failures locks the account for 60 s

## How it works

1. **Register**: Check the length, then hash with bcrypt (random salt, cost 12)
2. **Store**: Save the username and hash in SQLite
3. **Login**: bcrypt.checkpw re-hashes the input and compares
4. **Fail count**: Increment failures and lock at 5
5. **Compare**: Show the insecure MD5 hash for contrast

## Files

| File | Purpose |
|---|---|
| `login_system.py` | register(), login(), SQLite users table |

## How to run

```bash
cd 07_Login_System_with_Hashing
pip install -r requirements.txt   # if not already installed
python3 login_system.py
```

## Security lessons / defences

- bcrypt / scrypt / Argon2, never MD5 or SHA1
- Generic error messages
- Rate limiting and lockout
- MFA (projects 27, 39)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
