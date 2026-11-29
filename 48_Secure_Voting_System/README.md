# 48 · Secure Voting System

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Authentication  |  **Stack:** Python 3, sqlite3, bcrypt, cryptography (Ed25519)

> Ensure integrity and authentication

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Elections need authentication, one vote per person, secrecy and tamper evidence all at once. Ballots form a signed SHA-256 hash chain, and any change to the database is detected before results are published.

## Key concepts

- **Two-factor voter auth**: password (bcrypt) + one-time PIN
- **Ballot secrecy**: votes are stored with no voter ID
- **Hash chain**: each ballot includes the previous hash
- **Ed25519 signature**: the authority signs the chain head

## How it works

1. **Setup**: Register voters; create the authority key and signed genesis
2. **Authenticate**: Password + PIN, has_voted check
3. **Cast**: Atomic transaction: append the block, mark voted, re-sign the head
4. **Receipt**: Random code lets the voter verify inclusion
5. **Verify / tally**: Recompute the chain, check the signature and counts, then publish

## Files

| File | Purpose |
|---|---|
| `voting_system.py` | setup, cast, verify, tally, tamper |

## How to run

```bash
cd 48_Secure_Voting_System
pip install -r requirements.txt   # if not already installed
python3 voting_system.py setup
python3 voting_system.py vote
python3 voting_system.py tamper && python3 voting_system.py verify
```

## Security lessons / defences

- Independent auditors
- Paper trail / end-to-end verifiable schemes
- Protect the authority key (HSM)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
