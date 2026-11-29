# 39 · Multi-Factor Authentication System

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Authentication  |  **Stack:** Python 3, Flask, pyotp, qrcode, bcrypt

> Implement MFA login

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

This is a complete web MFA flow: a password, then a TOTP code from an authenticator app, with single-use backup codes for recovery. It also has replay protection, attempt limits and CSRF tokens.

## Key concepts

- **Factors**: something you know + something you have
- **State machine**: password → mfa → full
- **Replay protection**: each 30-second time step can be used only once
- **Backup codes**: stored as hashes, burned on use

## How it works

1. **Register**: bcrypt password, TOTP secret, 8 hashed backup codes
2. **Enrol**: The QR code appears as an inline PNG image
3. **Factor 1**: Check the password, then set auth=password
4. **Factor 2**: TOTP (with replay check) or a backup code
5. **Session**: Regenerate the session as auth=full

## Files

| File | Purpose |
|---|---|
| `mfa_app.py` | Flask app: register, login, mfa, CSRF |

## How to run

```bash
cd 39_Multi_Factor_Authentication_System
pip install -r requirements.txt   # if not already installed
python3 mfa_app.py   →  http://127.0.0.1:5039
```

## Security lessons / defences

- Phishing-resistant MFA (FIDO2) where possible
- Protect recovery flows
- Alert on MFA fatigue

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
