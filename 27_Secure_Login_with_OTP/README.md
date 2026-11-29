# 27 · Secure Login with OTP

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Authentication  |  **Stack:** Python 3, pyotp, qrcode, bcrypt

> Add OTP-based authentication

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

A password alone is not enough. This login adds a second factor: a TOTP code from an authenticator app (enrolled by QR code), or a simulated SMS or email code that expires after 120 s.

## Key concepts

- **TOTP (RFC 6238)**: HMAC(secret, time ÷ 30 s) → 6 digits
- **QR enrolment**: otpauth:// URI scanned by the app
- **Sent OTP**: secrets.randbelow; only its hash is stored
- **Limits**: 120 s expiry, 3 attempts, single use

## How it works

1. **Register**: bcrypt the password and create a TOTP secret
2. **Enrol**: Print the QR code in the terminal
3. **Login step 1**: Verify the password
4. **Login step 2**: Check the TOTP (±1 window) or the sent code
5. **Grant**: Only both factors give access

## Files

| File | Purpose |
|---|---|
| `otp_login.py` | register(), login(), send_otp(), verify_sent() |

## How to run

```bash
cd 27_Secure_Login_with_OTP
pip install -r requirements.txt   # if not already installed
python3 otp_login.py
```

## Security lessons / defences

- Prefer app TOTP over SMS
- Rate-limit OTP attempts
- Protect the TOTP secrets

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
