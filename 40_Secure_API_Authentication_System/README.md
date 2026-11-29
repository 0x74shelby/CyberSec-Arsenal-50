# 40 · Secure API Authentication System

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Medium  |  **Area:** Authentication  |  **Stack:** Python 3, Flask, PyJWT, bcrypt

> JWT/OAuth-based API security

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

APIs need stateless, scoped authentication. This server issues short-lived JWT access tokens and rotating refresh tokens, supports the OAuth2 client-credentials flow, and enforces scopes and roles. It resists token tampering and alg=none attacks.

## Key concepts

- **JWT**: header.payload.signature (HS256)
- **Claims**: exp, iat, iss, aud, jti, scope, role
- **Refresh rotation**: a reused refresh token is detected
- **OAuth2**: client-credentials grant for services

## How it works

1. **Login**: bcrypt check, then a 15-minute access token + 7-day refresh token
2. **Call API**: Authorization: Bearer <token>
3. **Validate**: Pinned algorithm, signature, expiry, issuer, audience, revocation
4. **Authorise**: Check the scope and role decorators
5. **Revoke / refresh**: jti deny-list; rotate refresh tokens

## Files

| File | Purpose |
|---|---|
| `api_server.py` | Flask API + JWT logic |
| `api_client_demo.py` | 13 attack and usage scenarios |

## How to run

```bash
cd 40_Secure_API_Authentication_System
pip install -r requirements.txt   # if not already installed
python3 api_client_demo.py
python3 api_server.py   →  http://127.0.0.1:5040
```

## Security lessons / defences

- Short token lifetime
- Never accept alg=none
- Store tokens safely (HttpOnly)
- HTTPS only

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
