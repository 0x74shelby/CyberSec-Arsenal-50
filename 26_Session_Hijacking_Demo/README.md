# 26 · Session Hijacking Demo

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3, Flask, requests

> Demonstrate session vulnerabilities

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

After login, a session cookie is your identity. The insecure app uses guessable IDs, cookies readable by scripts and session fixation; the attacker script hijacks a victim. The secure app blocks every step.

## Key concepts

- **Session ID**: the server-side key to a logged-in user
- **Predictable IDs**: sequential numbers can be guessed
- **Session fixation**: the ID is not renewed at login
- **Cookie flags**: HttpOnly, Secure, SameSite

## How it works

1. **Victim login**: The insecure app issues SID=1001
2. **Attacker**: Tries SID 1000-1010 and takes over the session
3. **Secure login**: A random 32-byte ID from the secrets module; the old session is destroyed
4. **Binding**: Session tied to the User-Agent with an idle timeout
5. **Result**: A stolen cookie from another browser is rejected

## Files

| File | Purpose |
|---|---|
| `app.py` | Insecure + secure Flask apps |
| `attacker.py` | Automated hijack simulation |

## How to run

```bash
cd 26_Session_Hijacking_Demo
pip install -r requirements.txt   # if not already installed
python3 app.py   →  http://127.0.0.1:5026
python3 attacker.py
```

## Security lessons / defences

- Random 128-bit+ IDs
- Regenerate at login
- HttpOnly, Secure and SameSite flags
- Short timeouts + HTTPS

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
