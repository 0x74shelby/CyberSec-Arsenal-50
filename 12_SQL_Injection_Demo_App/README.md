# 12 · SQL Injection Demo App

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3, Flask, SQLite

> Show vulnerable vs secure queries

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

SQL injection is in the OWASP Top 10. The same login form is shown twice: one version builds SQL from user input, the other uses parameterised queries. The payload admin' -- logs in on the first and fails on the second.

## Key concepts

- **Injection**: user data becomes part of the SQL code
- **Comment trick**: -- removes the password check
- **Tautology**: ' OR '1'='1 is always true
- **Parameterisation**: data is sent separately from the code

## How it works

1. **Request**: The user submits a username and password
2. **Vulnerable**: f-string → SELECT ... WHERE username='admin' --'
3. **Bypass**: The rest of the query is commented out, so login succeeds
4. **Secure**: execute(query, (u, p)) treats input as text
5. **Compare**: The page shows the exact query that ran

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask app with /vulnerable and /secure routes and an in-memory SQLite database |

## How to run

```bash
cd 12_SQL_Injection_Demo_App
pip install -r requirements.txt   # if not already installed
python3 app.py   →  http://127.0.0.1:5012
```

## Security lessons / defences

- Prepared statements / ORM
- Least-privilege DB accounts
- Hide DB errors from users
- WAF as extra layer (project 38)

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
