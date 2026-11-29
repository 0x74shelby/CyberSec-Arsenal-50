# 11 · Secure File Upload System

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Web Security  |  **Stack:** Python 3, Flask, Werkzeug

> Prevent malicious file uploads in web apps

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

Upload forms are a common way to plant web shells. This Flask app accepts only safe files and stores them so they can never be executed.

## Key concepts

- **Allow-list**: only png, jpg, gif, pdf, txt
- **Magic bytes**: the content must match the extension
- **Random names**: the user never chooses the file path
- **Safe serving**: outside the web root, as an attachment, nosniff

## How it works

1. **Receive**: Flask rejects anything over 2 MB (HTTP 413)
2. **Sanitise**: secure_filename() and no double extensions
3. **Validate**: Extension allow-list plus magic-byte check
4. **Inspect**: Block embedded <?php, <script and MZ
5. **Store**: Random hex name, chmod 640, record the SHA-256

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask app: validate(), upload(), download() |

## How to run

```bash
cd 11_Secure_File_Upload_System
pip install -r requirements.txt   # if not already installed
python3 app.py   →  http://127.0.0.1:5011
```

## Security lessons / defences

- Never trust the filename or Content-Type
- Store outside the web root
- AV-scan uploads
- Set Content-Disposition: attachment

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
