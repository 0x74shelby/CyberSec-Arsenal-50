# 02 · Basic Keylogger (Educational)

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Malware & Threats  |  **Stack:** Python 3, Tkinter

> Capture keystrokes locally for learning (ethical use only)

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It shows how keyloggers capture typing. For safety it records only keys typed into its own visible window, after asking for consent, so you can study keyloggers and how to defend against them.

## Key concepts

- **Event hooks**: a callback fires for every key event
- **Key events**: keysym and char for each press
- **Reconstruction**: rebuild typed text, handling Backspace and Enter
- **Ethics & consent**: visible, opt-in and window-only

## How it works

1. **Consent**: Ask permission before anything is recorded
2. **Hook**: Bind <Key> on the text box (this window only)
3. **Capture**: Store timestamp, keysym and char in a buffer
4. **Display**: Show the raw events a keylogger would see
5. **Save**: Write the log and reconstructed text to a local file

## Files

| File | Purpose |
|---|---|
| `keylogger_demo.py` | Tkinter GUI: consent dialog, key hook, log viewer, defence tips |

## How to run

```bash
cd 02_Basic_Keylogger_Educational
pip install -r requirements.txt   # if not already installed
python3 keylogger_demo.py
```

## Security lessons / defences

- Keep EDR / antivirus up to date
- Audit startup items & processes
- Use password-manager autofill
- MFA makes stolen passwords useless

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
