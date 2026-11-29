#!/usr/bin/env python3
import getpass
import hashlib
import hmac
import json
import os
import secrets
import time

import bcrypt
import pyotp
import qrcode

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "otp_users.json")
OTP_TTL, OTP_TRIES = 120, 3


def load(): return json.load(open(DB)) if os.path.exists(DB) else {}
def save(d): json.dump(d, open(DB, "w"), indent=1)


def register():
    users = load(); u = input("Username: ")
    if u in users: return print("User exists")
    pw = getpass.getpass("Password: ")
    secret = pyotp.random_base32()
    users[u] = {"pw": bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(), "totp": secret, "contact": input("Email/phone (for OTP): ")}
    save(users)
    uri = pyotp.TOTP(secret).provisioning_uri(name=u, issuer_name="BCA-SecureLogin")
    q = qrcode.QRCode(border=1); q.add_data(uri); q.print_ascii(invert=True)
    print(f"Scan the QR with an authenticator app, or enter secret manually: {secret}")


def send_otp(contact):
    code = f"{secrets.randbelow(10**6):06d}"
    with open(os.path.join(HERE, "outbox.txt"), "a") as f: f.write(f"{time.ctime()} to {contact}: your code is {code}\n")
    print(f"[simulated SMS/email to {contact}] Your login code is {code} (valid {OTP_TTL}s)")
    return {"hash": hashlib.sha256(code.encode()).hexdigest(), "exp": time.time() + OTP_TTL, "tries": 0}


def verify_sent(state, code):
    if time.time() > state["exp"]: return "expired"
    state["tries"] += 1
    if state["tries"] > OTP_TRIES: return "too many attempts"
    ok = hmac.compare_digest(state["hash"], hashlib.sha256(code.encode()).hexdigest())
    return "ok" if ok else "wrong"


def login():
    users = load(); u = input("Username: "); pw = getpass.getpass("Password: ")
    rec = users.get(u)
    if not rec or not bcrypt.checkpw(pw.encode(), rec["pw"].encode()): return print("[-] Invalid credentials")
    print("[+] Step 1 OK (password). Step 2:")
    method = input("  1) Authenticator app (TOTP)   2) Send me a code\n  > ")
    if method == "1":
        ok = pyotp.TOTP(rec["totp"]).verify(input("  6-digit code: ").strip(), valid_window=1)
        print("[+] Logged in with 2FA" if ok else "[-] Invalid/expired TOTP code")
    else:
        st = send_otp(rec["contact"])
        while True:
            r = verify_sent(st, input("  Enter code: ").strip())
            if r == "ok": return print("[+] Logged in with 2FA")
            print("[-]", r)
            if r != "wrong": return


if __name__ == "__main__":
    while (c := input("\n1) Register  2) Login  3) Show current TOTP (demo)  4) Quit\n> ")) != "4":
        if c == "1": register()
        elif c == "2": login()
        elif c == "3":
            u = input("Username: "); rec = load().get(u)
            print(pyotp.TOTP(rec["totp"]).now() if rec else "no such user")
