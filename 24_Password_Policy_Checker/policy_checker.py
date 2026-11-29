#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import os
import re
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY = os.path.join(HERE, "password_history.json")


def load_policy(path=os.path.join(HERE, "policy.json")): return json.load(open(path))


def hash_pw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()


def check(pw, user, pol, history=()):
    v = []
    if len(pw) < pol["min_length"]: v.append(f"at least {pol['min_length']} characters")
    if len(pw) > pol["max_length"]: v.append(f"at most {pol['max_length']} characters")
    for cls, rx in {"uppercase": "[A-Z]", "lowercase": "[a-z]", "digit": r"\d", "special": r"[^A-Za-z0-9]"}.items():
        need = pol["require"].get(cls, 0)
        if len(re.findall(rx, pw)) < need: v.append(f"{need} {cls} character(s)")
    if user and pol["disallow_username"] and user.lower() in pw.lower(): v.append("must not contain the username")
    for w in pol["banned_words"]:
        if w in pw.lower(): v.append(f"must not contain banned word '{w}'")
    if re.search(r"(.)\1{%d,}" % (pol["max_repeat"]), pw): v.append(f"no character repeated more than {pol['max_repeat']} times in a row")
    for h in history:
        if hash_pw(pw, h["salt"]) == h["hash"]: v.append(f"must differ from your last {pol['history_count']} passwords"); break
    return v


def change_password(user, pol):
    hist = json.load(open(HISTORY)) if os.path.exists(HISTORY) else {}
    mine = hist.get(user, [])
    print("Policy:", json.dumps(pol, indent=1))
    while True:
        pw = getpass.getpass("New password: ")
        violations = check(pw, user, pol, mine)
        if not violations: break
        print("Rejected - policy requires:"); [print("  -", x) for x in violations]
    salt = os.urandom(16).hex()
    mine = ([{"salt": salt, "hash": hash_pw(pw, salt), "ts": int(time.time())}] + mine)[: pol["history_count"]]
    hist[user] = mine; json.dump(hist, open(HISTORY, "w"), indent=1)
    print(f"[+] Password accepted. Expires in {pol['max_age_days']} days.")


def audit(path, pol):
    for acct in json.load(open(path)):
        v = check(acct["password"], acct["user"], pol)
        age = acct.get("age_days", 0)
        if age > pol["max_age_days"]: v.append(f"password is {age} days old (max {pol['max_age_days']})")
        print(f"{'COMPLIANT ' if not v else 'VIOLATION '} {acct['user']:<10} " + ("; ".join(v)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Password policy enforcement")
    ap.add_argument("--user"); ap.add_argument("--audit"); ap.add_argument("--policy", default=os.path.join(HERE, "policy.json"))
    a = ap.parse_args(); pol = load_policy(a.policy)
    if a.audit: audit(a.audit, pol)
    elif a.user: change_password(a.user, pol)
    else: ap.print_help()
