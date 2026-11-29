#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import time

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
DB, KEY = os.path.join(HERE, "election.db"), os.path.join(HERE, "authority_key.pem")
CANDIDATES = ["Candidate A", "Candidate B", "Candidate C", "NOTA"]


def conn():
    c = sqlite3.connect(DB, isolation_level=None)
    c.executescript("""CREATE TABLE IF NOT EXISTS voters(id TEXT PRIMARY KEY, pw BLOB, pin_hash TEXT, has_voted INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS ballots(seq INTEGER PRIMARY KEY, choice TEXT, receipt TEXT, ts INTEGER, prev TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY CHECK(id=1), hash TEXT, sig TEXT);""")
    return c


def block_hash(seq, choice, receipt, ts, prev):
    return hashlib.sha256(json.dumps([seq, choice, receipt, ts, prev]).encode()).hexdigest()


def authority():
    if not os.path.exists(KEY):
        k = Ed25519PrivateKey.generate()
        open(KEY, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return serialization.load_pem_private_key(open(KEY, "rb").read(), None)


def setup():
    for p in (DB, KEY):
        if os.path.exists(p): os.remove(p)
    c = conn(); authority()
    print("Demo voters (id / password / one-time PIN):")
    for i in range(1, 6):
        vid, pw, pin = f"V{i:03d}", f"voter{i}pass", f"{secrets.randbelow(10**6):06d}"
        c.execute("INSERT INTO voters VALUES(?,?,?,0)", (vid, bcrypt.hashpw(pw.encode(), bcrypt.gensalt()), hashlib.sha256(pin.encode()).hexdigest()))
        print(f"  {vid} / {pw} / {pin}")
    genesis = "0" * 64
    c.execute("INSERT INTO head VALUES(1,?,?)", (genesis, authority().sign(genesis.encode()).hex()))


def cast(vid, pw, pin, choice):
    c = conn()
    row = c.execute("SELECT pw, pin_hash, has_voted FROM voters WHERE id=?", (vid,)).fetchone()
    if not row or not bcrypt.checkpw(pw.encode(), row[0]) or hashlib.sha256(pin.encode()).hexdigest() != row[1]:
        return None, "authentication failed"
    if row[2]: return None, "this voter has already voted"
    receipt = secrets.token_hex(6)
    c.execute("BEGIN IMMEDIATE")
    try:
        if c.execute("SELECT has_voted FROM voters WHERE id=?", (vid,)).fetchone()[0]: raise ValueError("already voted")
        prev = c.execute("SELECT hash FROM head").fetchone()[0]
        seq = (c.execute("SELECT MAX(seq) FROM ballots").fetchone()[0] or 0) + 1
        ts = int(time.time()) // 3600 * 3600
        h = block_hash(seq, choice, receipt, ts, prev)
        c.execute("INSERT INTO ballots VALUES(?,?,?,?,?,?)", (seq, choice, receipt, ts, prev, h))
        c.execute("UPDATE voters SET has_voted=1 WHERE id=?", (vid,))
        c.execute("UPDATE head SET hash=?, sig=? WHERE id=1", (h, authority().sign(h.encode()).hex()))
        c.execute("COMMIT")
    except Exception as e:
        c.execute("ROLLBACK"); return None, str(e)
    return receipt, "vote recorded"


def verify(receipt=None):
    c = conn(); prev = "0" * 64; ok = True
    for seq, choice, rc, ts, p, h in c.execute("SELECT * FROM ballots ORDER BY seq"):
        if p != prev or block_hash(seq, choice, rc, ts, p) != h:
            print(f"[TAMPERED] ballot #{seq} hash chain broken"); ok = False
        prev = h
    head, sig = c.execute("SELECT hash, sig FROM head").fetchone()
    try: authority().public_key().verify(bytes.fromhex(sig), head.encode())
    except Exception: print("[TAMPERED] chain head signature invalid"); ok = False
    if head != prev: print("[TAMPERED] ballots deleted/added after signing (head mismatch)"); ok = False
    n = c.execute("SELECT COUNT(*) FROM ballots").fetchone()[0]; voted = c.execute("SELECT COUNT(*) FROM voters WHERE has_voted=1").fetchone()[0]
    if n != voted: print(f"[TAMPERED] {n} ballots but {voted} voters marked as voted"); ok = False
    print(f"Integrity: {'VALID' if ok else 'BROKEN'} ({n} ballots)")
    if receipt:
        r = c.execute("SELECT seq, choice FROM ballots WHERE receipt=?", (receipt,)).fetchone()
        print(f"Receipt {receipt}: " + (f"found as ballot #{r[0]} ({r[1]})" if r else "NOT FOUND"))
    return ok


def tally():
    if not verify(): print("Refusing to publish results of a tampered election"); return
    for cand, n in conn().execute("SELECT choice, COUNT(*) FROM ballots GROUP BY choice ORDER BY 2 DESC"):
        print(f"  {cand:<12} {'#' * n} {n}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["setup", "vote", "verify", "tally", "tamper"]); ap.add_argument("--receipt")
    a = ap.parse_args()
    if a.cmd == "setup": setup()
    elif a.cmd == "vote":
        vid = input("Voter ID: "); pw = getpass.getpass("Password: "); pin = getpass.getpass("One-time PIN: ")
        for i, cnd in enumerate(CANDIDATES, 1): print(f"  {i}. {cnd}")
        ch = CANDIDATES[int(input("Choice: ")) - 1]
        r, msg = cast(vid, pw, pin, ch); print(f"[{'+' if r else '-'}] {msg}" + (f". Your receipt: {r}" if r else ""))
    elif a.cmd == "verify": verify(a.receipt)
    elif a.cmd == "tally": tally()
    else:
        conn().execute("UPDATE ballots SET choice='Candidate C' WHERE seq=1"); print("[attacker] changed ballot #1 directly in the database")
