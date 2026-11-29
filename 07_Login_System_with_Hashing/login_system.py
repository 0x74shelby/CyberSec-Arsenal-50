#!/usr/bin/env python3
import getpass
import hashlib
import sqlite3
import time

import bcrypt

DB = "users.db"
MAX_FAILS, LOCK_SECONDS = 5, 60


def db():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash BLOB,
                   fails INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)""")
    return con


def register(username: str, password: str) -> bool:
    if len(password) < 8:
        print("[-] Password must be at least 8 characters"); return False
    h = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    try:
        with db() as con: con.execute("INSERT INTO users(username, pw_hash) VALUES(?,?)", (username, h))
    except sqlite3.IntegrityError:
        print("[-] Username already exists"); return False
    print(f"[+] Registered. Stored bcrypt hash: {h.decode()}")
    print(f"    (Insecure MD5 would have been: {hashlib.md5(password.encode()).hexdigest()} - same for everyone with this password!)")
    return True


def login(username: str, password: str) -> bool:
    con = db()
    row = con.execute("SELECT pw_hash, fails, locked_until FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        bcrypt.checkpw(b"dummy", bcrypt.hashpw(b"x", bcrypt.gensalt()))
        print("[-] Invalid username or password"); return False
    pw_hash, fails, locked = row
    if locked > time.time():
        print(f"[-] Account locked. Try again in {int(locked - time.time())}s"); return False
    if bcrypt.checkpw(password.encode(), pw_hash):
        with con: con.execute("UPDATE users SET fails=0 WHERE username=?", (username,))
        print(f"[+] Welcome, {username}!"); return True
    fails += 1
    lock = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0
    with con: con.execute("UPDATE users SET fails=?, locked_until=? WHERE username=?",
                          (0 if lock else fails, lock, username))
    print("[-] Invalid username or password" + (" - account locked" if lock else f" ({MAX_FAILS - fails} tries left)"))
    return False


if __name__ == "__main__":
    while True:
        c = input("\n1) Register  2) Login  3) Show stored hashes  4) Quit\n> ").strip()
        if c == "1": register(input("Username: "), getpass.getpass("Password: "))
        elif c == "2": login(input("Username: "), getpass.getpass("Password: "))
        elif c == "3":
            for u, h in db().execute("SELECT username, pw_hash FROM users"): print(f"  {u:<12} {h.decode()}")
        elif c == "4": break
