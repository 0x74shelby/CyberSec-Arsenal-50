#!/usr/bin/env python3
import base64
import getpass
import json
import os
import secrets
import string
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault.pmv")
AUTOLOCK_MS, CLIP_MS = 120_000, 20_000


def kdf(pw, salt): return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(pw.encode())


class Vault:
    def __init__(self, master):
        if os.path.exists(VAULT):
            blob = json.load(open(VAULT))
            self.salt = base64.b64decode(blob["salt"]); key = kdf(master, self.salt)
            try:
                raw = base64.b64decode(blob["data"])
                self.entries = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], b"pmv1"))
            except InvalidTag:
                raise ValueError("Wrong master password or vault tampered")
        else:
            self.salt = os.urandom(16); key = kdf(master, self.salt); self.entries = {}
        self.key = key; self.save()

    def save(self):
        nonce = os.urandom(12)
        ct = AESGCM(self.key).encrypt(nonce, json.dumps(self.entries).encode(), b"pmv1")
        tmp = VAULT + ".tmp"
        json.dump({"v": 1, "salt": base64.b64encode(self.salt).decode(), "data": base64.b64encode(nonce + ct).decode()}, open(tmp, "w"))
        os.replace(tmp, VAULT); os.chmod(VAULT, 0o600)

    def put(self, site, user, pw, note=""): self.entries[site] = {"user": user, "pw": pw, "note": note}; self.save()
    def delete(self, site): self.entries.pop(site, None); self.save()


def generate(n=20, symbols=True):
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{}" if symbols else "")
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(n))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def strength(pw):
    import math
    pool = sum(n for cond, n in [(any(c.islower() for c in pw), 26), (any(c.isupper() for c in pw), 26),
                                 (any(c.isdigit() for c in pw), 10), (any(not c.isalnum() for c in pw), 32)] if cond)
    bits = len(pw) * math.log2(pool) if pool else 0
    return bits, "weak" if bits < 50 else "ok" if bits < 80 else "strong"


def cli(v):
    while (c := input("\n[l]ist [g]et [a]dd [d]elete [p]assword-gen [q]uit > ").lower()) != "q":
        if c == "l": [print(" ", s, "-", e["user"]) for s, e in sorted(v.entries.items())]
        elif c == "g":
            e = v.entries.get(input("site: ")); print(e if e else "not found")
        elif c == "a":
            s, u = input("site: "), input("username: ")
            pw = getpass.getpass("password (blank = generate): ") or generate()
            v.put(s, u, pw); print(f"saved ({strength(pw)[1]}, {strength(pw)[0]:.0f} bits)")
        elif c == "d": v.delete(input("site: "))
        elif c == "p": print(generate(int(input("length [20]: ") or 20)))


def gui():
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk
    root = tk.Tk(); root.withdraw()
    master = simpledialog.askstring("Unlock", "Master password:", show="*")
    if not master: return
    try: v = Vault(master)
    except ValueError as e: return messagebox.showerror("Error", str(e))
    root.deiconify(); root.title("Password Manager (AES-256-GCM)"); root.geometry("700x420")
    tree = ttk.Treeview(root, columns=("user", "strength"), show="tree headings")
    tree.heading("#0", text="Site"); tree.heading("user", text="Username"); tree.heading("strength", text="Strength")
    tree.pack(fill="both", expand=True, padx=8, pady=8)
    timer = {"id": None}
    def lock():
        messagebox.showinfo("Locked", "Auto-locked after inactivity"); root.destroy()
    def activity(_=None):
        if timer["id"]: root.after_cancel(timer["id"])
        timer["id"] = root.after(AUTOLOCK_MS, lock)
    def refresh():
        tree.delete(*tree.get_children())
        for s, e in sorted(v.entries.items()): tree.insert("", "end", iid=s, text=s, values=(e["user"], strength(e["pw"])[1]))
    def add():
        s = simpledialog.askstring("Site", "Site/app:"); u = simpledialog.askstring("User", "Username:")
        if not s or not u: return
        pw = simpledialog.askstring("Password", "Password (blank = generate strong one):", show="*") or generate()
        v.put(s, u, pw); refresh()
    def copy():
        sel = tree.selection()
        if not sel: return
        root.clipboard_clear(); root.clipboard_append(v.entries[sel[0]]["pw"])
        root.after(CLIP_MS, root.clipboard_clear)
        messagebox.showinfo("Copied", "Password copied - clipboard clears in 20 s")
    def delete():
        for s in tree.selection(): v.delete(s)
        refresh()
    bar = tk.Frame(root); bar.pack(pady=4)
    for text, cmd in [("Add", add), ("Copy password", copy), ("Delete", delete),
                      ("Generate", lambda: messagebox.showinfo("Generated", generate()))]:
        tk.Button(bar, text=text, command=cmd, width=14).pack(side="left", padx=4)
    root.bind_all("<Any-KeyPress>", activity); root.bind_all("<Motion>", activity)
    refresh(); activity(); root.mainloop()


if __name__ == "__main__":
    if "--cli" in sys.argv:
        try: cli(Vault(getpass.getpass("Master password: ")))
        except ValueError as e: sys.exit(f"[-] {e}")
    else:
        gui()
