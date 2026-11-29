#!/usr/bin/env python3
import base64
import getpass
import json
import os
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "notes.vault")
b64e = lambda b: base64.b64encode(b).decode()
b64d = base64.b64decode


class Vault:
    def __init__(self, password: str, path=VAULT):
        self.path = path
        if os.path.exists(path):
            self.data = json.load(open(path))
        else:
            self.data = {"salt": b64e(os.urandom(16)), "check": None, "notes": []}
        self.key = Scrypt(salt=b64d(self.data["salt"]), length=32, n=2**15, r=8, p=1).derive(password.encode())
        self.aes = AESGCM(self.key)
        if self.data["check"] is None:
            self.data["check"] = self._enc("vault-ok"); self.save()
        elif self._dec(self.data["check"]) != "vault-ok":
            raise ValueError("wrong master password")

    def _enc(self, text):
        n = os.urandom(12); return b64e(n + self.aes.encrypt(n, text.encode(), None))

    def _dec(self, blob):
        raw = b64d(blob)
        try:
            return self.aes.decrypt(raw[:12], raw[12:], None).decode()
        except InvalidTag:
            return None

    def save(self):
        tmp = self.path + ".tmp"; json.dump(self.data, open(tmp, "w"), indent=1); os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def add(self, title, body):
        self.data["notes"].append({"t": self._enc(title), "b": self._enc(body), "ts": int(time.time())}); self.save()

    def list(self): return [(i, self._dec(n["t"]), n["ts"]) for i, n in enumerate(self.data["notes"])]
    def read(self, i): return self._dec(self.data["notes"][i]["b"])
    def delete(self, i): self.data["notes"].pop(i); self.save()


def cli(v):
    while True:
        c = input("\n[l]ist [r]ead [a]dd [d]elete [q]uit > ").strip().lower()
        if c == "l":
            for i, t, ts in v.list(): print(f"  {i}: {t}  ({time.ctime(ts)})")
        elif c == "r": print(v.read(int(input("id: "))))
        elif c == "a": v.add(input("title: "), input("note: "))
        elif c == "d": v.delete(int(input("id: ")))
        elif c == "q": break


def gui(v):
    import tkinter as tk
    from tkinter import simpledialog
    root = tk.Tk(); root.title("Secure Notes (AES-256-GCM)"); root.geometry("640x400")
    lb = tk.Listbox(root, width=28); lb.pack(side="left", fill="y")
    txt = tk.Text(root, wrap="word"); txt.pack(side="right", fill="both", expand=True)
    def refresh():
        lb.delete(0, "end")
        for i, t, _ in v.list(): lb.insert("end", t)
    def show(_=None):
        if lb.curselection(): txt.delete("1.0", "end"); txt.insert("1.0", v.read(lb.curselection()[0]))
    def add():
        t = simpledialog.askstring("Title", "Note title:")
        if t: v.add(t, txt.get("1.0", "end").strip()); refresh()
    def delete():
        if lb.curselection(): v.delete(lb.curselection()[0]); refresh(); txt.delete("1.0", "end")
    lb.bind("<<ListboxSelect>>", show)
    m = tk.Menu(root, tearoff=0); m.add_command(label="Save text as new note", command=add)
    m.add_command(label="Delete selected", command=delete); root.config(menu=m)
    refresh(); root.mainloop()


if __name__ == "__main__":
    try:
        vault = Vault(getpass.getpass("Master password: "))
    except ValueError as e:
        sys.exit(f"[-] {e}")
    cli(vault) if "--cli" in sys.argv else gui(vault)
