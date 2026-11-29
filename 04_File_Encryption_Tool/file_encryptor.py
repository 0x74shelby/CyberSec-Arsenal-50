#!/usr/bin/env python3
import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"AES1"


def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def encrypt_file(src: str, dst: str, password: str):
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt)
    with open(src, "rb") as f: data = f.read()
    ct = AESGCM(key).encrypt(nonce, data, MAGIC)
    with open(dst, "wb") as f: f.write(MAGIC + salt + nonce + ct)
    print(f"[+] Encrypted {src} -> {dst} ({len(data)} bytes)")


def decrypt_file(src: str, dst: str, password: str):
    with open(src, "rb") as f: blob = f.read()
    if blob[:4] != MAGIC: sys.exit("[-] Not a file produced by this tool")
    salt, nonce, ct = blob[4:20], blob[20:32], blob[32:]
    try:
        data = AESGCM(derive_key(password, salt)).decrypt(nonce, ct, MAGIC)
    except InvalidTag:
        sys.exit("[-] Wrong password or the file was tampered with (GCM tag check failed)")
    with open(dst, "wb") as f: f.write(data)
    print(f"[+] Decrypted {src} -> {dst}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="AES-256-GCM file encryption")
    ap.add_argument("mode", choices=["encrypt", "decrypt"])
    ap.add_argument("input"); ap.add_argument("-o", "--output")
    ap.add_argument("-p", "--password", help="(demo only - prefer the hidden prompt)")
    a = ap.parse_args()
    pw = a.password or getpass.getpass("Password: ")
    if a.mode == "encrypt":
        if not a.password and pw != getpass.getpass("Confirm: "): sys.exit("Passwords differ")
        encrypt_file(a.input, a.output or a.input + ".enc", pw)
    else:
        out = a.output or (a.input[:-4] if a.input.endswith(".enc") else a.input + ".dec")
        decrypt_file(a.input, out, pw)
