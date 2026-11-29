#!/usr/bin/env python3
import argparse
import math
import os
import sys
from collections import Counter

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX = os.path.join(HERE, "sandbox_victim")
MARKER = os.path.join(SANDBOX, ".SIMULATION_SANDBOX")
KEYDIR = os.path.join(HERE, "keys")
EXT, CANARY = ".simlocked", "~canary_do_not_touch.docx"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def guard():
    real = os.path.realpath(SANDBOX)
    if not os.path.isfile(MARKER) or not real.startswith(os.path.realpath(HERE) + os.sep):
        sys.exit("[SAFETY] sandbox marker missing - run 'setup' first. Refusing to touch any other files.")
    files = [os.path.join(SANDBOX, f) for f in os.listdir(SANDBOX) if f != os.path.basename(MARKER)]
    if len(files) > 50: sys.exit("[SAFETY] too many files in sandbox")
    return files


def entropy(b):
    if not b: return 0
    c = Counter(b); return -sum(v / len(b) * math.log2(v / len(b)) for v in c.values())


def setup():
    os.makedirs(SANDBOX, exist_ok=True); os.makedirs(KEYDIR, exist_ok=True)
    open(MARKER, "w").write("This folder is a ransomware simulation sandbox.\n")
    samples = {"exam_marks.csv": "roll,name,marks\n1,Asha,88\n2,Ravi,91\n", "project_report.txt": "BCA final year project report...\n" * 40,
               "family_photo.jpg": "FAKE-JPEG-DATA " * 200, "budget.xlsx": "FAKE-SPREADSHEET " * 100, CANARY: "canary file - never opened by users"}
    for n, c in samples.items(): open(os.path.join(SANDBOX, n), "w").write(c)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    open(os.path.join(KEYDIR, "attacker_private.pem"), "wb").write(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(os.path.join(KEYDIR, "attacker_public.pem"), "wb").write(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"[+] sandbox ready: {SANDBOX} ({len(samples)} dummy files incl. canary)")


def encrypt():
    files = [f for f in guard() if not f.endswith(EXT) and not f.endswith("README_RESTORE.txt")]
    pub = serialization.load_pem_public_key(open(os.path.join(KEYDIR, "attacker_public.pem"), "rb").read())
    for i, path in enumerate(files, 1):
        if os.path.getsize(path) > 1_000_000: continue
        data = open(path, "rb").read()
        file_key, nonce = AESGCM.generate_key(256), os.urandom(12)
        ct = AESGCM(file_key).encrypt(nonce, data, None)
        wrapped = pub.encrypt(file_key, OAEP)
        open(path + EXT, "wb").write(len(wrapped).to_bytes(2, "big") + wrapped + nonce + ct)
        os.remove(path)
        print(f"  [sim-attack] {os.path.basename(path):<30} -> {os.path.basename(path)}{EXT}  entropy {entropy(data):.2f} -> {entropy(ct):.2f}")
        if os.path.basename(path) == CANARY:
            print("  [DEFENDER ALERT] canary file modified! An EDR would now kill the process and isolate the host.")
    open(os.path.join(SANDBOX, "README_RESTORE.txt"), "w").write(
        "*** SIMULATION ***\nYour (dummy) files were encrypted with AES-256 + RSA-2048.\n"
        "In a real attack criminals demand payment here. Correct response: isolate, report, restore from\n"
        "offline backups - do not pay. Run 'python3 ransomware_sim.py decrypt' to restore this demo.\n")
    print(f"[+] simulation complete: {len(files)} files encrypted, note dropped")


def decrypt():
    priv = serialization.load_pem_private_key(open(os.path.join(KEYDIR, "attacker_private.pem"), "rb").read(), None)
    for path in [f for f in guard() if f.endswith(EXT)]:
        blob = open(path, "rb").read(); n = int.from_bytes(blob[:2], "big")
        key = priv.decrypt(blob[2:2 + n], OAEP); nonce, ct = blob[2 + n:14 + n], blob[14 + n:]
        open(path[: -len(EXT)], "wb").write(AESGCM(key).decrypt(nonce, ct, None)); os.remove(path)
        print(f"  [restore] {os.path.basename(path)[: -len(EXT)]}")
    note = os.path.join(SANDBOX, "README_RESTORE.txt")
    if os.path.exists(note): os.remove(note)
    print("[+] all files restored")


def detect():
    for path in guard():
        b = open(path, "rb").read(); e = entropy(b)
        flag = "ENCRYPTED?" if e > 7.5 or path.endswith(EXT) else "ok"
        print(f"  {os.path.basename(path):<40} entropy {e:4.2f}  {flag}")
    print("  canary intact" if os.path.exists(os.path.join(SANDBOX, CANARY)) else "  [ALERT] canary missing/encrypted -> ransomware activity")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Safe ransomware simulation"); ap.add_argument("cmd", choices=["setup", "encrypt", "decrypt", "detect"])
    {"setup": setup, "encrypt": encrypt, "decrypt": decrypt, "detect": detect}[ap.parse_args().cmd]()
