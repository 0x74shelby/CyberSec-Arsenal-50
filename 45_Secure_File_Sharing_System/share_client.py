#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import sys

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER = os.environ.get("SHARE_SERVER", "http://127.0.0.1:5045")
b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def send(path, expire, downloads):
    key, nonce, token = AESGCM.generate_key(256), os.urandom(12), b64(os.urandom(16))
    header = json.dumps({"name": os.path.basename(path)}).encode()
    plaintext = len(header).to_bytes(2, "big") + header + open(path, "rb").read()
    blob = nonce + AESGCM(key).encrypt(nonce, plaintext, None)
    r = requests.post(f"{SERVER}/upload", files={"blob": ("blob", blob)},
                      data={"expire_minutes": expire, "max_downloads": downloads, "access_token": token}, timeout=30)
    r.raise_for_status(); fid = r.json()["id"]
    print(f"[+] Encrypted {len(plaintext)} bytes with AES-256-GCM and uploaded {len(blob)} bytes of ciphertext")
    print(f"[+] Expires in {expire} min, max {downloads} download(s)")
    print(f"\nShare this link (send via a different channel than the file name):\n  {SERVER}/f/{fid}#{b64(key)}.{token}")


def receive(link, out):
    base, frag = link.split("#", 1); fid = base.rstrip("/").split("/")[-1]; k, token = frag.split(".", 1)
    r = requests.get(f"{SERVER}/download/{fid}", headers={"X-Access-Token": token}, timeout=30)
    if r.status_code != 200: sys.exit(f"[-] Download failed: HTTP {r.status_code} (expired, used up or wrong token)")
    blob = r.content
    if hashlib.sha256(blob).hexdigest() != r.headers.get("X-Content-SHA256"): sys.exit("[-] Integrity check failed")
    try: pt = AESGCM(unb64(k)).decrypt(blob[:12], blob[12:], None)
    except InvalidTag: sys.exit("[-] Wrong key or ciphertext modified")
    hl = int.from_bytes(pt[:2], "big"); name = json.loads(pt[2:2 + hl])["name"]
    out = out or "received_" + os.path.basename(name)
    open(out, "wb").write(pt[2 + hl:]); print(f"[+] Decrypted '{name}' -> {out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send"); s.add_argument("file"); s.add_argument("--expire", type=int, default=60); s.add_argument("--downloads", type=int, default=1)
    r = sub.add_parser("receive"); r.add_argument("link"); r.add_argument("-o", "--out")
    a = ap.parse_args()
    send(a.file, a.expire, a.downloads) if a.cmd == "send" else receive(a.link, a.out)
