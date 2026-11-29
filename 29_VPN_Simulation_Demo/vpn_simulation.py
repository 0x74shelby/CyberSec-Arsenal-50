#!/usr/bin/env python3
import hashlib
import json
import socket
import struct
import threading

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PORT = 8529
SERVER_STATIC = X25519PrivateKey.generate()
raw = lambda k: k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
PINNED_FP = hashlib.sha256(raw(SERVER_STATIC.public_key())).hexdigest()[:16]
wire_log = []


def send(sock, data): wire_log.append(data); sock.sendall(struct.pack("!I", len(data)) + data)


def recv(sock):
    n = struct.unpack("!I", sock.recv(4))[0]; buf = b""
    while len(buf) < n: buf += sock.recv(n - len(buf))
    return buf


def derive(shared, c_pub, s_pub):
    km = HKDF(hashes.SHA256(), 64, salt=c_pub + s_pub, info=b"vpn-demo").derive(shared)
    return km[:32], km[32:]


class Channel:
    def __init__(self, sock, k_send, k_recv):
        self.s, self.tx, self.rx, self.n_tx, self.n_rx = sock, ChaCha20Poly1305(k_send), ChaCha20Poly1305(k_recv), 0, 0
    def send(self, pt):
        nonce = struct.pack("!4xQ", self.n_tx); self.n_tx += 1; send(self.s, nonce + self.tx.encrypt(nonce, pt, None))
    def recv(self):
        d = recv(self.s); nonce = d[:12]
        if struct.unpack("!4xQ", nonce)[0] < self.n_rx: raise ValueError("replayed packet")
        self.n_rx += 1; return self.rx.decrypt(nonce, d[12:], None)


def internet_service(request: dict) -> dict:
    return {"status": 200, "from": request["dst"], "body": f"Hello! You asked for {request['path']}"}


def vpn_server(ready):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", PORT)); ls.listen(1); ready.set()
    c, _ = ls.accept()
    c_pub = recv(c); eph = X25519PrivateKey.generate()
    send(c, raw(SERVER_STATIC.public_key()) + raw(eph.public_key()))
    shared = eph.exchange(X25519PublicKey.from_public_bytes(c_pub)) + SERVER_STATIC.exchange(X25519PublicKey.from_public_bytes(c_pub))
    k_c2s, k_s2c = derive(shared, c_pub, raw(eph.public_key()))
    ch = Channel(c, k_s2c, k_c2s)
    while True:
        try: pkt = json.loads(ch.recv())
        except (struct.error, ConnectionError): break
        if pkt.get("bye"): break
        print(f"   [VPN server] decrypted inner packet -> forwarding to {pkt['dst']}{pkt['path']}")
        ch.send(json.dumps(internet_service(pkt)).encode())
    c.close(); ls.close()


def vpn_client():
    s = socket.create_connection(("127.0.0.1", PORT))
    eph = X25519PrivateKey.generate(); send(s, raw(eph.public_key()))
    reply = recv(s); s_static, s_eph = reply[:32], reply[32:]
    fp = hashlib.sha256(s_static).hexdigest()[:16]
    print(f"[VPN client] server fingerprint {fp} - {'TRUSTED (matches pin)' if fp == PINNED_FP else 'MISMATCH! abort'}")
    if fp != PINNED_FP: return
    shared = eph.exchange(X25519PublicKey.from_public_bytes(s_eph)) + eph.exchange(X25519PublicKey.from_public_bytes(s_static))
    k_c2s, k_s2c = derive(shared, raw(eph.public_key()), s_eph)
    ch = Channel(s, k_c2s, k_s2c)
    print("[VPN client] tunnel established (X25519 + HKDF + ChaCha20-Poly1305)\n")
    for path in ["/bank/balance?acct=1234", "/mail/inbox"]:
        inner = {"dst": "intranet.example", "path": path, "cookie": "session=TOPSECRET"}
        print(f"[app] sending {inner}")
        ch.send(json.dumps(inner).encode())
        print(f"[app] got reply: {json.loads(ch.recv())['body']}\n")
    ch.send(b'{"bye": true}'); s.close()


if __name__ == "__main__":
    ready = threading.Event(); t = threading.Thread(target=vpn_server, args=(ready,)); t.start(); ready.wait()
    vpn_client(); t.join()
    print("===== What an eavesdropper on the network captured =====")
    for i, frame in enumerate(wire_log):
        print(f"frame {i}: {frame[:40].hex()}{'...' if len(frame) > 40 else ''}  ({len(frame)} bytes)")
    print("\nNo URL, cookie or content is visible - only random-looking bytes. That is what a VPN provides.")
