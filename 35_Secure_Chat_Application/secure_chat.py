#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import socket
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST, PORT = "127.0.0.1", 8535


def send_json(sock, obj): sock.sendall((json.dumps(obj) + "\n").encode())


def lines(sock):
    buf = b""
    while chunk := sock.recv(4096):
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1); yield json.loads(line)


def server(verbose=True, ready=None):
    clients = {}; lock = threading.Lock()
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((HOST, PORT)); ls.listen()
    if ready: ready.set()
    if verbose: print(f"[server] relay listening on {HOST}:{PORT}")

    def handle(c):
        name = None
        try:
            for msg in lines(c):
                if msg["type"] == "hello":
                    with lock:
                        if name is not None or msg["name"] in clients:
                            send_json(c, {"type": "error", "text": f"name '{msg['name']}' is already in use"}); break
                        name = msg["name"]
                        for other, (oc, opub) in clients.items():
                            send_json(oc, {"type": "peer", "name": name, "pub": msg["pub"]})
                            send_json(c, {"type": "peer", "name": other, "pub": opub})
                        clients[name] = (c, msg["pub"])
                elif msg["type"] == "msg":
                    if name is None or msg.get("from") != name: continue
                    if verbose: print(f"[server] relaying {msg['from']} -> {msg['to']}: ct={msg['ct'][:32]}...")
                    with lock:
                        if msg["to"] in clients: send_json(clients[msg["to"]][0], msg)
        except (OSError, ValueError):
            pass
        finally:
            with lock:
                if name is not None and clients.get(name, (None,))[0] is c: clients.pop(name)
            c.close()
    while True:
        c, _ = ls.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()


class Client:
    def __init__(self, name, on_message=print):
        self.name, self.on_message = name, on_message
        self.priv = X25519PrivateKey.generate()
        self.pub = self.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.peers, self.known_keys = {}, {}
        self.sock = socket.create_connection((HOST, PORT))
        send_json(self.sock, {"type": "hello", "name": name, "pub": base64.b64encode(self.pub).decode()})
        threading.Thread(target=self.listen, daemon=True).start()

    def add_peer(self, name, pub_b64):
        peer_pub = base64.b64decode(pub_b64)
        if name in self.known_keys and self.known_keys[name] != peer_pub:
            self.on_message(f"[{self.name}] WARNING: key for {name} changed - possible impersonation, new key rejected")
            return
        self.known_keys[name] = peer_pub
        shared = self.priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        a, b = sorted([self.pub, peer_pub])
        key = HKDF(hashes.SHA256(), 32, salt=a + b, info=b"secure-chat-v1").derive(shared)
        self.peers[name] = AESGCM(key)
        safety = hashlib.sha256(a + b).hexdigest()[:20]
        self.on_message(f"[{self.name}] secure session with {name}. Safety number: {' '.join(safety[i:i+5] for i in range(0, 20, 5))}")

    def listen(self):
        try:
            for m in lines(self.sock):
                if m["type"] == "peer": self.add_peer(m["name"], m["pub"])
                elif m["type"] == "error": self.on_message(f"[{self.name}] server: {m['text']}")
                elif m["type"] == "msg":
                    raw = base64.b64decode(m["ct"]); aad = f"{m['from']}>{m['to']}".encode()
                    pt = self.peers[m["from"]].decrypt(raw[:12], raw[12:], aad).decode()
                    self.on_message(f"[{self.name}] {m['from']}: {pt}")
        except OSError:
            pass

    def send(self, to, text):
        nonce = os.urandom(12); aad = f"{self.name}>{to}".encode()
        ct = self.peers[to].encrypt(nonce, text.encode(), aad)
        send_json(self.sock, {"type": "msg", "from": self.name, "to": to, "ct": base64.b64encode(nonce + ct).decode()})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="E2E encrypted chat")
    ap.add_argument("mode", choices=["server", "client", "demo"]); ap.add_argument("--name")
    a = ap.parse_args()
    if a.mode == "server": server()
    elif a.mode == "client":
        c = Client(a.name or input("Your name: "))
        print("Type:  <peer>: <message>    (wait until a peer connects)")
        while True:
            line = input()
            if ":" in line:
                to, text = line.split(":", 1)
                if to.strip() in c.peers: c.send(to.strip(), text.strip())
                else: print("unknown peer; known:", list(c.peers))
    else:
        ready = threading.Event(); threading.Thread(target=server, kwargs={"ready": ready}, daemon=True).start(); ready.wait()
        alice = Client("alice"); time.sleep(0.2); bob = Client("bob"); time.sleep(0.5)
        alice.send("bob", "Hi Bob, the exam password is under the desk :)"); time.sleep(0.3)
        bob.send("alice", "Got it - nobody else can read this, not even the server."); time.sleep(0.5)
