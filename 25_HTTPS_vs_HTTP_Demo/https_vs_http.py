#!/usr/bin/env python3
import datetime
import http.client
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
CERT, KEY = os.path.join(HERE, "demo_cert.pem"), os.path.join(HERE, "demo_key.pem")


def make_cert():
    if os.path.exists(CERT): return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    open(CERT, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(KEY, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption()))


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200); self.end_headers(); self.wfile.write(b"Login OK - session=abc123")
    def log_message(self, *a): pass


def start_server(port, tls):
    srv = HTTPServer(("127.0.0.1", port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT, KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def relay(listen_port, target_port, label, ready):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", listen_port)); ls.listen(1); ready.set()
    c, _ = ls.accept(); s = socket.create_connection(("127.0.0.1", target_port))
    seen = bytearray()
    def pipe(a, b, record):
        try:
            while d := a.recv(4096):
                if record: seen.extend(d)
                b.sendall(d)
        except OSError: pass
        finally:
            try: b.shutdown(socket.SHUT_WR)
            except OSError: pass
    t1 = threading.Thread(target=pipe, args=(c, s, True)); t2 = threading.Thread(target=pipe, args=(s, c, False))
    t1.start(); t2.start(); t1.join(); t2.join(); c.close(); s.close(); ls.close()
    print(f"\n===== Eavesdropper view ({label}) - first 400 bytes sent by client =====")
    print(bytes(seen[:400]).decode("latin-1").encode("unicode_escape").decode()[:900])


def run(tls, sport, rport):
    label = "HTTPS" if tls else "HTTP"
    start_server(sport, tls); ready = threading.Event()
    t = threading.Thread(target=relay, args=(rport, sport, label, ready)); t.start(); ready.wait()
    body = "username=student&password=MySecretPass123"
    if tls:
        ctx = ssl.create_default_context(cafile=CERT)
        conn = http.client.HTTPSConnection("localhost", rport, context=ctx)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", rport)
    conn.request("POST", "/login", body, {"Content-Type": "application/x-www-form-urlencoded", "Connection": "close"})
    print(f"\n[{label}] client got response: {conn.getresponse().read().decode()}"); conn.close(); t.join()


if __name__ == "__main__":
    make_cert()
    run(False, 8401, 8402)
    run(True, 8403, 8404)
    print("\nConclusion: over HTTP the password is readable; over HTTPS (TLS) the eavesdropper sees only ciphertext.")
