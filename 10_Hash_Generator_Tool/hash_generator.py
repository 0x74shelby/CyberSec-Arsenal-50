#!/usr/bin/env python3
import argparse
import hashlib
import hmac

ALGOS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b"]


def hash_bytes_stream(chunks, algos):
    hs = {a: hashlib.new(a) for a in algos}
    for c in chunks:
        for h in hs.values(): h.update(c)
    return {a: h.hexdigest() for a, h in hs.items()}


def file_chunks(path, size=65536):
    with open(path, "rb") as f:
        while chunk := f.read(size): yield chunk


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate / verify cryptographic hashes")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("-t", "--text"); g.add_argument("-f", "--file")
    ap.add_argument("-a", "--algo", choices=ALGOS, action="append", help="repeatable; default = all")
    ap.add_argument("--verify", help="expected hash to compare against")
    ap.add_argument("--hmac-key", help="compute HMAC-SHA256 with this key instead")
    a = ap.parse_args()
    data_iter = file_chunks(a.file) if a.file else [a.text.encode()]
    if a.hmac_key:
        mac = hmac.new(a.hmac_key.encode(), b"".join(data_iter), hashlib.sha256).hexdigest()
        print(f"HMAC-SHA256: {mac}"); results = {"hmac": mac}
    else:
        results = hash_bytes_stream(data_iter, a.algo or ALGOS)
        for name, digest in results.items():
            note = "  (broken - do not use for security)" if name in ("md5", "sha1") else ""
            print(f"{name:<9} ({len(digest) * 4:>3} bits): {digest}{note}")
    if a.verify:
        match = [n for n, d in results.items() if hmac.compare_digest(d, a.verify.lower())]
        print(f"\nVERIFY: {'MATCH with ' + match[0] if match else 'NO MATCH - data differs or was tampered'}")
