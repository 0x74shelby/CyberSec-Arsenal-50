#!/usr/bin/env python3
import argparse
import hashlib
import itertools
import time

ALGOS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def mutations(word):
    leet = str.maketrans("aeios", "@3105")
    bases = {word, word.lower(), word.capitalize(), word.upper(), word.translate(leet)}
    for b in bases:
        yield b
        for suffix in ("1", "12", "123", "!", "2024", "2025", "2026", "@123"):
            yield b + suffix


def crack(target, wordlist, algo, use_rules):
    target = target.lower(); tried = 0; start = time.time()
    with open(wordlist, encoding="utf-8", errors="ignore") as f:
        words = (w.strip() for w in f if w.strip())
        cands = itertools.chain.from_iterable(mutations(w) for w in words) if use_rules else words
        for cand in cands:
            tried += 1
            if hashlib.new(algo, cand.encode()).hexdigest() == target:
                return cand, tried, time.time() - start
    return None, tried, time.time() - start


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Dictionary attack on a hash (educational)")
    ap.add_argument("hash", nargs="?"); ap.add_argument("-w", "--wordlist", default="wordlist.txt")
    ap.add_argument("-a", "--algo", choices=sorted(set(ALGOS.values())))
    ap.add_argument("--rules", action="store_true", help="apply word mutations")
    ap.add_argument("--demo", action="store_true", help="crack demo hashes of weak passwords")
    a = ap.parse_args()
    targets = [a.hash] if a.hash else []
    if a.demo:
        demo = {"sunshine": "md5", "Dragon123": "sha1", "p@55w0rd": "sha256", "Xq9#mL2!vR7z": "sha256"}
        targets = [hashlib.new(al, pw.encode()).hexdigest() for pw, al in demo.items()]
        a.rules = True
        print("Demo targets are hashes of: sunshine, Dragon123, p@55w0rd, and a strong random password\n")
    if not targets: ap.error("give a hash or --demo")
    for h in targets:
        algo = a.algo or ALGOS.get(len(h))
        pw, n, t = crack(h, a.wordlist, algo, a.rules)
        rate = n / t if t else n
        print(f"{h[:20]}... ({algo}) -> {'CRACKED: ' + pw if pw else 'not found'}  [{n:,} guesses, {t:.2f}s, {rate:,.0f}/s]")
