#!/usr/bin/env python3
import argparse
from collections import Counter

ENGLISH_FREQ = "etaoinshrdlcumwfgypbvkjxqz"


def shift_char(c: str, k: int) -> str:
    if c.isupper(): return chr((ord(c) - 65 + k) % 26 + 65)
    if c.islower(): return chr((ord(c) - 97 + k) % 26 + 97)
    return c


def encrypt(text: str, key: int) -> str: return "".join(shift_char(c, key) for c in text)
def decrypt(text: str, key: int) -> str: return encrypt(text, -key)


def score_english(text: str) -> float:
    weights = {ch: 26 - i for i, ch in enumerate(ENGLISH_FREQ)}
    return sum(weights.get(c, 0) for c in text.lower())


def brute_force(cipher: str):
    return sorted(((k, decrypt(cipher, k)) for k in range(26)),
                  key=lambda kv: score_english(kv[1]), reverse=True)


def frequency_crack(cipher: str) -> int:
    letters = [c for c in cipher.lower() if c.isalpha()]
    if not letters: return 0
    most = Counter(letters).most_common(1)[0][0]
    return (ord(most) - ord("e")) % 26


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Caesar cipher tool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name); p.add_argument("text"); p.add_argument("-k", "--key", type=int, default=3)
    p = sub.add_parser("crack", help="break a ciphertext without the key"); p.add_argument("text")
    a = ap.parse_args()
    if a.cmd == "encrypt": print(encrypt(a.text, a.key))
    elif a.cmd == "decrypt": print(decrypt(a.text, a.key))
    else:
        print(f"Frequency analysis guess: key={frequency_crack(a.text)} -> {decrypt(a.text, frequency_crack(a.text))}")
        print("\nBrute force (top 5 most English-like of 26 keys):")
        for k, pt in brute_force(a.text)[:5]: print(f"  key={k:2d}: {pt}")
