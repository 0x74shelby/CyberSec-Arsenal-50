#!/usr/bin/env python3
import argparse
import getpass
import math
import re
import string

COMMON = {"123456", "password", "123456789", "qwerty", "12345678", "111111", "abc123",
          "password1", "iloveyou", "admin", "welcome", "monkey", "letmein", "dragon",
          "football", "sunshine", "princess", "qwerty123", "1q2w3e4r", "000000"}
KEYBOARD_RUNS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw): size += 26
    if re.search(r"[A-Z]", pw): size += 26
    if re.search(r"[0-9]", pw): size += 10
    if re.search(r"[^A-Za-z0-9]", pw): size += len(string.punctuation)
    return size


def entropy_bits(pw: str) -> float:
    n = charset_size(pw)
    return len(pw) * math.log2(n) if n else 0.0


def crack_time(bits: float, guesses_per_sec: float = 1e10) -> str:
    seconds = (2 ** bits) / 2 / guesses_per_sec
    for unit, size in [("years", 31536000), ("days", 86400), ("hours", 3600), ("minutes", 60)]:
        if seconds >= size:
            v = seconds / size
            return f"{v:,.0f} {unit}" if v < 1e12 else "longer than the age of the universe"
    return f"{seconds:.2f} seconds"


def analyze(pw: str) -> dict:
    issues, score = [], 0
    checks = {
        "length >= 12": len(pw) >= 12,
        "lowercase": bool(re.search(r"[a-z]", pw)),
        "uppercase": bool(re.search(r"[A-Z]", pw)),
        "digit": bool(re.search(r"\d", pw)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", pw)),
    }
    score += sum(checks.values()) * 10
    if len(pw) >= 16: score += 15
    if pw.lower() in COMMON:
        issues.append("Password is in the common-password list"); score = 0
    if re.search(r"(.)\1{2,}", pw):
        issues.append("Contains repeated characters (e.g. 'aaa')"); score -= 10
    low = pw.lower()
    for run in KEYBOARD_RUNS:
        for i in range(len(run) - 3):
            if run[i:i + 4] in low:
                issues.append(f"Contains keyboard sequence '{run[i:i+4]}'"); score -= 10; break
    if re.search(r"(19|20)\d{2}", pw):
        issues.append("Contains a year - easy to guess"); score -= 5
    for name, ok in checks.items():
        if not ok: issues.append(f"Missing: {name}")
    bits = entropy_bits(pw)
    score += min(int(bits / 2), 35)
    score = max(0, min(100, score))
    label = ("Very Weak" if score < 25 else "Weak" if score < 50 else
             "Moderate" if score < 70 else "Strong" if score < 85 else "Very Strong")
    return {"score": score, "label": label, "entropy": bits, "crack_time": crack_time(bits),
            "checks": checks, "issues": issues}


def report(pw: str):
    r = analyze(pw)
    bar = "#" * (r["score"] // 5) + "-" * (20 - r["score"] // 5)
    print(f"\nStrength : [{bar}] {r['score']}/100  ({r['label']})")
    print(f"Entropy  : {r['entropy']:.1f} bits")
    print(f"Est. offline crack time (10 billion guesses/s): {r['crack_time']}")
    for name, ok in r["checks"].items():
        print(f"  [{'OK' if ok else '!!'}] {name}")
    if r["issues"]:
        print("Suggestions:")
        for i in r["issues"]: print("  -", i)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Password strength checker")
    ap.add_argument("password", nargs="?", help="password to test (omit for hidden prompt)")
    a = ap.parse_args()
    if a.password:
        report(a.password)
    else:
        while True:
            pw = getpass.getpass("Enter password (blank to quit): ")
            if not pw: break
            report(pw)
