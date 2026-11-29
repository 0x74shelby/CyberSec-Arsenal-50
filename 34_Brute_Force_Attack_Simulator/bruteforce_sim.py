#!/usr/bin/env python3
import argparse
import itertools
import random
import time


class LoginServer:
    def __init__(self, password, defence):
        self.password, self.defence = password, defence
        self.fails, self.locked_until, self.clock, self.blocked_ips = 0, 0.0, 0.0, set()
        self.log, self.ip_fails = [], {}

    def attempt(self, user, pw, ip):
        self.clock += 0.05
        if ip in self.blocked_ips: return "blocked"
        if self.defence == "lockout" and self.clock < self.locked_until: return "locked"
        if self.defence == "captcha" and self.fails >= 3 and random.random() > 0.02: return "captcha"
        if self.defence == "ratelimit":
            self.clock += min(2 ** max(0, self.fails - 3), 60)
        ok = pw == self.password
        self.log.append((round(self.clock, 2), ip, user, ok))
        if ok:
            self.fails = 0
            return "mfa" if self.defence == "mfa" else "ok"
        self.fails += 1
        if self.defence == "lockout" and self.fails % 5 == 0: self.locked_until = self.clock + 900
        if self.defence == "ipblock":
            self.ip_fails[ip] = self.ip_fails.get(ip, 0) + 1
            if self.ip_fails[ip] >= 10: self.blocked_ips.add(ip)
        return "fail"


def attack(server, words, max_tries=5000, rotate_ips=False):
    for n, pw in enumerate(itertools.islice(words, max_tries), 1):
        ip = f"203.0.113.{n % 250}" if rotate_ips else "203.0.113.5"
        r = server.attempt("admin", pw, ip)
        while r == "locked":
            server.clock = server.locked_until; r = server.attempt("admin", pw, ip)
        if r == "ok": return f"CRACKED '{pw}'", n
        if r == "mfa": return f"password found ('{pw}') but BLOCKED by MFA", n
        if r == "blocked": return "attacker IP BLOCKED", n
    return "gave up / not found", max_tries


def human(sec):
    for u, s in [("days", 86400), ("h", 3600), ("min", 60)]:
        if sec >= s: return f"{sec / s:.1f} {u}"
    return f"{sec:.1f} s"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Brute force attack simulator")
    ap.add_argument("--password", default="sunshine")
    ap.add_argument("--wordlist")
    a = ap.parse_args()
    random.seed(1)
    words = [w.strip() for w in open(a.wordlist)] if a.wordlist else \
        [f"guess{i}" for i in range(300)] + [a.password] + [f"more{i}" for i in range(100)]
    print(f"Target account: admin  (password = '{a.password}', position {words.index(a.password) + 1 if a.password in words else 'N/A'} in wordlist)\n")
    print(f"{'Defence':<32}{'Result':<46}{'Attempts':>9}{'Sim. time':>12}")
    scenarios = [("none", False), ("lockout", False), ("ratelimit", False), ("captcha", False), ("ipblock", False),
                 ("ipblock", True), ("mfa", False)]
    for d, rotate in scenarios:
        srv = LoginServer(a.password, d)
        result, n = attack(srv, iter(words), rotate_ips=rotate)
        label = d + (" (rotating IPs)" if rotate else "")
        print(f"{label:<32}{result:<46}{n:>9}{human(srv.clock):>12}")
    print("\nLesson: lockout & back-off make attacks slow, IP blocking is bypassed by rotating IPs, MFA stops a correct guess.")
