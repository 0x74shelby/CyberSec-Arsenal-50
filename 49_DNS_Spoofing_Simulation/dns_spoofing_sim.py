#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import random

REAL_IP, EVIL_IP = "93.184.216.34", "203.0.113.66"
DNSSEC_KEY = b"zone-signing-key-of-example.com"


class Resolver:
    def __init__(self, random_port=False, case_0x20=False, dnssec=False, predictable_txid=False):
        self.cache, self.rp, self.c20, self.dnssec, self.pred = {}, random_port, case_0x20, dnssec, predictable_txid
        self.next_txid = 1000

    def new_query(self, name):
        if self.pred: self.next_txid += 1; txid = self.next_txid
        else: txid = random.getrandbits(16)
        port = random.randint(1024, 65535) if self.rp else 53
        qname = "".join(c.upper() if self.c20 and random.random() < .5 else c.lower() for c in name)
        return {"txid": txid, "port": port, "qname": qname}

    def accept(self, q, resp):
        if resp["txid"] != q["txid"] or resp["port"] != q["port"]: return False
        if self.c20 and resp["qname"] != q["qname"]: return False
        if self.dnssec:
            expect = hmac.new(DNSSEC_KEY, f"{resp['qname'].lower()}|{resp['ip']}".encode(), hashlib.sha256).hexdigest()
            if resp.get("rrsig") != expect: return False
        self.cache[q["qname"].lower()] = resp["ip"]; return True


def authoritative_answer(q):
    sig = hmac.new(DNSSEC_KEY, f"{q['qname'].lower()}|{REAL_IP}".encode(), hashlib.sha256).hexdigest()
    return {"txid": q["txid"], "port": q["port"], "qname": q["qname"], "ip": REAL_IP, "rrsig": sig}


def race(res, name, forged_count, attacker_knows_pattern=False):
    q = res.new_query(name)
    for i in range(forged_count):
        guess_txid = (res.next_txid if attacker_knows_pattern else random.getrandbits(16))
        guess_port = 53 if not res.rp else random.randint(1024, 65535)
        forged = {"txid": guess_txid, "port": guess_port, "qname": name.lower(), "ip": EVIL_IP, "rrsig": "forged"}
        if res.accept(q, forged): return "POISONED"
    res.accept(q, authoritative_answer(q))
    return "safe"


def scenario(title, factory, trials, forged, **kw):
    poisoned = sum(race(factory(), "www.example.com", forged, **kw) == "POISONED" for _ in range(trials))
    print(f"{title:<58} poisoned {poisoned:>4}/{trials}  ({100 * poisoned / trials:5.1f}%)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--trials", type=int, default=500); ap.add_argument("--forged", type=int, default=300)
    a = ap.parse_args(); random.seed(42)
    print(f"Each trial: attacker races {a.forged} forged replies (answer {EVIL_IP}) against the real one ({REAL_IP})\n")
    scenario("1. Predictable sequential TXID, fixed port 53", lambda: Resolver(predictable_txid=True), a.trials, a.forged, attacker_knows_pattern=True)
    scenario("2. Random 16-bit TXID, fixed port 53", lambda: Resolver(), a.trials, a.forged)
    scenario("3. Random TXID + random source port (RFC 5452)", lambda: Resolver(random_port=True), a.trials, a.forged)
    scenario("4. + 0x20 case randomisation", lambda: Resolver(random_port=True, case_0x20=True), a.trials, a.forged)
    scenario("5. DNSSEC validation (even with predictable TXID)", lambda: Resolver(predictable_txid=True, dnssec=True), a.trials, a.forged, attacker_knows_pattern=True)
    p = 1 - (1 - 1 / 65536) ** a.forged
    print(f"\nTheory: random TXID only -> P(poison) per race ≈ 1-(1-1/65536)^{a.forged} = {p:.2%}; Kaminsky repeats the race with"
          f"\nrandom sub-domains (aaa.example.com, aab...) so the attacker gets unlimited tries -> eventual success."
          f"\nVictim impact: browser goes to {EVIL_IP} (phishing/malware) while showing the real domain name."
          f"\nDefences: source-port randomisation, 0x20, DNSSEC, DNS over HTTPS/TLS, short TTLs, monitoring.")
