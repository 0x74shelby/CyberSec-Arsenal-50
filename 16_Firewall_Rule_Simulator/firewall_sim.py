#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))


@dataclass
class Packet:
    proto: str; src: str; dst: str; dport: int


def port_match(spec, port):
    if spec in (None, "any", "*"): return True
    if isinstance(spec, int): return spec == port
    if "-" in str(spec):
        a, b = map(int, str(spec).split("-")); return a <= port <= b
    return port in [int(p) for p in str(spec).split(",")]


def ip_match(spec, ip):
    return spec in (None, "any", "*") or ipaddress.ip_address(ip) in ipaddress.ip_network(spec, strict=False)


def evaluate(rules, default, pkt: Packet):
    for i, r in enumerate(rules, 1):
        if (r.get("proto", "any") in ("any", pkt.proto) and ip_match(r.get("src"), pkt.src)
                and ip_match(r.get("dst"), pkt.dst) and port_match(r.get("dport"), pkt.dport)):
            return r["action"].upper(), f"rule #{i}: {r.get('comment', '')}"
    return default.upper(), "default policy"


def load(path):
    cfg = json.load(open(path)); return cfg["rules"], cfg.get("default", "deny")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Firewall rule simulator")
    ap.add_argument("-r", "--rules", default=os.path.join(HERE, "rules.json"))
    ap.add_argument("--test", nargs=4, metavar=("PROTO", "SRC", "DST", "PORT"))
    ap.add_argument("--interactive", action="store_true")
    a = ap.parse_args()
    rules, default = load(a.rules)
    print(f"Loaded {len(rules)} rules, default policy = {default.upper()}\n")
    for i, r in enumerate(rules, 1):
        print(f" {i:>2}. {r['action'].upper():<5} {r.get('proto','any'):<4} {r.get('src','any'):<18} -> {r.get('dst','any'):<15} port {r.get('dport','any')}  # {r.get('comment','')}")
    print()
    if a.test:
        pkts = [Packet(a.test[0], a.test[1], a.test[2], int(a.test[3]))]
    elif a.interactive:
        pkts = []
        while (line := input("proto src dst port (blank=quit): ").split()):
            p = Packet(line[0], line[1], line[2], int(line[3])); act, why = evaluate(rules, default, p)
            print(f"  => {act} ({why})")
    else:
        pkts = [Packet(*t) for t in json.load(open(os.path.join(HERE, "sample_traffic.json")))]
    for p in pkts:
        act, why = evaluate(rules, default, p)
        print(f"{'✔' if act == 'ALLOW' else '✘'} {act:<5} {p.proto:<4} {p.src:<15} -> {p.dst}:{p.dport:<6} ({why})")
