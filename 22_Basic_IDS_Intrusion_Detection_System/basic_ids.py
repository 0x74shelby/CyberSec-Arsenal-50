#!/usr/bin/env python3
import argparse
import time
from collections import defaultdict, deque

from scapy.all import ARP, ICMP, IP, TCP, Ether, Raw, rdpcap, sniff

WINDOW = 10
THRESH = {"portscan": 15, "synflood": 100, "icmpflood": 50}
SIGNATURES = {b"union select": "SQL injection", b"/etc/passwd": "Path traversal", b"<script>": "XSS",
              b"cmd.exe": "Windows command exec", b"/bin/sh": "Shell command", b"\x90" * 16: "NOP sled (exploit)"}


class IDS:
    def __init__(self):
        self.ports = defaultdict(deque); self.syns = defaultdict(deque); self.icmp = defaultdict(deque)
        self.arp_table = {}; self.alerted = set(); self.alerts = 0

    def alert(self, key, sev, msg):
        if key in self.alerted: return
        self.alerted.add(key); self.alerts += 1
        print(f"{time.strftime('%H:%M:%S')} [{sev}] {msg}")

    @staticmethod
    def _trim(dq, now):
        while dq and now - dq[0][0] > WINDOW: dq.popleft()

    def inspect(self, pkt, now=None):
        now = now or time.time()
        if ARP in pkt and pkt[ARP].op == 2:
            ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
            if ip in self.arp_table and self.arp_table[ip] != mac:
                self.alert(("arp", ip, mac), "HIGH", f"ARP spoofing: {ip} changed {self.arp_table[ip]} -> {mac}")
            self.arp_table[ip] = mac
        if IP not in pkt: return
        src = pkt[IP].src
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags & 0x02 and not flags & 0x10:
                dq = self.ports[src]; dq.append((now, pkt[TCP].dport)); self._trim(dq, now)
                if len({p for _, p in dq}) >= THRESH["portscan"]:
                    self.alert(("scan", src), "HIGH", f"Port scan from {src}: {len({p for _, p in dq})} ports in {WINDOW}s")
                sq = self.syns[pkt[IP].dst]; sq.append((now, src)); self._trim(sq, now)
                if len(sq) >= THRESH["synflood"]:
                    self.alert(("syn", pkt[IP].dst), "CRITICAL", f"SYN flood against {pkt[IP].dst}: {len(sq)} SYNs in {WINDOW}s")
            if Raw in pkt:
                data = bytes(pkt[Raw].load).lower()
                for sig, name in SIGNATURES.items():
                    if sig in data: self.alert(("sig", src, name), "HIGH", f"Signature '{name}' in traffic {src} -> {pkt[IP].dst}:{pkt[TCP].dport}")
        if ICMP in pkt and pkt[ICMP].type == 8:
            iq = self.icmp[src]; iq.append((now, 1)); self._trim(iq, now)
            if len(iq) >= THRESH["icmpflood"]:
                self.alert(("icmp", src), "MEDIUM", f"ICMP flood from {src}: {len(iq)} pings in {WINDOW}s")


def simulated_traffic():
    t = time.time()
    for i in range(20): yield IP(src="10.0.0.5", dst="10.0.0.20") / TCP(sport=40000 + i, dport=80, flags="SA"), t
    for p in range(1, 40): yield IP(src="203.0.113.66", dst="10.0.0.20") / TCP(dport=p, flags="S"), t + p * 0.05
    for i in range(120): yield IP(src=f"198.51.100.{i % 250}", dst="10.0.0.80") / TCP(dport=443, flags="S"), t + 3
    for i in range(60): yield IP(src="192.0.2.9", dst="10.0.0.20") / ICMP(), t + 4
    yield IP(src="192.0.2.77", dst="10.0.0.20") / TCP(dport=80, flags="PA") / Raw(b"GET /?id=1 UNION SELECT pass FROM users"), t + 5
    yield Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:01"), t + 6
    yield Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="de:ad:be:ef:00:66"), t + 7


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Basic intrusion detection system")
    ap.add_argument("-i", "--iface"); ap.add_argument("--read"); ap.add_argument("--simulate", action="store_true")
    a = ap.parse_args()
    ids = IDS()
    if a.simulate:
        for pkt, ts in simulated_traffic(): ids.inspect(pkt, ts)
    elif a.read:
        for pkt in rdpcap(a.read): ids.inspect(pkt, float(pkt.time))
    else:
        print("IDS monitoring... Ctrl+C to stop"); sniff(iface=a.iface, prn=ids.inspect, store=False)
    print(f"\nTotal alerts: {ids.alerts}")
