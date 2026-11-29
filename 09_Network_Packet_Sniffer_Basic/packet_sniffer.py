#!/usr/bin/env python3
import argparse
from collections import Counter

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, rdpcap, sniff, wrpcap

stats = Counter()
captured = []


def describe(pkt) -> str:
    if ARP in pkt:
        stats["ARP"] += 1
        return f"ARP  {pkt[ARP].psrc} asks who-has {pkt[ARP].pdst}" if pkt[ARP].op == 1 else f"ARP  {pkt[ARP].psrc} is-at {pkt[ARP].hwsrc}"
    if IP not in pkt:
        stats["Other"] += 1; return pkt.summary()
    src, dst = pkt[IP].src, pkt[IP].dst
    if TCP in pkt:
        stats["TCP"] += 1
        line = f"TCP  {src}:{pkt[TCP].sport} -> {dst}:{pkt[TCP].dport} flags={pkt[TCP].flags}"
        if Raw in pkt:
            data = bytes(pkt[Raw].load)[:60]
            if data[:4] in (b"GET ", b"POST", b"HTTP"):
                first_line = data.split(b"\r\n")[0].decode(errors="ignore")
                line += "\n       HTTP: " + first_line
        return line
    if UDP in pkt:
        stats["UDP"] += 1
        if pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            stats["DNS"] += 1
            return f"DNS  {src} query {pkt[DNSQR].qname.decode(errors='ignore')}"
        return f"UDP  {src}:{pkt[UDP].sport} -> {dst}:{pkt[UDP].dport} len={len(pkt[UDP].payload)}"
    if ICMP in pkt:
        stats["ICMP"] += 1; return f"ICMP {src} -> {dst} type={pkt[ICMP].type}"
    stats["IP-other"] += 1
    return f"IP   {src} -> {dst} proto={pkt[IP].proto}"


def handle(pkt):
    captured.append(pkt)
    print(f"[{len(captured):04d}] {describe(pkt)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Basic packet sniffer")
    ap.add_argument("-i", "--iface"); ap.add_argument("-c", "--count", type=int, default=30)
    ap.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80'")
    ap.add_argument("--read", help="analyse a pcap file instead of live capture")
    ap.add_argument("-w", "--write", help="save captured packets to a pcap")
    a = ap.parse_args()
    if a.read:
        for p in rdpcap(a.read)[: a.count]: handle(p)
    else:
        print(f"Sniffing {a.count} packets on {a.iface or 'default iface'} filter='{a.filter}' (Ctrl+C to stop)")
        sniff(iface=a.iface, filter=a.filter or None, prn=handle, count=a.count, store=False)
    if a.write: wrpcap(a.write, captured); print(f"Saved to {a.write}")
    print("\nProtocol summary:", dict(stats))
