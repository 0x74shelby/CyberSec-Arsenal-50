#!/usr/bin/env python3
import argparse
import ipaddress
import random

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, hexdump, send, sr1, wrpcap


def part1():
    print("=" * 70 + "\nPART 1 - crafting packets\n" + "=" * 70)
    pkts = []
    p = Ether() / IP(src="10.0.0.5", dst="10.0.0.20", ttl=64) / TCP(sport=44321, dport=80, flags="PA", seq=1000, ack=5000) / Raw(b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n")
    p = Ether(bytes(p)); print("Original:", p.summary(), f"| IP chksum={hex(p[IP].chksum)} TCP chksum={hex(p[TCP].chksum)}")
    pkts.append(p)
    m = p.copy(); m[Raw].load = b"GET /admin HTTP/1.1\r\nHost: lab\r\n\r\n"; m[IP].ttl = 128
    del m[IP].chksum; del m[TCP].chksum; del m[IP].len
    m = Ether(bytes(m)); print("Modified:", m.summary(), f"| IP chksum={hex(m[IP].chksum)} TCP chksum={hex(m[TCP].chksum)}")
    pkts.append(m)
    spoof = IP(src="1.2.3.4", dst="10.0.0.20") / ICMP(type=8, id=7, seq=1) / Raw(b"spoofed-source-demo")
    print("Spoofed-source ICMP:", spoof.summary(), "(replies would go to 1.2.3.4, not to us)")
    dns = IP(dst="10.0.0.53") / UDP(sport=random.randint(1024, 65535), dport=53) / DNS(id=0xBEEF, rd=1, qd=DNSQR(qname="lab.example"))
    print("DNS query:", dns.summary()); pkts += [spoof, dns]
    print("\nHexdump of modified TCP packet:"); hexdump(m)
    return pkts


class TCPStream:
    def __init__(self, isn): self.rcv_nxt, self.data = isn, b""
    def receive(self, seq, payload):
        if seq != self.rcv_nxt: return False
        self.data += payload; self.rcv_nxt += len(payload); return True


def part2():
    print("\n" + "=" * 70 + "\nPART 2 - TCP injection model (offline)\n" + "=" * 70)
    isn = random.getrandbits(32); srv = TCPStream(isn)
    srv.receive(isn, b"USER alice\r\n"); print(f"Legit client sent 'USER alice', server expects next SEQ={srv.rcv_nxt}")
    blind = sum(srv.receive(random.getrandbits(32), b"DELETE ALL\r\n") for _ in range(100_000))
    print(f"Blind off-path attacker: 100,000 random-SEQ forged segments -> {blind} accepted (needs 1 in 2^32)")
    print("On-path attacker who can SNIFF the stream learns SEQ exactly:")
    ok = srv.receive(srv.rcv_nxt, b"PASS hacked\r\n")
    print(f"  forged segment with SEQ={srv.rcv_nxt - 13} accepted={ok} -> server stream now: {srv.data!r}")
    print("  The real client's next bytes now have a stale SEQ and are dropped (desync / 'ACK storm').")
    print("Defences: random ISNs (RFC 6528), encryption + integrity (TLS/IPsec/SSH) so injected bytes fail the MAC,\n"
          "          switch port security / no shared hubs, IDS rules for duplicate-SEQ / RST anomalies.")


def part3():
    print("\n" + "=" * 70 + "\nPART 3 - sending crafted packets to LOOPBACK only\n" + "=" * 70)
    dst = "127.0.0.1"
    assert ipaddress.ip_address(dst).is_loopback, "safety: loopback only"
    r = sr1(IP(dst=dst) / ICMP(id=4242) / Raw(b"crafted-by-scapy"), timeout=2, verbose=False)
    print("ICMP echo reply:" if r else "no reply", r.summary() if r else "")
    send(IP(dst=dst) / UDP(dport=9999) / Raw(b"injected UDP datagram to closed port"), verbose=False)
    print("UDP datagram sent to 127.0.0.1:9999 (watch with: sudo tcpdump -i lo udp port 9999 -X)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--send", action="store_true"); ap.add_argument("--pcap")
    a = ap.parse_args(); random.seed()
    pk = part1(); part2()
    if a.pcap: wrpcap(a.pcap, [p if Ether in p else Ether() / p for p in pk]); print(f"\nSaved crafted packets to {a.pcap}")
    if a.send: part3()
