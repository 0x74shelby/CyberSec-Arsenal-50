#!/usr/bin/env python3
import argparse
import html
import random
from collections import Counter, defaultdict

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, rdpcap, sniff, wrpcap

PORT_NAMES = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 21: "FTP", 25: "SMTP", 3389: "RDP", 445: "SMB", 23: "Telnet"}
CLEARTEXT = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}


def make_sample(path="sample.pcap"):
    random.seed(7); pk = []; t = 1_700_000_000.0
    hosts = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
    for i in range(300):
        h = random.choice(hosts); t += random.random() * 0.2
        kind = random.choice(["web", "web", "tls", "dns"])
        if kind == "web": p = IP(src=h, dst="93.184.216.34") / TCP(sport=random.randint(40000, 60000), dport=80, flags="PA") / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
        elif kind == "tls": p = IP(src=h, dst="142.250.0.1") / TCP(sport=random.randint(40000, 60000), dport=443, flags="PA") / Raw(random.randbytes(300))
        else: p = IP(src=h, dst="10.0.0.53") / UDP(sport=random.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=random.choice(["example.com", "google.com", "github.com"])))
        p.time = t; pk.append(p)
    for i in range(40):
        q = "".join(random.choices("abcdef0123456789", k=45)) + ".exfil.example"
        p = IP(src="10.0.0.13", dst="10.0.0.53") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=q)); t += 0.05; p.time = t; pk.append(p)
    for port in range(20, 120):
        p = IP(src="10.0.0.66", dst="10.0.0.11") / TCP(dport=port, flags="S"); t += 0.01; p.time = t; pk.append(p)
    p = IP(src="10.0.0.12", dst="10.0.0.200") / TCP(dport=21, flags="PA") / Raw(b"USER admin\r\nPASS ftp123\r\n"); p.time = t + 1; pk.append(p)
    wrpcap(path, pk); print(f"[+] wrote {len(pk)} packets to {path}")


def analyze(pkts):
    proto, talkers, dst_ports, sizes, dns_q, timeline = Counter(), Counter(), Counter(), [], Counter(), Counter()
    syn_targets, alerts, bytes_by_host = defaultdict(set), [], Counter()
    t0 = float(pkts[0].time) if pkts else 0
    for p in pkts:
        if IP not in p: proto["non-IP"] += 1; continue
        src, ln = p[IP].src, len(p); talkers[src] += 1; sizes.append(ln); bytes_by_host[src] += ln
        timeline[int(float(p.time) - t0)] += 1
        if TCP in p:
            proto["TCP"] += 1; dst_ports[p[TCP].dport] += 1
            if p[TCP].flags == "S": syn_targets[src].add(p[TCP].dport)
            if Raw in p and p[TCP].dport in CLEARTEXT:
                data = bytes(p[Raw].load)
                if b"PASS " in data or b"Authorization: Basic" in data or b"password=" in data:
                    alerts.append(f"Clear-text credentials over {CLEARTEXT[p[TCP].dport]}: {src} -> {p[IP].dst}")
        elif UDP in p:
            proto["UDP"] += 1; dst_ports[p[UDP].dport] += 1
            if p.haslayer(DNSQR):
                q = p[DNSQR].qname.decode(errors="ignore").rstrip("."); dns_q[q] += 1
                if len(q.split(".")[0]) > 30: alerts.append(f"Possible DNS tunnelling/exfiltration from {src}: {q[:50]}...")
        elif ICMP in p: proto["ICMP"] += 1
        else: proto["Other"] += 1
    for src, ports in syn_targets.items():
        if len(ports) > 20: alerts.append(f"Port scan: {src} sent SYN to {len(ports)} different ports")
    return {"total": len(pkts), "proto": proto, "talkers": talkers, "ports": dst_ports, "dns": dns_q,
            "avg_size": sum(sizes) / len(sizes) if sizes else 0, "timeline": timeline, "alerts": list(dict.fromkeys(alerts)),
            "bytes": bytes_by_host}


def bar_chart(title, counter, n=8, label=str):
    items = counter.most_common(n); mx = max((v for _, v in items), default=1)
    rows = "".join(f"<tr><td>{html.escape(label(k))}</td><td><div style='background:#2b7a78;height:16px;width:{int(300 * v / mx)}px'></div></td><td>{v}</td></tr>" for k, v in items)
    return f"<h3>{title}</h3><table>{rows}</table>"


def report(r, out="traffic_report.html"):
    port_label = lambda p: f"{p} ({PORT_NAMES.get(p, '?')})"
    alerts = "".join(f"<li>{html.escape(a)}</li>" for a in r["alerts"]) or "<li>none</li>"
    open(out, "w").write(f"""<html><head><title>Traffic report</title><style>body{{font-family:Arial;margin:30px}}td{{padding:2px 6px}}
    .grid{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}</style></head><body><h1>Network Traffic Analysis</h1>
    <p>{r['total']} packets, average size {r['avg_size']:.0f} bytes</p><h2 style=color:#b00>Alerts</h2><ul>{alerts}</ul>
    <div class=grid><div>{bar_chart('Protocols', r['proto'])}</div><div>{bar_chart('Top talkers (packets)', r['talkers'])}</div>
    <div>{bar_chart('Top destination ports', r['ports'], label=port_label)}</div><div>{bar_chart('Top DNS queries', r['dns'], label=lambda q: q[:40])}</div></div>
    </body></html>""")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Network traffic analyzer")
    ap.add_argument("pcap", nargs="?"); ap.add_argument("--make-sample", action="store_true")
    ap.add_argument("--live", action="store_true"); ap.add_argument("-i", "--iface"); ap.add_argument("-c", "--count", type=int, default=500)
    a = ap.parse_args()
    if a.make_sample: make_sample(); a.pcap = a.pcap or "sample.pcap"
    pkts = sniff(iface=a.iface, count=a.count) if a.live else rdpcap(a.pcap)
    r = analyze(pkts)
    print(f"Packets: {r['total']}  Protocols: {dict(r['proto'])}")
    print("Top talkers:", r["talkers"].most_common(5))
    print("Top ports:", [(f"{p}/{PORT_NAMES.get(p, '?')}", n) for p, n in r["ports"].most_common(6)])
    print("Top DNS:", r["dns"].most_common(5))
    print("\nALERTS:"); [print("  !", x) for x in r["alerts"]]
    print("\nHTML report:", report(r))
