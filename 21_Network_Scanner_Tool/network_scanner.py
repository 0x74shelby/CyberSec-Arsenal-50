#!/usr/bin/env python3
import argparse
import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

OUI = {"00:50:56": "VMware", "08:00:27": "VirtualBox", "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
       "00:1a:11": "Google", "3c:5a:b4": "Google", "f0:18:98": "Apple", "ac:de:48": "Apple", "00:15:5d": "Hyper-V"}
COMMON_PORTS = [22, 80, 443, 445, 3389, 8080]


def hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except OSError: return "-"


def quick_ports(ip):
    open_ = []
    for p in COMMON_PORTS:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex((ip, p)) == 0: open_.append(p)
    return open_


def arp_scan(cidr, timeout=2, iface=None):
    from scapy.all import ARP, Ether, conf, srp
    if not iface:
        first_host = str(next(ipaddress.ip_network(cidr, strict=False).hosts()))
        iface = conf.route.route(first_host)[0]
    print(f"ARP scanning {cidr} on interface {iface}")
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), timeout=timeout, iface=iface, verbose=False)
    return [(r.psrc, r.hwsrc) for _, r in ans]


def ping(ip):
    flag = "-n" if platform.system() == "Windows" else "-c"
    ok = subprocess.run(["ping", flag, "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    return (ip, "?") if ok else None


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="LAN device discovery")
    ap.add_argument("network", help="e.g. 192.168.1.0/24")
    ap.add_argument("--ping", action="store_true", help="use ping sweep instead of ARP")
    ap.add_argument("--ports", action="store_true", help="also check a few common ports")
    ap.add_argument("-i", "--iface", help="network interface (default: chosen from the routing table)")
    a = ap.parse_args()
    net = ipaddress.ip_network(a.network, strict=False)
    if net.num_addresses > 1024: ap.error("network too large for this demo (max /22)")
    if a.ping:
        with ThreadPoolExecutor(100) as ex:
            hosts = [h for h in ex.map(ping, [str(i) for i in net.hosts()]) if h]
    else:
        try:
            hosts = arp_scan(str(net), iface=a.iface)
        except PermissionError:
            raise SystemExit("ARP scan needs root (sudo) - or use --ping")
    print(f"\n{'IP':<16}{'MAC':<19}{'VENDOR':<14}{'HOSTNAME':<28}{'OPEN PORTS' if a.ports else ''}")
    for ip, mac in sorted(hosts, key=lambda h: ipaddress.ip_address(h[0])):
        vendor = OUI.get(mac[:8].lower(), "-") if mac != "?" else "-"
        ports = ",".join(map(str, quick_ports(ip))) if a.ports else ""
        print(f"{ip:<16}{mac:<19}{vendor:<14}{hostname(ip)[:27]:<28}{ports}")
    print(f"\n{len(hosts)} live host(s) in {net}")
