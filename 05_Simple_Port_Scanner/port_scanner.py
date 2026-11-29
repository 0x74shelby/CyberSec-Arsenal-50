#!/usr/bin/env python3
import argparse
import socket
import time
from concurrent.futures import ThreadPoolExecutor


def parse_ports(spec: str):
    ports = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-"); ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def scan_port(host: str, port: int, timeout: float):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        if s.connect_ex((host, port)) != 0:
            return None
        banner = ""
        try:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n" if port in (80, 8080, 8000) else b"\r\n")
            banner = s.recv(100).decode(errors="ignore").strip().splitlines()[0]
        except (OSError, IndexError):
            pass
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"
        return port, service, banner


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="TCP connect port scanner")
    ap.add_argument("target", nargs="?", default="127.0.0.1")
    ap.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,443 or 1-1024")
    ap.add_argument("-t", "--threads", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=0.5)
    a = ap.parse_args()
    ip = socket.gethostbyname(a.target)
    ports = parse_ports(a.ports)
    print(f"Scanning {a.target} ({ip}) - {len(ports)} ports")
    start = time.time()
    with ThreadPoolExecutor(a.threads) as ex:
        results = [r for r in ex.map(lambda p: scan_port(ip, p, a.timeout), ports) if r]
    print(f"\n{'PORT':<8}{'SERVICE':<14}BANNER")
    for port, svc, banner in results:
        print(f"{port:<8}{svc:<14}{banner[:60]}")
    print(f"\n{len(results)} open port(s) found in {time.time() - start:.2f}s")
