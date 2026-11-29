#!/usr/bin/env python3
import argparse
import ipaddress
import json
import socket

import requests


def local_info(ip: str) -> dict:
    addr = ipaddress.ip_address(ip)
    kind = ("loopback" if addr.is_loopback else "private" if addr.is_private else
            "multicast" if addr.is_multicast else "reserved" if addr.is_reserved else "public")
    try:
        rdns = socket.gethostbyaddr(ip)[0]
    except OSError:
        rdns = "-"
    return {"ip": ip, "version": f"IPv{addr.version}", "type": kind, "reverse_dns": rdns}


def geo_lookup(ip: str) -> dict:
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,"
                         "zip,lat,lon,timezone,isp,org,as,proxy,hosting", timeout=6)
        return r.json()
    except requests.RequestException:
        try:
            return requests.get(f"https://ipinfo.io/{ip}/json", timeout=6).json()
        except requests.RequestException as e:
            return {"error": f"Online lookup failed: {e}"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Find details of an IP address or hostname")
    ap.add_argument("target", nargs="?", help="IP or hostname (default: your public IP)")
    ap.add_argument("--offline", action="store_true", help="skip the online geolocation lookup")
    a = ap.parse_args()
    target = a.target
    if not target:
        target = requests.get("https://api.ipify.org", timeout=6).text
        print(f"Your public IP: {target}")
    ip = socket.gethostbyname(target)
    info = local_info(ip)
    if not a.offline and info["type"] == "public":
        info["geolocation"] = geo_lookup(ip)
    print(json.dumps(info, indent=2))
