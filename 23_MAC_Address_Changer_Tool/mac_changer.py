#!/usr/bin/env python3
import argparse
import json
import os
import random
import re
import subprocess
import sys

STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "original_mac.json")
MAC_RX = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)


def current_mac(iface):
    try:
        return open(f"/sys/class/net/{iface}/address").read().strip()
    except FileNotFoundError:
        sys.exit(f"[-] Interface {iface} not found. Available: {', '.join(os.listdir('/sys/class/net'))}")


def random_mac():
    first = (random.randint(0, 255) | 0x02) & 0xFE
    return ":".join(f"{b:02x}" for b in [first] + [random.randint(0, 255) for _ in range(5)])


def change(iface, mac, apply):
    cmds = [["ip", "link", "set", "dev", iface, "down"],
            ["ip", "link", "set", "dev", iface, "address", mac],
            ["ip", "link", "set", "dev", iface, "up"]]
    for c in cmds:
        print(("[run] " if apply else "[dry-run] ") + " ".join(c))
        if apply: subprocess.run(c, check=True)
    if apply:
        now = current_mac(iface)
        print(f"[+] MAC is now {now}" if now.lower() == mac.lower() else f"[-] Change failed (still {now})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="MAC address changer (Linux)")
    ap.add_argument("iface"); g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--mac"); g.add_argument("--random", action="store_true"); g.add_argument("--restore", action="store_true")
    ap.add_argument("--apply", action="store_true", help="actually run the commands (needs root)")
    a = ap.parse_args()
    if a.apply and os.geteuid() != 0: sys.exit("[-] --apply requires root (sudo)")
    orig = current_mac(a.iface)
    print(f"Interface {a.iface} current MAC: {orig}")
    saved = json.load(open(STATE)) if os.path.exists(STATE) else {}
    if a.restore:
        if a.iface not in saved: sys.exit("[-] No saved original MAC for this interface")
        new = saved[a.iface]
    else:
        new = random_mac() if a.random else a.mac
        if not MAC_RX.match(new): sys.exit("[-] Invalid MAC format (use aa:bb:cc:dd:ee:ff)")
        if int(new[:2], 16) & 1: sys.exit("[-] First octet is multicast - not allowed for an interface")
        if a.apply and a.iface not in saved:
            saved[a.iface] = orig; json.dump(saved, open(STATE, "w"))
    print(f"Target MAC: {new}")
    change(a.iface, new, a.apply)
