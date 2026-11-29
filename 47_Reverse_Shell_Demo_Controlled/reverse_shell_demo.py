#!/usr/bin/env python3
import argparse
import datetime
import getpass
import os
import platform
import socket
import threading
import time

HOST, PORT, TOKEN = "127.0.0.1", 8547, "lab-demo-token"
DEMO_DIR = os.path.dirname(os.path.abspath(__file__))
ACTIONS = {
    "whoami": lambda: getpass.getuser(),
    "hostname": lambda: socket.gethostname(),
    "os": lambda: f"{platform.system()} {platform.release()}",
    "date": lambda: datetime.datetime.now().isoformat(timespec="seconds"),
    "pwd": lambda: os.getcwd(),
    "uptime": lambda: open("/proc/uptime").read().split()[0] + " s" if os.path.exists("/proc/uptime") else "n/a",
    "ls": lambda: "  ".join(sorted(os.listdir(DEMO_DIR))),
    "help": lambda: "allowed: " + ", ".join(ACTIONS),
}


def listener(commands=None, ready=None):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT)); s.listen(1)
    print(f"[listener] waiting for agent to connect back on {HOST}:{PORT}")
    if ready: ready.set()
    c, addr = s.accept(); f = c.makefile("rw")
    if f.readline().strip() != TOKEN: print("[listener] bad token, closing"); return
    print(f"[listener] agent connected from {addr[0]}:{addr[1]}  (type 'help', 'exit')")
    for cmd in (commands or iter(lambda: input("demo-shell> "), None)):
        if commands: print(f"demo-shell> {cmd}")
        f.write(cmd + "\n"); f.flush()
        if cmd == "exit": break
        print(f.readline().rstrip().replace("\\n", "\n"))
    c.close(); s.close()


def agent():
    with socket.create_connection((HOST, PORT)) as c:
        f = c.makefile("rw"); f.write(TOKEN + "\n"); f.flush()
        print(f"[agent] connected to listener {HOST}:{PORT} (visible, allow-listed actions only)")
        for line in f:
            cmd = line.strip()
            if cmd == "exit": break
            fn = ACTIONS.get(cmd)
            out = fn() if fn else f"'{cmd}' is not allowed in this controlled demo (no arbitrary commands)"
            print(f"[agent] request '{cmd}' -> {'executed' if fn else 'REFUSED'}")
            f.write(str(out).replace("\n", "\\n") + "\n"); f.flush()
    print("[agent] session ended, exiting")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Controlled reverse-connection demo")
    ap.add_argument("role", choices=["listener", "agent", "demo"]); a = ap.parse_args()
    if a.role == "listener": listener()
    elif a.role == "agent": agent()
    else:
        ready = threading.Event()
        t = threading.Thread(target=listener, kwargs={"commands": ["whoami", "hostname", "os", "date", "cat /etc/shadow", "rm -rf /", "exit"], "ready": ready})
        t.start(); ready.wait(); time.sleep(0.1); agent(); t.join()
        print("\nDetection tips: look for unexpected OUTBOUND connections (ss -tnp / netstat), unusual parent->child\n"
              "processes (e.g. web server spawning sh), and block egress except to approved destinations.")
