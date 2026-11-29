#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import json
import os
import stat
import time

DB = "baseline.json"
KEY = os.environ.get("FIC_KEY", "change-this-secret").encode()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


def snapshot(root):
    snap = {}
    for d, _, files in os.walk(root):
        for name in files:
            p = os.path.join(d, name)
            if os.path.abspath(p) == os.path.abspath(DB): continue
            st = os.stat(p)
            snap[os.path.relpath(p, root)] = {"sha256": sha256(p), "size": st.st_size,
                                             "mode": stat.filemode(st.st_mode), "mtime": int(st.st_mtime)}
    return snap


def sign(data): return hmac.new(KEY, json.dumps(data, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def save_baseline(root):
    snap = snapshot(root)
    json.dump({"root": os.path.abspath(root), "files": snap, "hmac": sign(snap)}, open(DB, "w"), indent=1)
    print(f"[+] Baseline saved: {len(snap)} files -> {DB}")


def check(root, quiet=False):
    base = json.load(open(DB))
    if not hmac.compare_digest(base["hmac"], sign(base["files"])):
        print("[!!] Baseline file itself was tampered with (HMAC mismatch)!"); return 1
    old, new = base["files"], snapshot(root)
    changes = []
    for p in sorted(set(old) | set(new)):
        if p not in new: changes.append(("DELETED", p, ""))
        elif p not in old: changes.append(("ADDED", p, new[p]["sha256"][:16]))
        elif old[p]["sha256"] != new[p]["sha256"]: changes.append(("MODIFIED", p, f"{old[p]['sha256'][:12]} -> {new[p]['sha256'][:12]}"))
        elif old[p]["mode"] != new[p]["mode"]: changes.append(("PERMS", p, f"{old[p]['mode']} -> {new[p]['mode']}"))
    for kind, p, info in changes: print(f"[{kind:<8}] {p}  {info}")
    if not changes and not quiet: print(f"[OK] {len(new)} files unchanged")
    return len(changes)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="File integrity checker")
    ap.add_argument("mode", choices=["baseline", "check", "watch"]); ap.add_argument("dir")
    ap.add_argument("-i", "--interval", type=int, default=5)
    a = ap.parse_args()
    if a.mode == "baseline": save_baseline(a.dir)
    elif a.mode == "check": check(a.dir)
    else:
        print(f"Watching {a.dir} every {a.interval}s (Ctrl+C to stop)")
        while True:
            if check(a.dir, quiet=True): print(time.strftime("  ^ detected at %H:%M:%S"))
            time.sleep(a.interval)
