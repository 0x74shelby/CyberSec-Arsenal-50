#!/usr/bin/env python3
import hashlib
import json
import os
import secrets
import time

import bcrypt
from flask import Flask, abort, jsonify, request, send_file

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024
BASE = os.path.dirname(os.path.abspath(__file__))
STORE = os.path.join(BASE, "server_store"); os.makedirs(STORE, exist_ok=True)
META = os.path.join(STORE, "meta.json")
meta = json.load(open(META)) if os.path.exists(META) else {}


def save_meta(): json.dump(meta, open(META, "w"), indent=1)
def audit(msg): open(os.path.join(STORE, "audit.log"), "a").write(f"{time.ctime()} {request.remote_addr} {msg}\n")


def purge():
    for fid in [f for f, m in meta.items() if m["expires"] < time.time() or m["downloads_left"] <= 0]:
        try: os.remove(os.path.join(STORE, fid))
        except FileNotFoundError: pass
        meta.pop(fid); save_meta()


@app.post("/upload")
def upload():
    purge()
    blob = request.files["blob"].read()
    fid = secrets.token_urlsafe(18)
    open(os.path.join(STORE, fid), "wb").write(blob)
    meta[fid] = {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob),
                 "expires": time.time() + int(request.form.get("expire_minutes", 60)) * 60,
                 "downloads_left": int(request.form.get("max_downloads", 1)),
                 "access_hash": bcrypt.hashpw(request.form["access_token"].encode(), bcrypt.gensalt()).decode()}
    save_meta(); audit(f"UPLOAD {fid} {len(blob)}B")
    return jsonify(id=fid, expires=meta[fid]["expires"], downloads=meta[fid]["downloads_left"])


@app.get("/download/<fid>")
def download(fid):
    purge(); m = meta.get(fid)
    if not m: abort(404)
    if not bcrypt.checkpw(request.headers.get("X-Access-Token", "").encode(), m["access_hash"].encode()):
        audit(f"DENIED {fid}"); abort(403)
    m["downloads_left"] -= 1; save_meta(); audit(f"DOWNLOAD {fid} left={m['downloads_left']}")
    resp = send_file(os.path.join(STORE, fid), mimetype="application/octet-stream")
    resp.headers["X-Content-SHA256"] = m["sha256"]
    return resp


@app.get("/info/<fid>")
def info(fid):
    purge(); m = meta.get(fid)
    if not m: abort(404)
    return jsonify(size=m["size"], expires_in=int(m["expires"] - time.time()), downloads_left=m["downloads_left"])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5045)
