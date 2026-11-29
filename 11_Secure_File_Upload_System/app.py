#!/usr/bin/env python3
import hashlib
import os
import secrets

from flask import Flask, abort, render_template_string, request, send_from_directory
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE, "uploads_store")
os.makedirs(UPLOAD_DIR, exist_ok=True)
MAGIC = {
    "png": [b"\x89PNG\r\n\x1a\n"], "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"],
    "gif": [b"GIF87a", b"GIF89a"], "pdf": [b"%PDF-"], "txt": [],
}
DANGEROUS_CONTENT = [b"<?php", b"<script", b"#!/bin/", b"<%@", b"MZ"]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
files_meta = {}

PAGE = """<!doctype html><title>Secure Upload</title>
<h2>Secure File Upload</h2><p>Allowed: {{ allowed }} - max 2 MB</p>
<form method=post enctype=multipart/form-data action="/upload"><input type=file name=file><button>Upload</button></form>
{% if msg %}<p><b>{{ msg }}</b></p>{% endif %}
<h3>Stored files</h3><ul>{% for fid, m in files.items() %}
<li>{{ m.original }} &rarr; <a href="/download/{{ fid }}">{{ fid }}</a> ({{ m.size }} B, sha256 {{ m.sha256[:16] }}...)</li>{% endfor %}</ul>"""


def validate(name: str, data: bytes):
    if not name or "." not in name: return "Missing file extension"
    if name.count(".") > 1: return "Double extensions are not allowed (e.g. shell.php.jpg)"
    ext = name.rsplit(".", 1)[1].lower()
    if ext not in MAGIC: return f"Extension .{ext} is not on the allow-list"
    sigs = MAGIC[ext]
    if sigs and not any(data.startswith(s) for s in sigs): return "File content does not match its extension (magic bytes)"
    if ext == "txt":
        try: data.decode("utf-8")
        except UnicodeDecodeError: return "Text file is not valid UTF-8"
    low = data[:4096].lower()
    for bad in DANGEROUS_CONTENT:
        if bad.lower() in low and not (bad == b"MZ" and not data.startswith(b"MZ")):
            return f"Embedded executable/script content detected ({bad.decode(errors='ignore')})"
    return None


@app.route("/")
def index(): return render_template_string(PAGE, allowed=", ".join(MAGIC), files=files_meta, msg=request.args.get("msg"))


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f: return render_template_string(PAGE, allowed=", ".join(MAGIC), files=files_meta, msg="No file"), 400
    original = secure_filename(f.filename or "")
    data = f.read()
    err = validate(original, data)
    if err:
        app.logger.warning("Rejected upload %r: %s", f.filename, err)
        return render_template_string(PAGE, allowed=", ".join(MAGIC), files=files_meta, msg="REJECTED: " + err), 400
    fid = secrets.token_hex(16) + "." + original.rsplit(".", 1)[1].lower()
    with open(os.path.join(UPLOAD_DIR, fid), "wb") as out: out.write(data)
    os.chmod(os.path.join(UPLOAD_DIR, fid), 0o640)
    files_meta[fid] = {"original": original, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return render_template_string(PAGE, allowed=", ".join(MAGIC), files=files_meta, msg=f"Accepted as {fid}")


@app.route("/download/<fid>")
def download(fid):
    if fid not in files_meta: abort(404)
    resp = send_from_directory(UPLOAD_DIR, fid, as_attachment=True, download_name=files_meta[fid]["original"])
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.errorhandler(413)
def too_big(_): return "REJECTED: file larger than 2 MB", 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5011)
