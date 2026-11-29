#!/usr/bin/env python3
import base64
import hashlib
import io
import secrets
import sqlite3
import time

import bcrypt
import pyotp
import qrcode
from flask import Flask, abort, redirect, render_template_string, request, session

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")
db = sqlite3.connect("mfa_users.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, pw BLOB, totp TEXT, backup TEXT, last_step INTEGER DEFAULT 0, mfa_fails INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)")
for col in ("mfa_fails INTEGER DEFAULT 0", "locked_until REAL DEFAULT 0"):
    try:
        db.execute(f"ALTER TABLE users ADD COLUMN {col}")
    except sqlite3.OperationalError:
        pass
MAX_FAILS, LOCK_SECONDS = 5, 300

BASE = """<!doctype html><title>MFA Demo</title><style>body{font-family:Arial;max-width:560px;margin:40px auto}
input{padding:6px;margin:4px 0;width:100%}button{padding:8px 16px}.err{color:#b00}.ok{color:#080}</style>
<h1>MFA Demo</h1>{% if msg %}<p class="{{cls or 'err'}}">{{msg}}</p>{% endif %}{{ body|safe }}"""


def csrf():
    session.setdefault("csrf", secrets.token_hex(16)); return f"<input type=hidden name=csrf value={session['csrf']}>"


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent, expected = request.form.get("csrf", ""), session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent, expected): abort(400, "CSRF token missing/invalid")


def page(body, msg=None, cls=None): return render_template_string(BASE, body=body, msg=msg, cls=cls)


@app.route("/")
def index():
    if session.get("auth") == "full": return page(f"<p>Welcome <b>{session['user']}</b> - authenticated with 2 factors.</p><a href=/logout>Logout</a>", "Login complete", "ok")
    return page("<p><a href=/register>Register</a> | <a href=/login>Login</a></p>")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form["u"].strip(), request.form["p"]
        if len(p) < 8: return page(form_reg(), "Password must be 8+ chars")
        secret = pyotp.random_base32()
        codes = [secrets.token_hex(4) for _ in range(8)]
        hashed = ",".join(hashlib.sha256(c.encode()).hexdigest() for c in codes)
        try:
            db.execute("INSERT INTO users(name,pw,totp,backup) VALUES(?,?,?,?)", (u, bcrypt.hashpw(p.encode(), bcrypt.gensalt()), secret, hashed)); db.commit()
        except sqlite3.IntegrityError:
            return page(form_reg(), "User exists")
        uri = pyotp.TOTP(secret).provisioning_uri(name=u, issuer_name="BCA-MFA-Demo")
        buf = io.BytesIO(); qrcode.make(uri).save(buf, format="PNG")
        img = base64.b64encode(buf.getvalue()).decode()
        return page(f"""<h3>Step 2: scan with Google/Microsoft Authenticator</h3><img src="data:image/png;base64,{img}" width=220>
        <p>Manual key: <code>{secret}</code></p><h3>Backup codes (shown once - store safely)</h3><pre>{' '.join(codes)}</pre><a href=/login>Continue to login</a>""", "Registered", "ok")
    return page(form_reg())


def form_reg(): return f"<h3>Register</h3><form method=post>{csrf()}<input name=u placeholder=Username><input name=p type=password placeholder='Password (8+)'><button>Register</button></form>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db.execute("SELECT pw FROM users WHERE name=?", (request.form["u"],)).fetchone()
        if row and bcrypt.checkpw(request.form["p"].encode(), row[0]):
            session.clear(); session["user"] = request.form["u"]; session["auth"] = "password"
            return redirect("/mfa")
        time.sleep(0.5)
        return page(form_login(), "Invalid username or password")
    return page(form_login())


def form_login(): return f"<h3>Login - factor 1</h3><form method=post>{csrf()}<input name=u placeholder=Username><input name=p type=password placeholder=Password><button>Next</button></form>"


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    if session.get("auth") != "password": return redirect("/login")
    form = f"<h3>Factor 2 - enter 6-digit code or a backup code</h3><form method=post>{csrf()}<input name=code autocomplete=one-time-code><button>Verify</button></form>"
    if request.method == "POST":
        code = request.form["code"].strip(); u = session["user"]
        secret, backup, last, fails, locked_until = db.execute("SELECT totp, backup, last_step, mfa_fails, locked_until FROM users WHERE name=?", (u,)).fetchone()
        if locked_until > time.time():
            session.clear(); return page(form_login(), "Too many MFA attempts - account locked for 5 minutes")
        totp = pyotp.TOTP(secret); now = int(time.time() // 30)
        if code.isdigit() and len(code) == 6:
            for step in (now - 1, now, now + 1):
                if secrets.compare_digest(totp.at(step * 30), code):
                    if step <= last: return page(form, "Code already used (replay blocked) - wait for the next one")
                    db.execute("UPDATE users SET last_step=?, mfa_fails=0, locked_until=0 WHERE name=?", (step, u)); db.commit()
                    return finish(u)
        h = hashlib.sha256(code.encode()).hexdigest(); codes = backup.split(",")
        if h in codes:
            codes.remove(h); db.execute("UPDATE users SET backup=?, mfa_fails=0, locked_until=0 WHERE name=?", (",".join(codes), u)); db.commit()
            return finish(u, f"Backup code used - {len(codes)} left")
        fails += 1
        if fails >= MAX_FAILS:
            db.execute("UPDATE users SET mfa_fails=0, locked_until=? WHERE name=?", (time.time() + LOCK_SECONDS, u)); db.commit()
            session.clear(); return page(form_login(), "Too many MFA attempts - account locked for 5 minutes")
        db.execute("UPDATE users SET mfa_fails=? WHERE name=?", (fails, u)); db.commit()
        return page(form, "Invalid code")
    return page(form)


def finish(u, note=None):
    session.clear(); session["user"] = u; session["auth"] = "full"
    return page(f"<p>Welcome <b>{u}</b>!</p><a href=/logout>Logout</a>", note or "MFA success", "ok")


@app.route("/logout")
def logout(): session.clear(); return redirect("/")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5039)
