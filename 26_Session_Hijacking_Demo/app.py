#!/usr/bin/env python3
import secrets
import time

from flask import Flask, make_response, redirect, request

app = Flask(__name__)
USERS = {"alice": "alice123", "bob": "bob123"}
insecure_sessions, secure_sessions = {}, {}
counter = {"n": 1000}
IDLE = 300


def form(prefix, msg=""):
    return f"""<h2>{prefix} login</h2><p>{msg}</p><form method=post action=/{prefix}/login>
    <input name=u placeholder=user> <input name=p type=password placeholder=pass><button>Login</button></form>
    <p><a href=/{prefix}/profile>Profile</a> | <a href=/>Home</a></p>"""


@app.route("/")
def home():
    return "<h1>Session Hijacking Demo</h1><a href=/insecure/login>Insecure app</a> | <a href=/secure/login>Secure app</a>"


@app.route("/insecure/login", methods=["GET", "POST"])
def ins_login():
    sid = request.args.get("sid") or request.cookies.get("SID")
    if request.method == "POST" and USERS.get(request.form["u"]) == request.form["p"]:
        if not sid:
            counter["n"] += 1; sid = str(counter["n"])
        insecure_sessions[sid] = request.form["u"]
        r = make_response(redirect("/insecure/profile")); r.set_cookie("SID", sid)
        return r
    return form("insecure")


@app.route("/insecure/profile")
def ins_profile():
    sid = request.args.get("sid") or request.cookies.get("SID")
    user = insecure_sessions.get(sid)
    return (f"<h2>Welcome {user}</h2><p>Your session id: {sid}</p><script>document.write('JS can read cookie: '+document.cookie)</script>"
            if user else form("insecure", "Not logged in"))


@app.route("/secure/login", methods=["GET", "POST"])
def sec_login():
    if request.method == "POST" and USERS.get(request.form["u"]) == request.form["p"]:
        old = request.cookies.get("SSID"); secure_sessions.pop(old, None)
        sid = secrets.token_urlsafe(32)
        secure_sessions[sid] = {"user": request.form["u"], "ua": request.headers.get("User-Agent"), "seen": time.time()}
        r = make_response(redirect("/secure/profile"))
        r.set_cookie("SSID", sid, httponly=True, samesite="Strict", secure=False, max_age=IDLE)
        return r
    return form("secure")


@app.route("/secure/profile")
def sec_profile():
    sid = request.cookies.get("SSID"); s = secure_sessions.get(sid)
    if not s: return form("secure", "Not logged in")
    if time.time() - s["seen"] > IDLE:
        secure_sessions.pop(sid); return form("secure", "Session expired")
    if s["ua"] != request.headers.get("User-Agent"):
        secure_sessions.pop(sid); return form("secure", "Session fingerprint mismatch - possible hijack, session killed")
    s["seen"] = time.time()
    return f"<h2>Welcome {s['user']}</h2><p>Session id is random, HttpOnly and not shown to scripts.</p>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5026)
