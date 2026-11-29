#!/usr/bin/env python3
import datetime as dt
import hmac
import secrets
import time
import uuid
from collections import defaultdict
from functools import wraps

import bcrypt
import jwt
from flask import Flask, g, jsonify, request

app = Flask(__name__)
SECRET = secrets.token_hex(32)
ISS, AUD = "bca-auth-server", "bca-api"
USERS = {"alice": {"pw": bcrypt.hashpw(b"alice-pass-123", bcrypt.gensalt()), "role": "user"},
         "admin": {"pw": bcrypt.hashpw(b"admin-pass-456", bcrypt.gensalt()), "role": "admin"}}
CLIENTS = {"reporting-service": {"secret": "s3rv1ce-secret", "scopes": ["read:profile", "read:reports"]}}
revoked, dead_sessions, refresh_store, login_attempts = set(), set(), {}, defaultdict(list)


def make_token(sub, role, scopes, minutes, typ="access", sid=None):
    now = dt.datetime.now(dt.timezone.utc)
    claims = {"sub": sub, "role": role, "scope": " ".join(scopes), "typ": typ, "iss": ISS, "aud": AUD,
              "iat": now, "exp": now + dt.timedelta(minutes=minutes), "jti": str(uuid.uuid4())}
    if sid: claims["sid"] = sid
    return jwt.encode(claims, SECRET, algorithm="HS256"), claims["jti"]


def decode(token, typ="access"):
    c = jwt.decode(token, SECRET, algorithms=["HS256"], audience=AUD, issuer=ISS,
                   options={"require": ["exp", "iat", "jti", "sub"]})
    if c["jti"] in revoked or c.get("sid") in dead_sessions: raise jwt.InvalidTokenError("token revoked")
    if c.get("typ") != typ: raise jwt.InvalidTokenError("wrong token type")
    return c


def require(scope=None, role=None):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "): return jsonify(error="missing bearer token"), 401
            try: g.claims = decode(auth[7:])
            except jwt.ExpiredSignatureError: return jsonify(error="token expired"), 401
            except jwt.InvalidTokenError as e: return jsonify(error=f"invalid token: {e}"), 401
            if scope and scope not in g.claims["scope"].split(): return jsonify(error=f"insufficient scope, need {scope}"), 403
            if role and g.claims["role"] != role: return jsonify(error=f"forbidden, need role {role}"), 403
            return fn(*a, **kw)
        return inner
    return deco


@app.post("/auth/login")
def login():
    ip = request.remote_addr; now = time.time()
    login_attempts[ip] = [t for t in login_attempts[ip] if now - t < 60]
    if len(login_attempts[ip]) >= 5: return jsonify(error="too many attempts, wait 60s"), 429
    login_attempts[ip].append(now)
    body = request.get_json(silent=True) or {}
    u = USERS.get(body.get("username", ""))
    if not u or not bcrypt.checkpw(body.get("password", "").encode(), u["pw"]):
        return jsonify(error="invalid credentials"), 401
    sid = str(uuid.uuid4())
    access, _ = make_token(body["username"], u["role"], ["read:profile"], 15, sid=sid)
    refresh, rjti = make_token(body["username"], u["role"], [], 60 * 24 * 7, "refresh", sid)
    refresh_store[rjti] = body["username"]
    return jsonify(access_token=access, refresh_token=refresh, token_type="Bearer", expires_in=900)


@app.post("/auth/refresh")
def refresh():
    try: c = decode((request.get_json(silent=True) or {}).get("refresh_token", ""), "refresh")
    except jwt.InvalidTokenError as e: return jsonify(error=str(e)), 401
    if c["jti"] not in refresh_store:
        if c.get("sid"): dead_sessions.add(c["sid"])
        return jsonify(error="refresh token reuse detected - session revoked"), 401
    del refresh_store[c["jti"]]
    access, _ = make_token(c["sub"], c["role"], ["read:profile"], 15, sid=c.get("sid"))
    new_refresh, rjti = make_token(c["sub"], c["role"], [], 60 * 24 * 7, "refresh", c.get("sid")); refresh_store[rjti] = c["sub"]
    return jsonify(access_token=access, refresh_token=new_refresh)


@app.post("/auth/logout")
@require()
def logout():
    revoked.add(g.claims["jti"])
    if g.claims.get("sid"): dead_sessions.add(g.claims["sid"])
    return jsonify(message="session revoked")


@app.post("/oauth/token")
def oauth_token():
    f = request.form
    if f.get("grant_type") != "client_credentials": return jsonify(error="unsupported_grant_type"), 400
    cl = CLIENTS.get(f.get("client_id", ""))
    if not cl or not hmac.compare_digest(cl["secret"], f.get("client_secret", "")): return jsonify(error="invalid_client"), 401
    want = f.get("scope", " ".join(cl["scopes"])).split()
    granted = [s for s in want if s in cl["scopes"]]
    tok, _ = make_token(f["client_id"], "service", granted, 30)
    return jsonify(access_token=tok, token_type="Bearer", expires_in=1800, scope=" ".join(granted))


@app.get("/api/profile")
@require(scope="read:profile")
def profile(): return jsonify(user=g.claims["sub"], role=g.claims["role"], scopes=g.claims["scope"])


@app.get("/api/admin/users")
@require(role="admin")
def admin_users(): return jsonify(users=[{"name": n, "role": u["role"]} for n, u in USERS.items()])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5040)
