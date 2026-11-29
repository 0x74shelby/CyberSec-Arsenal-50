#!/usr/bin/env python3
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import api_server

c = api_server.app.test_client()
show = lambda label, r: print(f"{label:<48} -> {r.status_code} {json.dumps(r.get_json())[:110]}")

show("1. GET /api/profile without token", c.get("/api/profile"))
r = c.post("/auth/login", json={"username": "alice", "password": "alice-pass-123"}); show("2. Login as alice", r)
tok = r.get_json()["access_token"]; ref = r.get_json()["refresh_token"]
H = lambda t: {"Authorization": f"Bearer {t}"}
show("3. GET /api/profile with alice token", c.get("/api/profile", headers=H(tok)))
show("4. alice calls admin endpoint", c.get("/api/admin/users", headers=H(tok)))

hdr, payload, sig = tok.split(".")
p = json.loads(base64.urlsafe_b64decode(payload + "=="))
p["role"] = "admin"
forged = hdr + "." + base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") + "." + sig
show("5. Tampered token (role=admin)", c.get("/api/admin/users", headers=H(forged)))
none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
show("6. alg=none attack", c.get("/api/admin/users", headers=H(none_hdr + "." + payload + ".")))

r = c.post("/auth/refresh", json={"refresh_token": ref}); show("7. Refresh token -> new tokens", r)
show("8. Re-use OLD refresh token (stolen)", c.post("/auth/refresh", json={"refresh_token": ref}))
show("9. Logout (revoke access token)", c.post("/auth/logout", headers=H(tok)))
show("10. Use revoked token", c.get("/api/profile", headers=H(tok)))

r = c.post("/auth/login", json={"username": "admin", "password": "admin-pass-456"})
show("11. Admin token -> admin endpoint", c.get("/api/admin/users", headers=H(r.get_json()["access_token"])))
r = c.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": "reporting-service",
                                 "client_secret": "s3rv1ce-secret", "scope": "read:profile write:everything"})
show("12. OAuth2 client credentials (asks extra scope)", r)
for i in range(5): c.post("/auth/login", json={"username": "alice", "password": "wrong"})
show("13. Brute force login -> rate limited", c.post("/auth/login", json={"username": "alice", "password": "x"}))
