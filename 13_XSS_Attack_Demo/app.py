#!/usr/bin/env python3
from flask import Flask, make_response, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)
comments_vuln, comments_safe = [], []

LAYOUT = """<!doctype html><title>XSS Demo</title><style>body{font-family:Arial;margin:30px}
.c{border:1px solid #ccc;padding:6px;margin:4px}</style>
<p><a href="/">Home</a> | <a href="/vuln/search?q=test">Vulnerable</a> | <a href="/safe/search?q=test">Secure</a></p>
{{ body }}"""


def page(body, secure=False):
    resp = make_response(render_template_string(LAYOUT, body=Markup(body)))
    resp.set_cookie("session_id", "demo-secret-cookie-12345", httponly=secure)
    if secure:
        resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'"
    return resp


@app.route("/")
def home():
    return page("<h1>XSS Demo</h1><p>Compare the vulnerable and secure pages using the payloads in app.py</p>")


@app.route("/vuln/search")
def vuln_search():
    q = request.args.get("q", "")
    items = "".join(f"<div class=c>{c}</div>" for c in comments_vuln)
    return page(f"""<h1 style=color:#b00>Vulnerable</h1>
    <form><input name=q value="{q}"><button>Search</button></form><p>You searched for: {q}</p>
    <h3>Guestbook (stored XSS)</h3><form method=post action=/vuln/comment><input name=c size=60><button>Post</button></form>{items}""")


@app.route("/vuln/comment", methods=["POST"])
def vuln_comment():
    comments_vuln.append(request.form.get("c", "")); return vuln_search()


SAFE_TPL = """<h1 style=color:#080>Secure</h1><form><input name=q value="{{ q }}"><button>Search</button></form>
<p>You searched for: {{ q }}</p><h3>Guestbook</h3><form method=post action=/safe/comment><input name=c size=60><button>Post</button></form>
{% for c in comments %}<div class=c>{{ c }}</div>{% endfor %}<p><i>Output is HTML-escaped, cookie is HttpOnly, CSP blocks inline script.</i></p>"""


@app.route("/safe/search")
def safe_search():
    body = render_template_string(SAFE_TPL, q=request.args.get("q", ""), comments=comments_safe)
    return page(body, secure=True)


@app.route("/safe/comment", methods=["POST"])
def safe_comment():
    comments_safe.append(request.form.get("c", "")[:500]); return safe_search()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5013)
