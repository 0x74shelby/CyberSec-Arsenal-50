#!/usr/bin/env python3
import sqlite3

from flask import Flask, render_template_string, request

app = Flask(__name__)
DB = ":memory:"
con = sqlite3.connect(DB, check_same_thread=False)
con.executescript("""
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
INSERT INTO users(username,password,role) VALUES ('admin','S3cr3t!Adm1n','administrator'),
 ('alice','alice@123','user'), ('bob','b0bpass','user');
""")

PAGE = """<!doctype html><title>SQLi Demo</title><style>body{font-family:Arial;margin:30px}
.box{display:inline-block;vertical-align:top;width:45%;padding:15px;margin:5px;border-radius:8px}
.bad{background:#ffe5e5}.good{background:#e5ffe9}code{background:#eee;padding:2px}</style>
<h1>SQL Injection: vulnerable vs secure</h1>
<div class="box bad"><h2>Vulnerable login</h2><form method=post action="/vulnerable">
User <input name=username> Pass <input name=password><button>Login</button></form>
<p>Hint: <code>admin' --</code></p></div>
<div class="box good"><h2>Secure login</h2><form method=post action="/secure">
User <input name=username> Pass <input name=password><button>Login</button></form>
<p>Uses parameterised queries</p></div>
{% if query %}<h3>Query executed</h3><pre>{{ query }}</pre>{% endif %}
{% if result %}<h3>Result</h3><pre>{{ result }}</pre>{% endif %}"""


@app.route("/")
def index(): return render_template_string(PAGE)


@app.route("/vulnerable", methods=["POST"])
def vulnerable():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    query = f"SELECT id, username, role FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        rows = con.execute(query).fetchall()
        result = f"LOGGED IN as {rows[0][1]} ({rows[0][2]})\nAll rows returned: {rows}" if rows else "Login failed"
    except sqlite3.Error as e:
        result = f"SQL error (information leak!): {e}"
    return render_template_string(PAGE, query=query, result=result)


@app.route("/secure", methods=["POST"])
def secure():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
    rows = con.execute(query, (u, p)).fetchall()
    result = f"LOGGED IN as {rows[0][1]}" if rows else "Login failed (injection treated as plain text)"
    return render_template_string(PAGE, query=query + f"   params={(u, p)!r}", result=result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5012)
