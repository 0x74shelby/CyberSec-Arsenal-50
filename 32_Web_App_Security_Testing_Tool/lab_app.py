#!/usr/bin/env python3
import sqlite3

from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES (1,'Laptop'),(2,'Phone');")
NAV = "<p><a href=/>home</a> <a href=/search>search</a> <a href=/product>product</a> <a href=/feedback>feedback</a> <a href=/safe>safe</a></p>"


@app.route("/")
def index(): return "<h1>Lab App</h1>" + NAV


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return NAV + f"<form action=/search><input name=q></form><p>Results for {q}</p>"


@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    form = NAV + "<form action=/product><input name=id></form>"
    try:
        rows = db.execute(f"SELECT name FROM products WHERE id = {pid}").fetchall()
        return form + "<br>".join(r[0] for r in rows)
    except sqlite3.Error as e:
        return form + f"Database error: sqlite3.OperationalError: {e}", 500


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    msg = request.form.get("comment", "")
    return NAV + f"<form method=post action=/feedback><textarea name=comment></textarea><input name=email></form><div>{msg}</div>"


@app.route("/safe")
def safe():
    q = request.args.get("term", "")
    rows = db.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    return NAV + f"<form action=/safe><input name=term></form><p>{escape(q)}</p>" + "<br>".join(r[0] for r in rows)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5032)
