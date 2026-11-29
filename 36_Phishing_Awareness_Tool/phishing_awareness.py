#!/usr/bin/env python3
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCORES = os.path.join(HERE, "scores.json")
SCENARIOS = json.load(open(os.path.join(HERE, "scenarios.json")))


def record(name, score, total):
    data = json.load(open(SCORES)) if os.path.exists(SCORES) else []
    data.append({"name": name, "score": score, "total": total, "time": time.ctime()})
    json.dump(data, open(SCORES, "w"), indent=1)


def cli():
    name = input("Your name: "); qs = random.sample(SCENARIOS, len(SCENARIOS)); score = 0
    for i, s in enumerate(qs, 1):
        print(f"\n===== Message {i}/{len(qs)} ({s['channel']}) =====")
        print(f"From: {s['from']}\nSubject: {s['subject']}\n\n{s['body']}\n")
        ans = input("Is this PHISHING (p) or LEGIT (l)? ").strip().lower()[:1]
        correct = (ans == "p") == s["phishing"]
        score += correct
        print(("✔ Correct! " if correct else "✘ Not quite. ") + ("It IS phishing." if s["phishing"] else "It is legitimate."))
        for f in s["flags"]: print("   •", f)
    print(f"\nScore: {score}/{len(qs)}  -  {'Excellent!' if score == len(qs) else 'Review the red flags above.'}")
    record(name, score, len(qs))


def gui():
    import tkinter as tk
    from tkinter import simpledialog
    root = tk.Tk(); root.title("Phishing Awareness Training"); root.geometry("760x560")
    name = simpledialog.askstring("Welcome", "Your name:", parent=root) or "anonymous"
    qs = random.sample(SCENARIOS, len(SCENARIOS)); st = {"i": 0, "score": 0}
    head = tk.Label(root, font=("Arial", 14, "bold")); head.pack(pady=6)
    mail = tk.Text(root, height=14, wrap="word", font=("Arial", 11), bg="#f7f7f7"); mail.pack(fill="x", padx=12)
    fb = tk.Label(root, wraplength=720, justify="left", font=("Arial", 11)); fb.pack(pady=8, padx=12, anchor="w")
    btns = tk.Frame(root); btns.pack()
    def show():
        s = qs[st["i"]]; head.config(text=f"Message {st['i'] + 1}/{len(qs)} - {s['channel']}")
        mail.config(state="normal"); mail.delete("1.0", "end")
        mail.insert("1.0", f"From: {s['from']}\nSubject: {s['subject']}\n\n{s['body']}"); mail.config(state="disabled")
        fb.config(text=""); nxt.config(state="disabled"); bp.config(state="normal"); bl.config(state="normal")
    def answer(is_phish):
        s = qs[st["i"]]; ok = is_phish == s["phishing"]; st["score"] += ok
        fb.config(fg="green" if ok else "red", text=("Correct! " if ok else "Not quite. ") +
                  ("This IS phishing." if s["phishing"] else "This is legitimate.") + "\n" + "\n".join("• " + f for f in s["flags"]))
        bp.config(state="disabled"); bl.config(state="disabled"); nxt.config(state="normal")
    def next_q():
        st["i"] += 1
        if st["i"] < len(qs): return show()
        record(name, st["score"], len(qs))
        head.config(text=f"Finished! Score {st['score']}/{len(qs)}"); fb.config(fg="black", text="Remember: check sender domain, links, urgency, and requests for credentials or payment.")
        for b in (bp, bl, nxt): b.config(state="disabled")
    bp = tk.Button(btns, text="PHISHING", bg="#d33", fg="white", width=14, command=lambda: answer(True)); bp.pack(side="left", padx=6)
    bl = tk.Button(btns, text="LEGIT", bg="#2a2", fg="white", width=14, command=lambda: answer(False)); bl.pack(side="left", padx=6)
    nxt = tk.Button(btns, text="Next →", width=10, command=next_q); nxt.pack(side="left", padx=6)
    show(); root.mainloop()


if __name__ == "__main__":
    cli() if "--cli" in sys.argv else gui()
