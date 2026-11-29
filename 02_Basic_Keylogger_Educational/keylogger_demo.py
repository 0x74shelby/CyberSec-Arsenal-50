#!/usr/bin/env python3
import datetime
import tkinter as tk
from tkinter import messagebox, scrolledtext

LOG_FILE = "keystrokes_demo.log"


class KeyloggerDemo:
    def __init__(self, root):
        self.root = root
        root.title("Keylogger Demo - captures this window only")
        root.geometry("720x480")
        tk.Label(root, text="RECORDING keystrokes typed in the box below (this window only)",
                 fg="white", bg="#b00020", font=("Arial", 12, "bold")).pack(fill="x")
        tk.Label(root, text="Type here:").pack(anchor="w", padx=8, pady=(8, 0))
        self.entry = tk.Text(root, height=6, font=("Courier", 12))
        self.entry.pack(fill="x", padx=8)
        self.entry.bind("<Key>", self.on_key)
        tk.Label(root, text="Captured events (what a keylogger would see):").pack(anchor="w", padx=8, pady=(8, 0))
        self.view = scrolledtext.ScrolledText(root, height=10, font=("Courier", 10), state="disabled")
        self.view.pack(fill="both", expand=True, padx=8)
        frm = tk.Frame(root); frm.pack(pady=6)
        tk.Button(frm, text="Save log", command=self.save).pack(side="left", padx=4)
        tk.Button(frm, text="Clear", command=self.clear).pack(side="left", padx=4)
        tk.Button(frm, text="Defence tips", command=self.tips).pack(side="left", padx=4)
        self.buffer = []

    def on_key(self, event):
        ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        key = event.char if event.char and event.char.isprintable() else f"<{event.keysym}>"
        line = f"{ts}  keysym={event.keysym:<12} char={key!r}"
        self.buffer.append((ts, key))
        self.view.configure(state="normal"); self.view.insert("end", line + "\n")
        self.view.see("end"); self.view.configure(state="disabled")

    def reconstructed(self):
        out = []
        for _, k in self.buffer:
            if k == "<BackSpace>":
                if out: out.pop()
            elif k == "<Return>": out.append("\n")
            elif k == "<space>": out.append(" ")
            elif not k.startswith("<"): out.append(k)
        return "".join(out)

    def save(self):
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"--- session {datetime.datetime.now()} ---\n")
            for ts, k in self.buffer: f.write(f"{ts} {k}\n")
            f.write(f"Reconstructed text: {self.reconstructed()!r}\n")
        messagebox.showinfo("Saved", f"Log appended to {LOG_FILE}")

    def clear(self):
        self.buffer.clear()
        self.view.configure(state="normal"); self.view.delete("1.0", "end"); self.view.configure(state="disabled")

    def tips(self):
        messagebox.showinfo("How to defend against keyloggers",
            "- Keep OS and antivirus/EDR up to date\n- Review startup items & running processes\n"
            "- Use a password manager (autofill, no typing)\n- Enable MFA so a stolen password is not enough\n"
            "- Use on-screen keyboards for sensitive input on untrusted PCs\n- Never install software from unknown sources")


if __name__ == "__main__":
    root = tk.Tk(); root.withdraw()
    if messagebox.askyesno("Consent", "This demo records keys typed into its own window and saves them "
                           "to a local file. Continue?"):
        root.deiconify(); KeyloggerDemo(root); root.mainloop()
