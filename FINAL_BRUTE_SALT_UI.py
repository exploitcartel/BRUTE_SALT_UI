#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import time
from typing import List
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerifyMismatchError
import bcrypt
import hashlib
import base64
import itertools
import string

APP_TITLE = "Salted Hash Cracking Station © exploitcartel"

ph = PasswordHasher()

# -------------------- ALGORITHM DETECTION --------------------

def detect_algorithm(hash_value: str) -> str:
    if hash_value.startswith("$argon2"):
        return "Argon2"
    if hash_value.startswith("$2a$") or hash_value.startswith("$2b$") or hash_value.startswith("$2y$"):
        return "bcrypt"
    if hash_value.startswith("pbkdf2$"):
        return "PBKDF2"
    return "Unknown"

# -------------------- HASH VERIFY (AUTO) --------------------

def verify_hash(hash_value: str, password: str) -> bool:
    if hash_value.startswith("$argon2"):
        ph.verify(hash_value, password)
        return True
    if hash_value.startswith("$2a$") or hash_value.startswith("$2b$") or hash_value.startswith("$2y$"):
        return bcrypt.checkpw(password.encode(), hash_value.encode())
    if hash_value.startswith("pbkdf2$"):
        _, algo, iters, salt, h = hash_value.split("$")
        dk = hashlib.pbkdf2_hmac(
            algo,
            password.encode(),
            base64.b64decode(salt),
            int(iters)
        )
        return base64.b64encode(dk).decode() == h
    raise InvalidHash()

# -------------------- CRACKER THREAD --------------------

class Cracker(threading.Thread):
    def __init__(self, hashes: List[str], wordlist: List[str], case_sensitive: bool,
                 trim_whitespace: bool, log_cb, found_cb, status_cb, stop_event: threading.Event,
                 brute_enable=False, brute_min=1, brute_max=4,
                 use_upper=True, use_lower=True, use_numbers=True, use_special=True):
        super().__init__(daemon=True)
        self.hashes = [h.strip() for h in hashes if h.strip()]
        self.wordlist = wordlist
        self.case_sensitive = case_sensitive
        self.trim_whitespace = trim_whitespace
        self.log_cb = log_cb
        self.found_cb = found_cb
        self.status_cb = status_cb
        self.stop_event = stop_event
        self.brute_enable = brute_enable
        self.brute_min = brute_min
        self.brute_max = brute_max
        self.use_upper = use_upper
        self.use_lower = use_lower
        self.use_numbers = use_numbers
        self.use_special = use_special

    def variants(self, pwd: str):
        if self.case_sensitive:
            return [pwd]
        return list(dict.fromkeys([pwd, pwd.lower(), pwd.upper(), pwd.capitalize()]))

    def generate_charset(self):
        chars = ""
        if self.use_upper:
            chars += string.ascii_uppercase
        if self.use_lower:
            chars += string.ascii_lowercase
        if self.use_numbers:
            chars += string.digits
        if self.use_special:
            chars += string.punctuation
        return chars

    def run(self):
        total_hashes = len(self.hashes)
        self.status_cb(f"Running… ({total_hashes} hashes)")
        tested_total = 0
        start_time = time.time()

        for idx, h in enumerate(self.hashes, start=1):
            if self.stop_event.is_set():
                self.log_cb("Stopped by user.")
                self.status_cb("Stopped.")
                return

            algo_name = detect_algorithm(h)
            self.log_cb(f"[HASH {idx}/{total_hashes}] Target: {h[:60]}… ({algo_name})")
            found = False

            # --- Wordlist attack ---
            for w in self.wordlist:
                if self.stop_event.is_set():
                    self.log_cb("Stopped by user.")
                    self.status_cb("Stopped.")
                    return

                pwd = w.rstrip("\n")
                if self.trim_whitespace:
                    pwd = pwd.strip()
                if not pwd:
                    continue

                for candidate in self.variants(pwd):
                    tested_total += 1
                    try:
                        if verify_hash(h, candidate):
                            self.found_cb(h, candidate, algo_name, "salted")
                            self.log_cb(f"[FOUND] '{candidate}' for hash: {h[:40]}…")
                            found = True
                            break
                    except Exception:
                        pass
                if found:
                    break

            # --- Brute force attack ---
            if self.brute_enable and not found:
                chars = self.generate_charset()
                if chars:
                    self.log_cb(
                        f"[BRUTE] Brute-force ENABLED | charset={len(chars)} | len={self.brute_min}-{self.brute_max}"
                    )
                    for length in range(self.brute_min, self.brute_max + 1):
                        for candidate_tuple in itertools.product(chars, repeat=length):
                            if self.stop_event.is_set():
                                self.log_cb("Stopped by user.")
                                self.status_cb("Stopped.")
                                return

                            candidate = ''.join(candidate_tuple)
                            tested_total += 1
                            self.log_cb(f"[TRY] {tested_total} → '{candidate}'")

                            try:
                                if verify_hash(h, candidate):
                                    self.found_cb(h, candidate, algo_name, "salted")
                                    self.log_cb(f"[FOUND] '{candidate}' for hash: {h[:40]}…")
                                    found = True
                                    break
                            except Exception:
                                pass
                        if found:
                            break

            if not found:
                self.log_cb(f"[NO MATCH] Hash: {h[:60]}…")

            if tested_total % 1000 == 0:
                elapsed = max(time.time() - start_time, 1e-6)
                rate = int(tested_total / elapsed)
                self.status_cb(f"Running… tested={tested_total}, ~{rate}/s")

        elapsed = time.time() - start_time
        self.status_cb(f"Done. Tested={tested_total} in {elapsed:.1f}s")

# -------------------- GUI APP --------------------

class App(tk.Tk):
    # ── palette ──────────────────────────────────────────────
    BG        = "#1a1d2e"   # window background
    PANEL     = "#22263a"   # card / frame background
    BORDER    = "#2e3350"   # subtle border
    ACCENT    = "#3d8ef8"   # neon blue
    ACCENT2   = "#5aa3ff"   # lighter blue for hover hints
    GREEN     = "#00e676"   # found / success
    RED       = "#ff4757"   # stop
    TEXT      = "#dce3f5"   # primary text
    MUTED     = "#7a85a8"   # secondary text
    ENTRY_BG  = "#12152a"   # text widget background
    LOG_FG    = "#4fc3f7"   # log text colour

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1180x700")
        self.minsize(980, 600)
        self.configure(bg=self.BG)

        self.stop_event = threading.Event()
        self.cracker_thread = None
        self.wordlist_memory: List[str] = []

        self._build_style()
        self._build_ui()

    # ── ttk style ─────────────────────────────────────────────
    def _build_style(self):
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except Exception:
            pass

        BG, PANEL, BORDER = self.BG, self.PANEL, self.BORDER
        ACCENT, TEXT, MUTED = self.ACCENT, self.TEXT, self.MUTED

        # base frames / labels
        s.configure("TFrame",       background=BG)
        s.configure("TLabel",       background=BG, foreground=TEXT, font=("Segoe UI", 9))
        s.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))

        # labelframes
        s.configure("Section.TLabelframe",
                    background=PANEL, relief="flat",
                    bordercolor=BORDER, borderwidth=1, padding=10)
        s.configure("Section.TLabelframe.Label",
                    background=PANEL, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"))

        # checkbuttons
        s.configure("TCheckbutton", background=BG, foreground=TEXT, font=("Segoe UI", 9))
        s.map("TCheckbutton", background=[("active", BG)])

        # entries
        s.configure("TEntry", fieldbackground=self.ENTRY_BG,
                    foreground=TEXT, insertcolor=TEXT,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)

        # treeview
        s.configure("Treeview",
                    background=self.ENTRY_BG,
                    fieldbackground=self.ENTRY_BG,
                    foreground=TEXT,
                    rowheight=24,
                    font=("Consolas", 9))
        s.configure("Treeview.Heading",
                    background=PANEL, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"), relief="flat")
        s.map("Treeview", background=[("selected", ACCENT)])

        # scrollbar
        s.configure("Vertical.TScrollbar",
                    background=PANEL, troughcolor=BG,
                    arrowcolor=MUTED, bordercolor=BORDER)

        # buttons
        for name, bg, fg in [
            ("Run.TButton",   self.ACCENT, "white"),
            ("Stop.TButton",  self.RED,    "white"),
            ("Clear.TButton", "#2e3a5c",   TEXT),
            ("Sm.TButton",    PANEL,       ACCENT),
        ]:
            s.configure(name, background=bg, foreground=fg,
                        font=("Segoe UI", 9, "bold"),
                        padding=(14, 7), relief="flat", borderwidth=0)
            s.map(name, background=[("active", self.ACCENT2 if "Run" in name else bg)])

        # status bar label
        s.configure("Status.TLabel",
                    background=BG, foreground=MUTED,
                    font=("Segoe UI", 8))

    # ── helpers ───────────────────────────────────────────────
    def _text_widget(self, parent, height=6):
        t = tk.Text(parent, height=height,
                    bg=self.ENTRY_BG, fg=self.TEXT,
                    insertbackground=self.TEXT,
                    selectbackground=self.ACCENT,
                    relief="flat", bd=0,
                    font=("Consolas", 9),
                    padx=6, pady=4)
        return t

    def _section(self, parent, title):
        f = ttk.LabelFrame(parent, text=title, style="Section.TLabelframe")
        return f

    def _divider(self, parent):
        tk.Frame(parent, height=1, bg=self.BORDER).pack(fill="x", padx=4, pady=2)

    # ── UI build ──────────────────────────────────────────────
    def _build_ui(self):
        # ── top title bar ──
        title_bar = tk.Frame(self, bg=self.PANEL, height=42)
        title_bar.pack(fill="x")
        title_bar.pack_propagate(False)
        tk.Label(title_bar, text="⬡  SALTED HASH CRACKING STATION",
                 bg=self.PANEL, fg=self.ACCENT,
                 font=("Segoe UI", 11, "bold")).pack(side="left", padx=16, pady=10)
        tk.Label(title_bar, text="© exploitcartel",
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="right", padx=16)

        # ── main panes ──
        body = tk.Frame(self, bg=self.BG)
        body.pack(fill="both", expand=True, padx=10, pady=8)

        left  = tk.Frame(body, bg=self.BG)
        right = tk.Frame(body, bg=self.BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0,6))
        right.grid(row=0, column=1, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        # ── HASH INPUT ──
        lf_hash = self._section(left, "  Hash input  (one per line)")
        lf_hash.pack(fill="x", pady=(0,6))
        lf_hash.configure(style="Section.TLabelframe")

        self.hash_text = self._text_widget(lf_hash, height=6)
        self.hash_text.pack(fill="x", padx=2, pady=(0,4))

        detect_row = tk.Frame(lf_hash, bg=self.PANEL)
        detect_row.pack(fill="x", pady=(0,2))
        self.detect_label_var = tk.StringVar(value="Detected: —")
        tk.Label(detect_row, textvariable=self.detect_label_var,
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="left", padx=4)
        ttk.Button(detect_row, text="Identify",
                   style="Sm.TButton",
                   command=self.on_identify).pack(side="left", padx=6)

        # ── WORDLIST ──
        lf_wl = self._section(left, "  Manual wordlist")
        lf_wl.pack(fill="x", pady=(0,6))

        self.wordlist_text = self._text_widget(lf_wl, height=5)
        self.wordlist_text.pack(fill="x", padx=2, pady=(0,4))

        load_row = tk.Frame(lf_wl, bg=self.PANEL)
        load_row.pack(fill="x", pady=(0,2))
        ttk.Button(load_row, text="Load .txt",
                   style="Sm.TButton",
                   command=self.on_load_txt).pack(side="left", padx=4)
        self.loaded_file_var = tk.StringVar(value="no file selected")
        tk.Label(load_row, textvariable=self.loaded_file_var,
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="left", padx=8)

        # ── OPTIONS ──
        opts_row = tk.Frame(left, bg=self.BG)
        opts_row.pack(fill="x", pady=(0,4))
        self.case_sensitive_var = tk.BooleanVar(value=True)
        self.trim_ws_var = tk.BooleanVar(value=True)
        for text, var in [("Case-sensitive", self.case_sensitive_var),
                          ("Trim whitespace", self.trim_ws_var)]:
            cb = tk.Checkbutton(opts_row, text=text, variable=var,
                                bg=self.BG, fg=self.TEXT,
                                selectcolor=self.ENTRY_BG,
                                activebackground=self.BG,
                                activeforeground=self.TEXT,
                                font=("Segoe UI", 9))
            cb.pack(side="left", padx=(0,16))

        # ── BRUTE FORCE ──
        lf_brute = self._section(left, "  Brute force settings")
        lf_brute.pack(fill="x", pady=(0,6))

        brute_top = tk.Frame(lf_brute, bg=self.PANEL)
        brute_top.pack(fill="x", pady=(0,4))
        self.brute_enable_var = tk.BooleanVar(value=False)
        tk.Checkbutton(brute_top, text="Enable brute force",
                       variable=self.brute_enable_var,
                       bg=self.PANEL, fg=self.TEXT,
                       selectcolor=self.ENTRY_BG,
                       activebackground=self.PANEL,
                       activeforeground=self.TEXT,
                       font=("Segoe UI", 9, "bold")).pack(side="left")

        for label, var_name, default in [("Min:", "brute_min", 1), ("Max:", "brute_max", 4)]:
            tk.Label(brute_top, text=label,
                     bg=self.PANEL, fg=self.MUTED,
                     font=("Segoe UI", 9)).pack(side="left", padx=(14,4))
            setattr(self, var_name, tk.IntVar(value=default))
            e = tk.Entry(brute_top, textvariable=getattr(self, var_name),
                         width=5, bg=self.ENTRY_BG, fg=self.TEXT,
                         insertbackground=self.TEXT,
                         relief="flat", bd=4,
                         font=("Consolas", 9))
            e.pack(side="left")

        charset_row = tk.Frame(lf_brute, bg=self.PANEL)
        charset_row.pack(fill="x", pady=(2,0))
        self.use_upper_var   = tk.BooleanVar(value=True)
        self.use_lower_var   = tk.BooleanVar(value=True)
        self.use_numbers_var = tk.BooleanVar(value=True)
        self.use_special_var = tk.BooleanVar(value=True)
        for text, var in [("UPPERCASE", self.use_upper_var),
                          ("lowercase", self.use_lower_var),
                          ("Numbers",   self.use_numbers_var),
                          ("Special Chars", self.use_special_var)]:
            tk.Checkbutton(charset_row, text=text, variable=var,
                           bg=self.PANEL, fg=self.MUTED,
                           selectcolor=self.ENTRY_BG,
                           activebackground=self.PANEL,
                           activeforeground=self.TEXT,
                           font=("Segoe UI", 9)).pack(side="left", padx=(0,10))

        # ── CONTROL BUTTONS ──
        ctrl = tk.Frame(left, bg=self.BG)
        ctrl.pack(fill="x", pady=8)
        ttk.Button(ctrl, text="▶  RUN",  style="Run.TButton",   command=self.on_run).pack(side="left", padx=(0,6))
        ttk.Button(ctrl, text="■  STOP", style="Stop.TButton",  command=self.on_stop).pack(side="left", padx=(0,6))
        ttk.Button(ctrl, text="↺  Clear",style="Clear.TButton", command=self.on_clear).pack(side="left")

        # ── LOG ──
        lf_log = self._section(left, "  Operations log")
        lf_log.pack(fill="both", expand=True, pady=(0,4))

        log_inner = tk.Frame(lf_log, bg=self.PANEL)
        log_inner.pack(fill="both", expand=True)
        self.log_text = tk.Text(log_inner,
                                bg=self.ENTRY_BG, fg=self.LOG_FG,
                                insertbackground=self.TEXT,
                                selectbackground=self.ACCENT,
                                relief="flat", bd=0,
                                font=("Consolas", 8),
                                padx=6, pady=4)
        log_scroll = ttk.Scrollbar(log_inner, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)

        # ── STATUS BAR ──
        self.status_var = tk.StringVar(value="Ready.")
        tk.Label(left, textvariable=self.status_var,
                 bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(anchor="w", padx=2)

        # ── RESULTS ──
        lf_results = self._section(right, "  Results")
        lf_results.pack(fill="both", expand=True)

        tree_inner = tk.Frame(lf_results, bg=self.PANEL)
        tree_inner.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            tree_inner,
            columns=("i","hash","password","algorithm","type"),
            show="headings"
        )
        for c, w in zip(("i","hash","password","algorithm","type"), (36, 340, 190, 110, 80)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w")

        tree_scroll = ttk.Scrollbar(tree_inner, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

        # alternate row colour
        self.tree.tag_configure("odd",  background="#161929")
        self.tree.tag_configure("even", background=self.ENTRY_BG)
        self.tree.tag_configure("found", foreground=self.GREEN)

    def log(self, msg):
        self.log_text.insert("end", msg + "\n")
        self.log_text.see("end")

    def set_status(self, msg):
        self.status_var.set(msg)

    def on_identify(self):
        h = self.hash_text.get("1.0","end").strip()
        t = detect_algorithm(h)
        self.detect_label_var.set(f"Detected: {t}")
        self.log(f"[IDENTIFY] {t}")

    def on_load_txt(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        self.loaded_file_var.set(path)
        with open(path, "r", errors="ignore") as f:
            self.wordlist_memory = [l.strip() for l in f]
        self.log(f"[WORDLIST] Loaded {len(self.wordlist_memory)} words")

    def collect_wordlist(self):
        words = self.wordlist_memory + self.wordlist_text.get("1.0","end").splitlines()
        return [w.strip() for w in words if w.strip()]

    def collect_hashes(self):
        return [l.strip() for l in self.hash_text.get("1.0","end").splitlines() if l.strip()]

    def on_run(self):
        self.stop_event.clear()
        self.log("[START] Cracking initiated.")
        self.cracker_thread = Cracker(
            self.collect_hashes(),
            self.collect_wordlist(),
            self.case_sensitive_var.get(),
            self.trim_ws_var.get(),
            self.log,
            self.on_found,
            self.set_status,
            self.stop_event,
            brute_enable=self.brute_enable_var.get(),
            brute_min=self.brute_min.get(),
            brute_max=self.brute_max.get(),
            use_upper=self.use_upper_var.get(),
            use_lower=self.use_lower_var.get(),
            use_numbers=self.use_numbers_var.get(),
            use_special=self.use_special_var.get()
        )
        self.cracker_thread.start()

    def on_stop(self):
        self.stop_event.set()
        self.log("[STOP] Stop requested.")

    def on_clear(self):
        self.hash_text.delete("1.0","end")
        self.wordlist_text.delete("1.0","end")
        self.log_text.delete("1.0","end")
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.status_var.set("Ready.")

    def on_found(self, h, pwd, algo, typ):
        idx = len(self.tree.get_children()) + 1
        tag = "odd" if idx % 2 else "even"
        self.tree.insert("", "end", values=(idx, h, pwd, algo, typ), tags=(tag, "found"))

# ---------------- MAIN ----------------

if __name__ == "__main__":
    App().mainloop()
