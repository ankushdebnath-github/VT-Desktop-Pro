"""VT Desktop Pro - check files, links, hashes, IP addresses and domains with VirusTotal.

Run:  py virus_total.py            (or double-click "VT Desktop Pro.pyw")
      py virus_total.py <item>     starts with that item already checked
Needs only Python 3.9 or newer; there is nothing to install.
"""
import ctypes
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

import vt_core as core

APP = "VirusTotal Desktop Pro"
VERSION = "2.0"
HERE = os.path.dirname(os.path.abspath(__file__))

BG, PANEL, FIELD, LINE = "#0f1522", "#182033", "#0b101b", "#2a3550"
TEXT, SOFT, ACCENT, ACCENT_UP = "#e8edf7", "#9aa7c2", "#3d7bfd", "#5a90ff"
COLOURS = {"NO DETECTIONS": "#3ecf8e", "NOT SCANNED": "#8b98b3", "SUSPICIOUS": "#f2b04a",
           "MALICIOUS": "#ff7a59", "CRITICAL": "#ff5168", "": "#8b98b3"}
SAVED_IS_FRESH = 24 * 3600
FOLDER_LIMIT = 500


def score_text(summary):
    return f"{summary['malicious'] + summary['suspicious']} / {summary['total']}"


class VTDesktop(tk.Tk):
    def __init__(self, store=None):
        super().__init__()
        self.withdraw()
        self.store = store or core.Store(old_history=[
            os.path.join(folder, "vt_history.json") for folder in dict.fromkeys((HERE, os.getcwd()))])
        self.api_key = self.store.load_key()
        self.client = None
        self.inbox = queue.Queue()          # the worker thread only talks to the window through this
        self.job = None
        self.last_data = self.summary = None
        self.related_items, self.bulk_items, self.bulk_results = {}, [], {}
        self.unit = max(1.0, self.winfo_fpixels("1i") / 96)

        self.title(f"{APP} {VERSION}")
        width = min(self.px(1240), self.winfo_screenwidth() - 40)
        height = min(self.px(820), self.winfo_screenheight() - 90)
        self.geometry(f"{width}x{height}+{(self.winfo_screenwidth() - width) // 2}+20")
        self.minsize(self.px(900), self.px(600))
        self.configure(bg=BG)
        self.make_style()
        self.make_top()
        self.make_verdict()
        self.make_status()                  # packed before the tabs so it never gets squeezed out
        self.make_tabs()
        self.show_nothing()
        self.fill_history()
        self.show_quota()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda event: self.stop_job())
        self.bind("<Control-l>", lambda event: (self.entry.focus_set(), self.entry.select_range(0, "end")))
        self.deiconify()
        self.after(80, self.read_inbox)

    def px(self, number):
        return int(number * self.unit)

    # ------------------------------------------------------------ look
    def make_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        font = ("Segoe UI", 10)
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=FIELD, bordercolor=LINE,
                        lightcolor=LINE, darkcolor=LINE, troughcolor=FIELD, font=font, focuscolor=ACCENT)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("Panel.TLabel", background=PANEL)
        style.configure("Soft.TLabel", foreground=SOFT)
        style.configure("SoftPanel.TLabel", background=PANEL, foreground=SOFT)
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 15))
        style.configure("Level.TLabel", background=PANEL, font=("Segoe UI Semibold", 19))
        style.configure("Name.TLabel", background=PANEL, font=("Segoe UI Semibold", 11))
        pad = (self.px(12), self.px(6))
        style.configure("TButton", background="#24304a", foreground=TEXT, padding=pad, borderwidth=0,
                        relief="flat", anchor="center")
        style.map("TButton", background=[("disabled", "#1a2235"), ("active", "#314062")],
                  foreground=[("disabled", "#5d6982")])
        style.configure("Main.TButton", background=ACCENT, foreground="#ffffff", font=("Segoe UI Semibold", 10))
        style.map("Main.TButton", background=[("disabled", "#1f3564"), ("active", ACCENT_UP)],
                  foreground=[("disabled", "#8fa3cc")])
        style.configure("TEntry", foreground=TEXT, insertcolor=TEXT, padding=self.px(7))
        style.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
        style.configure("TCheckbutton", background=BG, foreground=TEXT, indicatorbackground=FIELD,
                        indicatorforeground=TEXT)
        style.map("TCheckbutton", background=[("active", BG)],
                  indicatorbackground=[("selected", ACCENT), ("!selected", FIELD)])
        style.configure("TRadiobutton", background=BG, foreground=TEXT, indicatorbackground=FIELD)
        style.map("TRadiobutton", background=[("active", BG)],
                  indicatorbackground=[("selected", ACCENT), ("!selected", FIELD)])
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("TNotebook.Tab", background=BG, foreground=SOFT, padding=(self.px(16), self.px(7)),
                        borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", PANEL)], foreground=[("selected", TEXT)],
                  padding=[("selected", (self.px(16), self.px(7)))],
                  lightcolor=[("selected", ACCENT), ("!selected", BG)],
                  bordercolor=[("selected", LINE), ("!selected", BG)])
        style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=TEXT,
                        rowheight=self.px(26), borderwidth=0)
        style.configure("Treeview.Heading", background="#24304a", foreground=SOFT, padding=self.px(5),
                        relief="flat")
        style.map("Treeview.Heading", background=[("active", "#314062")])
        style.map("Treeview", background=[("selected", "#2b4a8f")], foreground=[("selected", "#ffffff")])
        style.configure("TScrollbar", background="#3a4a70", troughcolor=FIELD, arrowcolor=SOFT, borderwidth=0,
                        gripcount=0)
        style.map("TScrollbar", background=[("disabled", FIELD), ("active", "#41527a")])
        style.configure("TProgressbar", background=ACCENT, troughcolor=FIELD, borderwidth=0,
                        thickness=self.px(6))

    def button(self, parent, text, command, **options):
        side = options.pop("side", "left")
        button = ttk.Button(parent, text=text, command=command, **options)
        button.pack(side=side, padx=(0, self.px(8)) if side == "left" else (self.px(8), 0))
        return button

    def make_top(self):
        gap = self.px(18)
        head = ttk.Frame(self)
        head.pack(fill="x", padx=gap, pady=(self.px(12), self.px(8)))
        ttk.Label(head, text=APP, style="Title.TLabel").pack(side="left")
        self.button(head, "Settings", self.open_settings, side="right")
        self.quota = ttk.Label(head, style="Soft.TLabel")
        self.quota.pack(side="right", padx=self.px(8))

        row = ttk.Frame(self)
        row.pack(fill="x", padx=gap)
        self.stop_button = self.button(row, "Stop", self.stop_job, side="right")
        self.scan_button = self.button(row, "ANALYZE", self.run_scan, side="right", style="Main.TButton")
        self.folder_button = self.button(row, "Folder…", self.select_folder, side="right")
        self.file_button = self.button(row, "File…", self.select_file, side="right")
        self.entry = ttk.Entry(row, font=("Segoe UI", 11))
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda event: self.run_scan())
        self.entry.focus_set()
        ttk.Label(self, text="File path, link, hash, IP address or domain. Links written as hxxp://bad[.]com "
                             "work too.", style="Soft.TLabel").pack(anchor="w", padx=gap, pady=(self.px(4), 0))

    def make_verdict(self):
        card = ttk.Frame(self, style="Panel.TFrame", padding=self.px(14))
        card.pack(fill="x", padx=self.px(18), pady=self.px(12))
        size = self.px(96)
        self.ring = tk.Canvas(card, width=size, height=size, bg=PANEL, highlightthickness=0)
        self.ring.pack(side="left", padx=(0, self.px(18)))
        side = ttk.Frame(card, style="Panel.TFrame")
        side.pack(side="left", fill="both", expand=True)
        self.level = ttk.Label(side, style="Level.TLabel")
        self.level.pack(anchor="w")
        self.name = ttk.Label(side, style="Name.TLabel")
        self.name.pack(anchor="w", fill="x")
        self.advice = ttk.Label(side, style="SoftPanel.TLabel")
        self.advice.pack(anchor="w", fill="x")
        actions = ttk.Frame(side, style="Panel.TFrame")
        actions.pack(anchor="w", pady=(self.px(9), 0))
        self.result_buttons = [
            self.button(actions, "Re-scan now", self.rescan),
            self.button(actions, "Open in browser", self.open_in_browser),
            self.button(actions, "Copy summary", self.copy_summary),
            self.button(actions, "Export PDF", self.export_pdf),
            self.button(actions, "Save CSV", self.save_csv),
            self.button(actions, "Save JSON", self.save_json)]

    def make_status(self):
        bar = ttk.Frame(self)
        bar.pack(side="bottom", fill="x", padx=self.px(18), pady=(0, self.px(10)))
        self.progress = ttk.Progressbar(bar, length=self.px(200), maximum=1.0)
        self.progress.pack(side="right")
        self.status = ttk.Label(bar, text="Ready.", style="Soft.TLabel")
        self.status.pack(side="left", fill="x", expand=True)

    def make_tabs(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=self.px(18), pady=(0, self.px(8)))
        self.pages = {}
        for name in ("Summary", "Detections", "Related", "Bulk check", "History", "Raw JSON"):
            page = ttk.Frame(self.tabs, padding=self.px(10))
            self.tabs.add(page, text=name)
            self.pages[name] = page

        self.summary_box = self.text_area(self.pages["Summary"])
        self.summary_box.tag_configure("name", foreground=SOFT)
        self.summary_box.tag_configure("value", foreground=TEXT)
        self.json_box = self.text_area(self.pages["Raw JSON"], font=("Consolas", 10), wrap="none")

        row = ttk.Frame(self.pages["Detections"])
        row.pack(fill="x", pady=(0, self.px(8)))
        ttk.Label(row, text="Find", style="Soft.TLabel").pack(side="left", padx=(0, self.px(8)))
        self.find = tk.StringVar()
        ttk.Entry(row, textvariable=self.find, width=30).pack(side="left", padx=(0, self.px(14)))
        self.only_flagged = tk.BooleanVar()
        ttk.Checkbutton(row, text="Only engines that flagged it", variable=self.only_flagged,
                        command=self.render_detections).pack(side="left")
        self.find.trace_add("write", lambda *_: self.render_detections())
        self.engine_count = ttk.Label(row, style="Soft.TLabel")
        self.engine_count.pack(side="right")
        self.engine_table = self.table(self.pages["Detections"], [
            ("Engine", 220), ("Verdict", 140), ("Result", 480), ("Engine updated", 130)])

        self.related_bar = ttk.Frame(self.pages["Related"])
        self.related_bar.pack(fill="x", pady=(0, self.px(8)))
        self.related_table = self.table(self.pages["Related"], [
            ("Item", 700), ("Type", 110), ("Detections", 110)])
        self.related_table.bind("<Double-1>", lambda event: self.open_related())
        self.related_table.bind("<Return>", lambda event: self.open_related())

        self.make_bulk(self.pages["Bulk check"])

        row = ttk.Frame(self.pages["History"])
        row.pack(fill="x", pady=(0, self.px(8)))
        ttk.Label(row, text="Find", style="Soft.TLabel").pack(side="left", padx=(0, self.px(8)))
        self.find_history = tk.StringVar()
        ttk.Entry(row, textvariable=self.find_history, width=30).pack(side="left", padx=(0, self.px(14)))
        self.find_history.trace_add("write", lambda *_: self.fill_history())
        ttk.Label(row, text="Double-click opens the saved result. It uses no lookup.",
                  style="Soft.TLabel").pack(side="left")
        self.button(row, "Clear history", self.clear_history, side="right")
        self.history_table = self.table(self.pages["History"], [
            ("When", 160), ("Item", 560), ("Result", 140), ("Detections", 100)])
        self.history_table.bind("<Double-1>", lambda event: self.open_history())
        self.history_table.bind("<Return>", lambda event: self.open_history())

    def make_bulk(self, page):
        row = ttk.Frame(page)
        row.pack(fill="x", pady=(0, self.px(6)))
        self.button(row, "Add files…", self.bulk_files)
        self.button(row, "Add folder…", self.bulk_folder)
        self.button(row, "Load list…", self.bulk_list)
        self.button(row, "Clear", self.bulk_clear)
        self.bulk_start = self.button(row, "Check all", self.run_bulk, side="right", style="Main.TButton")
        self.button(row, "Export CSV", self.bulk_export, side="right")
        self.reuse = tk.BooleanVar(value=True)
        ttk.Checkbutton(row, text="Use saved results from the last 24 hours",
                        variable=self.reuse).pack(side="right", padx=self.px(8))
        ttk.Label(page, style="Soft.TLabel", text="Paste links, hashes, IPs and domains here, or a whole mail or "
                  "log: the app picks them out. Files are only looked up, never uploaded.").pack(anchor="w")
        self.bulk_text = tk.Text(page, height=5, bg=FIELD, fg=TEXT, insertbackground=TEXT, relief="flat",
                                 padx=self.px(8), pady=self.px(6), undo=True, highlightthickness=1,
                                 highlightbackground=LINE, highlightcolor=ACCENT, font=("Consolas", 10))
        self.bulk_text.pack(fill="x", pady=self.px(6))
        self.bulk_table = self.table(page, [("Item", 460), ("Type", 100), ("Result", 140), ("Detections", 100),
                                            ("Details", 300)])
        self.bulk_table.bind("<Double-1>", lambda event: self.open_bulk())
        self.bulk_table.bind("<Return>", lambda event: self.open_bulk())

    def text_area(self, parent, font=("Segoe UI", 10), wrap="word"):
        box = tk.Text(parent, bg=FIELD, fg=TEXT, insertbackground=TEXT, relief="flat", font=font, wrap=wrap,
                      padx=self.px(12), pady=self.px(10), highlightthickness=0, spacing1=self.px(2),
                      spacing3=self.px(2), state="disabled", selectbackground="#2b4a8f")
        bar = ttk.Scrollbar(parent, command=box.yview)
        box.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        if wrap == "none":
            across = ttk.Scrollbar(parent, command=box.xview, orient="horizontal")
            box.configure(xscrollcommand=across.set)
            across.pack(side="bottom", fill="x")
        box.pack(side="left", fill="both", expand=True)
        return box

    def table(self, parent, columns):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        names = [name for name, _ in columns]
        table = ttk.Treeview(frame, columns=names, show="headings", selectmode="browse")
        widest = max(width for _, width in columns)
        for name, width in columns:
            table.heading(name, text=name, anchor="w", command=lambda n=name: self.sort_table(table, n))
            table.column(name, width=self.px(width), minwidth=self.px(60), anchor="w", stretch=width == widest)
        bar = ttk.Scrollbar(frame, command=table.yview)
        table.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        for level, colour in COLOURS.items():
            if level:
                table.tag_configure(level, foreground=colour)
        table.tag_configure("dim", foreground=SOFT)
        table.sorted_by = None
        return table

    @staticmethod
    def sort_table(table, column):
        def key(row):
            value = table.set(row, column)
            first = value.split(" ")[0]
            return (0, float(first), "") if first.isdigit() else (1, 0.0, value.lower())
        backwards = table.sorted_by == (column, False)
        rows = sorted(table.get_children(), key=key, reverse=backwards)
        if column == "When":                # "30 Dec 2026" does not sort as text; row order is by time
            rows = sorted(table.get_children(), key=lambda row: int(row), reverse=not backwards)
        for place, row in enumerate(rows):
            table.move(row, "", place)
        table.sorted_by = (column, backwards)

    # ------------------------------------------------------------ background work
    def start_job(self, work, done):
        """Run work(ctx) outside the window, then done(result) inside it."""
        if self.job:
            self.say("Something is already running. Press Stop first.")
            return False
        ctx = core.Context(lambda text: self.inbox.put(("status", ctx, text)),
                           lambda part: self.inbox.put(("progress", ctx, part)))
        self.job = ctx

        def run():
            try:
                self.inbox.put(("done", ctx, (done, work(ctx))))
            except core.Cancelled:
                self.inbox.put(("failed", ctx, None))
            except core.VTError as problem:
                self.inbox.put(("failed", ctx, problem))
            except Exception as problem:            # nothing may end in silence
                self.inbox.put(("failed", ctx, core.VTError(
                    f"Unexpected problem: {type(problem).__name__}: {problem}")))

        self.busy(True)
        threading.Thread(target=run, daemon=True).start()
        return True

    def read_inbox(self):
        latest = None
        try:
            while True:
                kind, ctx, value = self.inbox.get_nowait()
                if ctx is not self.job:
                    continue
                if kind == "status":
                    self.say(value)
                elif kind == "progress":
                    latest = value
                elif kind == "row":
                    self.bulk_row(*value)
                else:
                    self.job = None
                    latest = 0
                    self.busy(False)
                    if kind == "done":
                        self.say("Ready.")
                        value[0](value[1])
                    elif value is None:
                        self.say("Stopped.")
                    else:
                        self.show_problem(value)
        except queue.Empty:
            pass
        finally:
            if latest is not None:
                self.progress["value"] = latest
            self.show_quota()
            self.after(80, self.read_inbox)

    def busy(self, on):
        for button in (self.scan_button, self.file_button, self.folder_button, self.bulk_start):
            button.state(["disabled" if on else "!disabled"])
        self.stop_button.state(["!disabled" if on else "disabled"])
        for button in self.result_buttons[:1]:
            button.state(["disabled" if on or not self.summary else "!disabled"])

    def stop_job(self):
        if self.job:
            self.say("Stopping…")
            self.job.cancel.set()

    def say(self, text):
        self.status["text"] = text

    def show_problem(self, problem):
        self.say(str(problem).splitlines()[0])
        messagebox.showerror("Could not finish", str(problem), parent=self)
        if problem.code == "auth":
            self.open_settings()

    def show_quota(self):
        self.quota["text"] = f"Lookups today: {self.store.used_today()} of {self.store.settings['per_day']}"

    def ready_client(self):
        if not self.api_key:
            self.open_settings()
            if not self.api_key:
                self.say("An API key is needed first.")
                return None
        per_minute = self.store.settings["per_minute"]
        if not self.client or self.client.api_key != self.api_key:
            self.client = core.VTClient(self.api_key, per_minute, self.store.count_call)
        self.client.per_minute = per_minute
        return self.client

    # ------------------------------------------------------------ one scan
    def select_file(self):
        path = filedialog.askopenfilename(parent=self, title="Select file to scan")
        if path:
            self.put_entry(os.path.normpath(path))
            self.run_scan()

    def select_folder(self):
        self.tabs.select(self.pages["Bulk check"])
        self.bulk_folder()

    def put_entry(self, text):
        self.entry.delete(0, "end")
        self.entry.insert(0, text)

    def run_scan(self):
        asked = self.entry.get().strip()
        if not asked:
            self.say("Type or paste something to check first.")
            return
        client = self.ready_client()
        if not client:
            return

        def work(ctx):
            ctx.status("Looking at the input…")
            target, path = core.classify(asked), None
            if target.kind == "folder":
                return ("folder", target.value, None)
            if target.kind == "path":
                path = target.value
                ctx.status(f"Reading {os.path.basename(path)}…")
                target = core.Target("file", core.hash_file(path, ctx), os.path.basename(path))
            ctx.status("Asking VirusTotal…")
            try:
                return ("found", client.lookup(target, ctx), None)
            except core.VTError as problem:
                if problem.code != "notfound":
                    raise
                return ("unknown", target, path)

        def done(result):
            what, value, path = result
            if what == "found":
                self.process_data(value, asked)
            elif what == "folder":
                self.tabs.select(self.pages["Bulk check"])
                self.add_folder(value)
            else:
                self.offer_to_send(value, path, asked)

        self.start_job(work, done)

    def offer_to_send(self, target, path, asked):
        """VirusTotal does not know the item. Sending it makes it visible to others, so always ask."""
        if target.kind == "file" and not path:
            messagebox.showinfo("Not known", "VirusTotal has never seen this hash.\n\nThat does not mean the file "
                                "is safe. If you have the file itself, choose it with File… to scan it.",
                                parent=self)
            return
        if target.kind in ("domain", "ip"):
            messagebox.showinfo("Not known", f"VirusTotal has nothing about {target.value}.", parent=self)
            return
        if self.store.settings["uploads"] == "never":
            messagebox.showinfo("Not known", "VirusTotal does not know this item yet.\n\nNothing was sent, because "
                                "Settings says never to send new items.", parent=self)
            return
        if path:
            question = (f"VirusTotal has never seen this file:\n\n{os.path.basename(path)}  "
                        f"({core.readable_size(os.path.getsize(path)) if os.path.exists(path) else 'missing'})\n\n"
                        "Upload it for a scan?\n\nImportant: uploaded files can be downloaded by other VirusTotal "
                        "customers, and this cannot be undone. Do not upload company documents, contracts, "
                        "invoices, ID papers or anything with personal data.")
        else:
            question = (f"VirusTotal has never seen this link:\n\n{target.value[:300]}\n\nSend it for a scan?\n\n"
                        "Important: the link becomes visible to others. Do not send private links, such as "
                        "password-reset or shared-document links.")
        if not messagebox.askyesno("Send to VirusTotal?", question, icon="warning", default="no", parent=self):
            self.say("Nothing was sent.")
            return
        client = self.ready_client()
        if client:
            self.start_job(lambda ctx: self.scan_and_wait(client, target, ctx, lambda: (
                client.upload(path, ctx) if path else client.submit_url(target.value, ctx))),
                lambda data: self.after_wait(data, asked))

    @staticmethod
    def scan_and_wait(client, target, ctx, start):
        analysis = start()
        ctx.progress(0)
        if not client.wait_for(analysis, ctx):
            return None
        ctx.status("Getting the result…")
        return client.lookup(target, ctx)

    def after_wait(self, data, asked):
        if data is None:
            messagebox.showinfo("Still scanning", "VirusTotal is still working on it. Press ANALYZE again in a "
                                "few minutes to see the result.", parent=self)
        else:
            self.process_data(data, asked)

    def rescan(self):
        if not self.summary:
            return
        client, target = self.ready_client(), core.target_of(self.summary)
        if client:
            self.start_job(lambda ctx: self.scan_and_wait(client, target, ctx, lambda: client.rescan(target, ctx)),
                           lambda data: self.after_wait(data, target.label))

    def process_data(self, data, asked):
        summary = core.summarise(data)
        self.show_result(data, summary)
        try:
            self.store.remember(asked, data, summary)
        except OSError as problem:
            self.say(f"The result could not be saved in the history: {problem}")
        self.fill_history()

    # ------------------------------------------------------------ showing a result
    def show_nothing(self):
        self.draw_ring(None)
        self.level.configure(text="Nothing checked yet", foreground=TEXT)
        self.name["text"] = "Choose a file or paste a link, hash, IP address or domain above."
        self.advice["text"] = ""
        self.stop_button.state(["disabled"])
        for button in self.result_buttons:
            button.state(["disabled"])

    def show_result(self, data, summary, saved=None):
        self.last_data, self.summary = data, summary
        self.draw_ring(summary)
        self.level.configure(text=summary["level"], foreground=COLOURS[summary["level"]])
        name = summary["title"] if len(summary["title"]) < 110 else summary["title"][:107] + "…"
        self.name["text"] = name + (f"   ·   {summary['label']}" if summary["label"] else "")
        advice = summary["advice"]
        if summary["age_days"] and summary["age_days"] > 30:
            advice += f"\nThis scan is {summary['age_days']} days old. Press Re-scan now for a fresh one."
        if saved:
            advice += f"\nSaved result from {core.when(saved)}."
        self.advice["text"] = advice
        for button in self.result_buttons:
            button.state(["!disabled"])
        self.busy(bool(self.job))
        self.render_summary()
        self.render_detections()
        self.render_json()
        self.reset_related()
        self.tabs.select(self.pages["Summary"])

    def draw_ring(self, summary):
        ring, size, thick = self.ring, self.px(96), self.px(9)
        ring.delete("all")
        box = (thick, thick, size - thick, size - thick)
        ring.create_oval(*box, outline=LINE, width=thick)
        if not summary:
            ring.create_text(size / 2, size / 2, text="?", fill=SOFT, font=("Segoe UI Semibold", 22))
            return
        colour = COLOURS[summary["level"]]
        flagged = summary["malicious"] + summary["suspicious"]
        if summary["total"] and not flagged:
            ring.create_oval(*box, outline=colour, width=thick)
        elif summary["total"]:
            part = max(4, min(359.9, 360 * flagged / summary["total"]))
            ring.create_arc(*box, start=90, extent=-part, style="arc", outline=colour, width=thick)
        ring.create_text(size / 2, size / 2 - self.px(6), text=str(flagged), fill=colour,
                         font=("Segoe UI Semibold", 20))
        ring.create_text(size / 2, size / 2 + self.px(16), text=f"of {summary['total']}", fill=SOFT,
                         font=("Segoe UI", 9))

    @staticmethod
    def fill_text(box, pieces):
        box.configure(state="normal")
        box.delete("1.0", "end")
        for text, tag in pieces:
            box.insert("end", text, tag)
        box.configure(state="disabled")

    def render_summary(self):
        summary = self.summary
        stop = self.px(180)
        self.summary_box.configure(tabs=(stop,))
        self.summary_box.tag_configure("value", lmargin2=stop)
        pieces = [("Detections\t", "name"),
                  (f"{summary['malicious']} malicious, {summary['suspicious']} suspicious, out of "
                   f"{summary['total']} engines\n", "value")]
        for name, value in summary["facts"]:
            pieces += [(name[:28] + "\t", "name"), (value.replace("\n", " ").replace("\t", " ") + "\n", "value")]
        self.fill_text(self.summary_box, pieces)

    def render_detections(self):
        self.engine_table.delete(*self.engine_table.get_children())
        self.engine_table.sorted_by = None
        if not self.summary:
            return
        words, shown = self.find.get().strip().lower(), 0
        for engine, category, result, updated in self.summary["engines"]:
            bad = category in ("malicious", "suspicious")
            if self.only_flagged.get() and not bad or words and words not in f"{engine} {category} {result}".lower():
                continue
            if len(updated) == 8 and updated.isdigit():
                updated = f"{updated[:4]}-{updated[4:6]}-{updated[6:]}"
            tag = {"malicious": "CRITICAL", "suspicious": "SUSPICIOUS", "harmless": "NO DETECTIONS"}.get(category, "dim")
            self.engine_table.insert("", "end", values=(engine, category, result, updated), tags=(tag,))
            shown += 1
        self.engine_count["text"] = f"{shown} of {len(self.summary['engines'])} engines shown"

    def render_json(self):
        self.fill_text(self.json_box, [(json.dumps(self.last_data, indent=2, ensure_ascii=False), "")])

    # ------------------------------------------------------------ related items
    def reset_related(self):
        for child in self.related_bar.winfo_children():
            child.destroy()
        self.related_table.delete(*self.related_table.get_children())
        self.related_items = {}
        for relation, label in core.RELATIONS[self.summary["kind"]]:
            self.button(self.related_bar, label, lambda r=relation, t=label: self.load_related(r, t))
        self.related_note = ttk.Label(self.related_bar, style="Soft.TLabel",
                                      text="Each button uses one lookup. Double-click a row to check it.")
        self.related_note.pack(side="left")

    def load_related(self, relation, label):
        client = self.ready_client()
        if not client:
            return
        summary, target = self.summary, core.target_of(self.summary)

        def done(answer):
            if self.summary is not summary:
                return
            self.related_table.delete(*self.related_table.get_children())
            self.related_items = {}
            rows = core.related_rows(answer, target.kind)
            for kind, value, show, score, bad in rows:
                row = self.related_table.insert("", "end", values=(show, core.KIND_NAMES[kind], score),
                                                tags=("CRITICAL",) if bad else ())
                self.related_items[row] = value
            self.related_note["text"] = f"{label}: {len(rows)} found" + (" (first 20)" if len(rows) == 20 else "")

        def work(ctx):
            ctx.status(f"Asking VirusTotal: {label}…")
            try:
                return client.related(target, relation, ctx)
            except core.VTError as problem:
                if problem.code == "notfound":
                    return {"data": []}
                raise

        self.start_job(work, done)

    def open_related(self):
        chosen = self.related_table.selection()
        if chosen and not self.job:
            self.put_entry(self.related_items[chosen[0]])
            self.run_scan()

    # ------------------------------------------------------------ many at once
    def bulk_files(self):
        self.add_paths(filedialog.askopenfilenames(parent=self, title="Files to check"))

    def bulk_folder(self):
        folder = filedialog.askdirectory(parent=self, title="Folder to check")
        if folder:
            self.add_folder(folder)

    def add_folder(self, folder):
        paths = []
        for place, _, names in os.walk(folder):
            paths += [os.path.join(place, name) for name in names]
            if len(paths) > FOLDER_LIMIT:
                messagebox.showinfo("Large folder", f"Only the first {FOLDER_LIMIT} files were added.", parent=self)
                break
        self.add_paths(paths[:FOLDER_LIMIT])

    def add_paths(self, paths):
        if paths:
            self.add_bulk_text("\n".join(os.path.normpath(path) for path in paths))

    def add_bulk_text(self, text):
        present = self.bulk_text.get("1.0", "end").strip()
        self.bulk_text.delete("1.0", "end")
        self.bulk_text.insert("end", (present + "\n" if present else "") + text + "\n")
        self.bulk_text.see("end")
        self.say(f"{len(self.bulk_text.get('1.0', 'end').strip().splitlines())} lines ready. Press Check all.")

    def bulk_list(self):
        path = filedialog.askopenfilename(parent=self, title="List of items",
                                          filetypes=[("Text or CSV", "*.txt *.csv *.log *.eml"), ("All files", "*.*")])
        if not path:
            return
        try:
            if os.path.getsize(path) > 5 * 1024 * 1024:
                raise core.VTError("That list is larger than 5 MB. Use a smaller one.")
            with open(path, encoding="utf-8-sig", errors="replace") as handle:
                self.add_bulk_text(handle.read())
        except (OSError, core.VTError) as problem:
            messagebox.showerror("Could not read the list", str(problem), parent=self)

    def bulk_clear(self):
        if self.job:
            self.say("Press Stop first.")
            return
        self.bulk_text.delete("1.0", "end")
        self.bulk_table.delete(*self.bulk_table.get_children())
        self.bulk_items, self.bulk_results = [], {}

    def run_bulk(self):
        targets, skipped = core.extract_items(self.bulk_text.get("1.0", "end"))
        if not targets:
            messagebox.showinfo("Nothing to check", "No link, hash, public IP address, domain or existing file was "
                                "found in the text.", parent=self)
            return
        client = self.ready_client()
        if not client:
            return
        reuse, per_minute = self.reuse.get(), client.per_minute
        if len(targets) > per_minute:
            minutes = (len(targets) - 1) // per_minute
            left = max(0, self.store.settings["per_day"] - self.store.used_today())
            question = (f"{len(targets)} items to check" + (f" ({skipped} lines or items skipped)" if skipped else "")
                        + f".\n\nWith {per_minute} lookups a minute this takes up to about {minutes} min. You can "
                        "press Stop at any time and keep what is done.")
            if len(targets) > left:
                question += f"\n\nOnly {left} lookups are left today, so it may not finish."
            if not messagebox.askokcancel("Check all", question, parent=self):
                return
        self.bulk_table.delete(*self.bulk_table.get_children())
        self.bulk_table.sorted_by = None
        self.bulk_items, self.bulk_results = targets, {}
        for number, target in enumerate(targets):
            kind = "File" if target.kind == "path" else core.KIND_NAMES[target.kind]
            self.bulk_table.insert("", "end", iid=str(number), values=(target.label, kind, "waiting", "", ""),
                                   tags=("dim",))
        store = self.store

        def work(ctx):
            for number, target in enumerate(targets):
                ctx.check()
                ctx.status(f"Checking {number + 1} of {len(targets)}: {target.label[:90]}")
                try:
                    if target.kind == "path":
                        target = core.Target("file", core.hash_file(target.value, ctx), target.label)
                    saved = store.recall(target.kind, target.value, SAVED_IS_FRESH) if reuse else None
                    if saved:
                        summary, note = core.summarise(saved[0]), "saved result"
                    else:
                        data = client.lookup(target, ctx)
                        summary, note = core.summarise(data), ""
                        store.remember(target.label, data, summary)
                    self.inbox.put(("row", ctx, (number, summary, note)))
                except core.VTError as problem:
                    if problem.code not in ("notfound", "file", "other"):
                        raise                   # wrong key, no internet, limit used up: no point going on
                    self.inbox.put(("row", ctx, (number, None, "not known to VirusTotal"
                                                 if problem.code == "notfound" else str(problem))))
                except OSError as problem:
                    self.inbox.put(("row", ctx, (number, None, str(problem))))
                ctx.progress((number + 1) / len(targets))
            return len(targets)

        def done(count):
            bad = sum(1 for s in self.bulk_results.values() if s and s["malicious"] + s["suspicious"])
            self.fill_history()
            self.say(f"Finished: {count} checked, {bad} flagged.")

        self.start_job(work, done)

    def bulk_row(self, number, summary, note):
        row = str(number)
        if not self.bulk_table.exists(row):
            return
        self.bulk_results[row] = summary
        if summary:
            details = "  ·  ".join(part for part in (summary["label"], note) if part)
            if summary["kind"] == "file" and not summary["label"] and self.bulk_items[number].kind == "file":
                details = "  ·  ".join(part for part in (summary["title"], note) if part)
            values, tag = (summary["level"], score_text(summary), details), summary["level"]
        else:
            values, tag = ("UNKNOWN" if note.startswith("not known") else "ERROR", "-", note.replace("\n", " ")), "dim"
        self.bulk_table.item(row, values=self.bulk_table.item(row, "values")[:2] + values, tags=(tag,))
        self.bulk_table.see(row)

    def open_bulk(self):
        chosen = self.bulk_table.selection()
        summary = self.bulk_results.get(chosen[0]) if chosen else None
        if summary:
            self.open_saved(summary["kind"], summary["id"])

    def bulk_export(self):
        rows = [self.bulk_table.item(row, "values") for row in self.bulk_table.get_children()]
        if not rows:
            self.say("There is nothing to export yet.")
            return
        self.save_as(".csv", "bulk-check", lambda path: core.write_csv(
            path, ["Item", "Type", "Result", "Detections", "Details"], rows))

    # ------------------------------------------------------------ history
    def fill_history(self):
        self.history_table.delete(*self.history_table.get_children())
        self.history_table.sorted_by = None
        words = self.find_history.get().strip().lower()
        for number in range(len(self.store.history) - 1, -1, -1):
            row = self.store.history[number]
            values = (core.when(row.get("time")), row.get("target", ""), row.get("level", ""), row.get("score", ""))
            if words and words not in " ".join(map(str, values)).lower():
                continue
            self.history_table.insert("", "end", iid=str(number), values=values,
                                      tags=(row.get("level") or "dim",))

    def open_history(self):
        chosen = self.history_table.selection()
        if not chosen:
            return
        row = self.store.history[int(chosen[0])]
        self.put_entry(row.get("target", ""))
        if not self.open_saved(row.get("kind"), row.get("id")):
            self.say("No saved result for this one. Press ANALYZE to check it again.")

    def open_saved(self, kind, ident):
        saved = self.store.recall(kind, ident) if ident else None
        if saved:
            self.show_result(saved[0], core.summarise(saved[0]), saved[1])
        return bool(saved)

    def clear_history(self):
        if self.job:
            self.say("Press Stop first.")
        elif self.store.history and messagebox.askyesno(
                "Clear history", "Delete the whole history and all saved results from this PC?\n\n"
                "This cannot be undone.", icon="warning", default="no", parent=self):
            self.store.clear_history()
            self.fill_history()

    # ------------------------------------------------------------ taking the result elsewhere
    def open_in_browser(self):
        webbrowser.open(self.summary["link"])

    def copy_summary(self):
        self.clipboard_clear()
        self.clipboard_append(core.as_text(self.summary))
        self.say("Summary copied. Paste it in a mail or a ticket.")

    def save_as(self, ending, name, write):
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:60].strip("._") or "report"
        path = filedialog.asksaveasfilename(parent=self, defaultextension=ending, filetypes=[
            (ending[1:].upper(), "*" + ending)], initialfile=f"VT_{safe}_{time.strftime('%Y-%m-%d')}{ending}")
        if not path:
            return
        try:
            write(path)
            self.say(f"Saved: {path}")
        except OSError as problem:
            messagebox.showerror("Could not save", f"{problem.strerror or problem}\n\nIf the file is open in "
                                 "another program, close it and try again.", parent=self)

    def export_pdf(self):
        self.save_as(".pdf", self.summary["title"], lambda path: core.write_pdf(path, self.summary))

    def save_csv(self):
        self.save_as(".csv", self.summary["title"], lambda path: core.write_csv(
            path, ["Engine", "Verdict", "Result", "Engine updated"], self.summary["engines"]))

    def save_json(self):
        def write(path):
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.last_data, handle, indent=4, ensure_ascii=False)
        self.save_as(".json", self.summary["title"], write)

    # ------------------------------------------------------------ settings
    def open_settings(self):
        box = tk.Toplevel(self, bg=BG, padx=self.px(20), pady=self.px(16))
        box.title("Settings")
        box.transient(self)
        box.resizable(False, False)
        settings, gap = self.store.settings, self.px(6)

        ttk.Label(box, text="VirusTotal API key", font=("Segoe UI Semibold", 11)).pack(anchor="w")
        ttk.Label(box, style="Soft.TLabel", text="On virustotal.com: sign in, then your name, then API key.").pack(
            anchor="w")
        key = tk.StringVar(value=self.api_key)
        key_box = ttk.Entry(box, textvariable=key, show="•", width=60)
        key_box.pack(fill="x", pady=gap)
        remember = tk.BooleanVar(value=bool(settings.get("key")))
        if sys.platform == "win32":
            ttk.Checkbutton(box, variable=remember, text="Remember it on this PC (encrypted by Windows, only this "
                                                         "Windows user can read it)").pack(anchor="w")

        ttk.Label(box, text="Limits of the key", font=("Segoe UI Semibold", 11)).pack(anchor="w", pady=(self.px(14), 0))
        ttk.Label(box, text="A free key has 4 a minute and 500 a day.", style="Soft.TLabel").pack(anchor="w")
        row = ttk.Frame(box)
        row.pack(anchor="w", pady=gap)
        numbers = {}
        for name, label in (("per_minute", "Lookups a minute"), ("per_day", "a day")):
            ttk.Label(row, text=label).pack(side="left", padx=(0, self.px(8)))
            numbers[name] = tk.StringVar(value=str(settings[name]))
            ttk.Entry(row, textvariable=numbers[name], width=8).pack(side="left", padx=(0, self.px(18)))

        ttk.Label(box, text="Files and links VirusTotal has never seen", font=("Segoe UI Semibold", 11)).pack(
            anchor="w", pady=(self.px(14), 0))
        uploads = tk.StringVar(value=settings["uploads"])
        ttk.Radiobutton(box, text="Ask me each time before sending", variable=uploads, value="ask").pack(anchor="w")
        ttk.Radiobutton(box, text="Never send anything new (safest for company files)", variable=uploads,
                        value="never").pack(anchor="w")

        def save():
            try:
                chosen = {name: int(value.get()) for name, value in numbers.items()}
                if min(chosen.values()) < 1:
                    raise ValueError
            except ValueError:
                messagebox.showerror("Settings", "The limits must be whole numbers above 0.", parent=box)
                return
            settings.update(chosen, uploads=uploads.get())
            self.api_key = key.get().strip()
            try:
                self.store.save_key(self.api_key if remember.get() else "")
            except OSError as problem:
                messagebox.showerror("Settings", f"The settings could not be saved: {problem}", parent=box)
                return
            self.show_quota()
            box.destroy()

        row = ttk.Frame(box)
        row.pack(fill="x", pady=(self.px(18), 0))
        self.button(row, "Save", save, side="right", style="Main.TButton")
        self.button(row, "Cancel", box.destroy, side="right")
        box.bind("<Return>", lambda event: save())
        box.bind("<Escape>", lambda event: box.destroy())
        box.update_idletasks()
        box.geometry(f"+{self.winfo_rootx() + self.px(160)}+{self.winfo_rooty() + self.px(90)}")
        box.grab_set()
        key_box.focus_set()
        self.settings_box = box
        self.wait_window(box)

    def close(self):
        if self.job:
            self.job.cancel.set()
        self.destroy()


def main():
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # sharp text on scaled screens
        except (AttributeError, OSError):
            pass
    app = VTDesktop()
    items = sys.argv[1:]
    if len(items) == 1:
        app.put_entry(items[0])
        app.after(200, app.run_scan)
    elif items:
        app.tabs.select(app.pages["Bulk check"])
        app.add_bulk_text("\n".join(items))
    elif not app.api_key:
        app.after(200, app.open_settings)
    app.mainloop()


if __name__ == "__main__":
    main()
