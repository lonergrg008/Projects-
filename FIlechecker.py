"""File Scanner: storage usage, duplicates, copies, corrupted and fake files.
Run: python file_scanner.py     (optional, better image checks: pip install pillow)
Read-only: it never changes or deletes your files.
"""
import csv, gzip, hashlib, os, queue, re, stat, string, subprocess, sys, threading, time, zipfile
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    from PIL import Image
except ImportError:
    Image = None

CHUNK = 1024 * 1024
WORKERS = 8           # files processed in parallel
SAMPLE = 64 * 1024
SKIP = {"/proc", "/sys", "/dev", "/run"}
ZIPS = {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}
IMAGES = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"}
MAGIC = {
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".png": [b"\x89PNG\r\n\x1a\n"], ".gif": [b"GIF87a", b"GIF89a"],
    ".bmp": [b"BM"], ".webp": [b"RIFF"], ".pdf": [b"%PDF"],
    ".gz": [b"\x1f\x8b"], ".rar": [b"Rar!"], ".7z": [b"7z\xbc\xaf"],
    ".exe": [b"MZ"], ".dll": [b"MZ"],
    ".doc": [b"\xd0\xcf\x11\xe0"], ".xls": [b"\xd0\xcf\x11\xe0"],
    **{e: [b"PK"] for e in ZIPS},
}
COPY_NAME = re.compile(r"( - copy( \(\d+\))?| copy( \d+)?| \(\d+\))$", re.I)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def check(path, size, deep=False):
    """Return 'OK', 'Empty', 'Fake', 'Corrupted', 'Unreadable' or 'Not checked'."""
    ext = os.path.splitext(path)[1].lower()
    if size == 0:
        return "Empty"
    try:
        with open(path, "rb") as f:
            head = f.read(16)
            f.seek(max(0, size - 4096))
            tail = f.read()
        if ext in MAGIC:
            if not any(head.startswith(m) for m in MAGIC[ext]):
                return "Fake"
        elif ext in (".mp4", ".m4a", ".m4v"):
            if head[4:8] != b"ftyp":
                return "Fake"
        else:
            return "Not checked"
        if ext in ZIPS:
            with zipfile.ZipFile(path) as z:
                if any(i.flag_bits & 1 for i in z.infolist()):
                    return "Not checked"      # password protected
                if deep and z.testzip():
                    return "Corrupted"
        elif ext == ".gz" and deep:
            with gzip.open(path) as g:
                while g.read(CHUNK):
                    pass
        elif ext == ".pdf" and b"%%EOF" not in tail:
            return "Corrupted"
        elif ext in IMAGES and Image and deep:
            with Image.open(path) as im:
                im.load()
        elif ext == ".png" and b"IEND" not in tail:
            return "Corrupted"
        elif ext not in IMAGES | {".pdf"}:
            return "Not checked"              # header matches, content untested
        elif ext not in (".pdf", ".png"):
            return "Not checked"
        return "OK"
    except PermissionError:
        return "Unreadable"
    except Exception:
        return "Corrupted"


def file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(CHUNK):
            h.update(block)
    return h.hexdigest()


def sample_hash(f):
    """Cheap fingerprint: only the start and end of the file."""
    h = hashlib.sha256()
    with open(f["path"], "rb") as fh:
        h.update(fh.read(SAMPLE))
        if f["size"] > SAMPLE:
            fh.seek(max(SAMPLE, f["size"] - SAMPLE))
            h.update(fh.read(SAMPLE))
    return h.hexdigest()


def parallel(fn, items, label, report, stop):
    def safe(item):
        if stop.is_set():
            return None
        try:
            return fn(item)
        except OSError:
            return None
    with ThreadPoolExecutor(WORKERS) as pool:
        for i, result in enumerate(pool.map(safe, items)):
            if i % 500 == 0:
                report(f"{label} {i:,} / {len(items):,}")
            yield items[i], result


def find(roots, report, stop):
    files, skipped = [], []
    report(files)                      # the window reads this list while it grows
    pending = list(roots)
    while pending and not stop.is_set():
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for e in entries:
                    try:
                        info = e.stat(follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode):
                            # skip Windows junctions so files aren't counted twice
                            junction = getattr(info, "st_reparse_tag", 0) == 0xA0000003
                            if not junction and e.path not in SKIP:
                                pending.append(e.path)
                        elif stat.S_ISREG(info.st_mode):
                            files.append({"name": e.name, "path": e.path, "size": info.st_size,
                                          "status": "Not scanned", "dup": "",
                                          "copy": "Yes" if COPY_NAME.search(
                                              os.path.splitext(e.name)[0]) else ""})
                            if len(files) % 500 == 0:
                                report(f"Finding files... {len(files):,}")
                    except OSError:
                        skipped.append(e.path)
        except OSError:
            skipped.append(folder)

    return sorted(files, key=lambda x: x["size"], reverse=True), len(skipped)


def analyze(files, report, stop, deep=False):
    """Check file health and find duplicates."""
    for f, status in parallel(lambda f: check(f["path"], f["size"], deep),
                              files, "Checking", report, stop):
        if status:
            f["status"] = status

    # Duplicates: same size, then same start/end, then same full content
    def matching(items, fingerprint, label):
        groups = {}
        for f, key in parallel(fingerprint, items, label, report, stop):
            if key:
                groups.setdefault((f["size"], key), []).append(f)
        return [g for g in groups.values() if len(g) > 1]

    sizes = {}
    for f in files:
        if f["size"]:
            sizes.setdefault(f["size"], []).append(f)
    same_size = [f for g in sizes.values() if len(g) > 1 for f in g]
    likely = [f for g in matching(same_size, sample_hash, "Comparing") for f in g]
    groups = matching(likely, lambda f: file_hash(f["path"]), "Confirming duplicates")
    for n, group in enumerate(groups, 1):
        group.sort(key=lambda f: bool(f["copy"]))  # originals before "- Copy" files
        for i, f in enumerate(group):
            f["dup"] = f"Group {n} ({'duplicate' if i else 'first found'})"


def desktop_path():
    """Find the real Desktop, including OneDrive or renamed ones."""
    home = os.path.expanduser("~")
    try:
        if os.name == "nt":
            import winreg
            key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                return os.path.expandvars(winreg.QueryValueEx(k, "Desktop")[0])
        if sys.platform.startswith("linux"):
            found = subprocess.check_output(["xdg-user-dir", "DESKTOP"], text=True).strip()
            if found and found != home:
                return found
    except (OSError, subprocess.CalledProcessError):
        pass
    return os.path.join(home, "Desktop")


def snapshot(folder):
    state = set()
    for base, _, names in os.walk(folder):
        for name in names:
            try:
                info = os.lstat(os.path.join(base, name))
                state.add((base, name, info.st_size, info.st_mtime_ns))
            except OSError:
                pass
    return state


BG, PANEL, GRID = "#070b14", "#0e1626", "#12263a"
GREEN, CYAN, TEXT = "#39ff88", "#22e5ff", "#c9f7e3"
MONO = "Consolas" if os.name == "nt" else "DejaVu Sans Mono"


LOGO = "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"
ICON = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAEyUlEQVR42uWbS2gdVRjHf3PvzW1iajStNj5iQWMxvha+qvUBioqCRcHqwoXGRRSE+tjpRoWCoOJCFAripi60q6JUJIIgIpVStVCEdiG+W5C+0tjUJmnuzXUx/497cphRXMyZzMlAmLlnkpzv+5/v8f++c25CgdeGzuv/908S3XuAe4EvdicvnSlSxhpL50r00wG2AmcDZ4qetLHElF8AdgCXAeMhJm4ssZX/CHgYeEDv6kA7ZgDcld8GPAbsASb0vl20ALWSla9J+a3AmMa3yRrqIYQoE4CaVvgp4BmNHQU+1vNCzACY8k8Dm53xCeCwVr8TaxC0wDYGvOKluh2hhWmU4Pdt4GLgDWAImNO7I8CukOZfhgvYfFuk/LwT7PYAkyHNPzQA5vc3AU9KSdcCv/HocHQAmGIvOOkvcWTYq3snRgBs9UeBTc5YR/dZ4KfYAQB4FFgBtBz6a/n/SMwAWFS/L8fPjwGnYwYgAa4GRrx5TdmpsohZLdD/HwVu/Jf5WmXx8UYAABaAJ4ATCnZ57LA0Tl7k1ZJyY8CFwCGNzysrWCwYKMP/Q/nc7WJ99wCnNPannm3+84A+ARAdEdqo++XAej2f8FZ7CFgTKxO80/HzASfqm9+3tfqjMQKwDrjSmcuU+8sBwCxhQ4wAXAf0O7wfB4DEU/huxyKiAeD6nOg+5bBDk+FmWUsnJCEqeqIrcsx60iM/LdLdoEdCM8KiJ1qbM/433U6QK8fjwFlOsVR5AFZ5FmCucNrhBG65vM4rlysPwID3ueMEuklvzEDaTLd3WHkA8sy4L6P+N1nWA9eGsoKiJ8jj9qvVBMn63TknEyxUHYDpnPEh4GDOuz+UDsdjcIHJHEu4yHEBY4S22t8Bd5BumVUegN9yAt2wUuFJ573JcgB4SFYwXHUA9ucExQs098/O6iek+4IPApeIQt9SdQD2eorbfVDl7wGVxibH+aSts5aTESoNwNfA73T3AMzcm8ClihGH6LbK7MCEyXVNDEFwi1flGRAjep4Cjudwh7VVB+Aq0h2f90gbsG0vE/SLEluHyHeV1VUH4DjwoVLeZyzu/q6Sz8+QNkmzUuaKqgNwGPgReBk4R0HR8v1K0mZoW2NH/4M9VhIAgK90v1W5fV6fewVCUwCczIgBszEAMOEVQW77u6k4MCtLmGPxpumxGKrB74HdXnHTcWhwv/oDPRlx4JeqA2BB7/0cRthQoJsVAFMeAPuqDoClve2ixXWvxO2Rsi3JMu3JtSuGfkBdK/xaRpRvOkFxXinR5PqV9OBU5YNgW/NsB3ay+AB0U+A0SM8LtrzgOR0DAO71vEhRw4kBp3SfEQBmIR/EwgOs3K2rPzDuuEJDFlBTCrTts0+AbwlwbiCkBbSl8KfAcyw+Kt+rBgnKBK+GYoWhXaAlEN4FXqR7YqwmLrBSyv+QkTEKuco4LG0gvKkq8DYFwz7gc+AduhslxAiAgdAUQZoB7gfeBr4MXRCV+ZUZM+9+EaKdGbUAscUAnyQBnKtM0CxDiNoSsIBhBcNlBYCZ+SBpc3TZAeB2fW0PoDejIRItAGb+N8gFEtKvyi4LC7A9ghGlv0GNr1kOFmDUtw94C7hLYzOku8JBOUCZLjAnFmjc/1nS7nGQMwHu9Q+4ORyOGHe8fAAAAABJRU5ErkJggg=="


class App(tk.Tk):
    COLS = ("name", "size", "share", "status", "dup", "copy", "path")
    HEADS = ("Name", "Size", "% of total", "Status", "Duplicate", "Copy name", "Location")

    def __init__(self):
        super().__init__()
        self.title("File Scanner")
        self.geometry("1100x600")
        self.files, self.total = [], 0
        self.q, self.stop = queue.Queue(), threading.Event()
        self.theme()
        self.logo = tk.PhotoImage(data=LOGO)
        self.icon = tk.PhotoImage(data=ICON)
        self.iconphoto(True, self.icon)
        self.header = tk.Canvas(self, height=100, bg=BG, highlightthickness=0)
        self.header.pack(fill="x")
        self.header.bind("<Configure>", lambda e: self.banner())
        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        self.buttons = []
        for text, cmd in (("Desktop", self.load_desktop), ("Scan folder", self.pick), ("Scan whole device", self.load_all),
                          ("Check shown files", self.run_checks), ("Export CSV", self.export)):
            b = ttk.Button(bar, text=text, command=cmd)
            b.pack(side="left", padx=3)
            self.buttons.append(b)
        ttk.Button(bar, text="Stop", command=self.stop.set).pack(side="left", padx=3)
        self.deep = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Deep check (slow)", variable=self.deep).pack(side="left", padx=8)
        self.rows, self.top, self.ticks, self.skipped = [], 0, 0, 0
        self.view = ttk.Combobox(bar, state="readonly", width=16, values=[
            "All", "Duplicates", "Copies", "Corrupted", "Fake", "Empty", "Unreadable"])
        self.view.set("All")
        self.view.bind("<<ComboboxSelected>>", lambda e: self.show(reset=True))
        self.view.pack(side="right")
        search = ttk.Frame(self, padding=(8, 0))
        search.pack(fill="x")
        ttk.Label(search, text="Search:").pack(side="left")
        self.query, self.search_job = tk.StringVar(), None
        ttk.Entry(search, textvariable=self.query).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(search, text="Clear", command=lambda: self.query.set("")).pack(side="left")
        self.query.trace_add("write", self.typed)
        self.summary = ttk.Label(self, text="Choose a folder to start.", padding=8)
        self.summary.pack(fill="x")
        box = ttk.Frame(self)
        box.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(box, columns=self.COLS, show="headings")
        for col, head, width in zip(self.COLS, self.HEADS, (200, 90, 100, 130, 200, 100, 400)):
            self.tree.heading(col, text=head)
            self.tree.column(col, width=width, stretch=col == "path")
        self.sb = ttk.Scrollbar(box, command=self.scroll)
        self.sb.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", self.open_folder)
        self.tree.bind("<Configure>", lambda e: self.draw())
        self.tree.bind("<MouseWheel>", lambda e: self.move(-3 if e.delta > 0 else 3))
        self.tree.bind("<Button-4>", lambda e: self.move(-3))
        self.tree.bind("<Button-5>", lambda e: self.move(3))
        self.bind("<Prior>", lambda e: self.move(-20))
        self.bind("<Next>", lambda e: self.move(20))
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(100, self.poll)
        self.desktop = desktop_path()
        self.busy, self.watching, self.seen = False, False, set()
        self.after(200, self.load_all)            # load every file on launch
        self.after(5000, self.watch)

    def load_desktop(self):
        if os.path.isdir(self.desktop):
            self.start([self.desktop])
        else:
            self.summary.config(text="Desktop not found. Use Scan folder.")

    def watch(self):
        """Rescan when a Desktop file is added, removed or changed."""
        if self.watching and not self.busy and snapshot(self.desktop) != self.seen:
            self.load_desktop()
        self.after(5000, self.watch)

    def theme(self):
        self.configure(bg=BG)
        st = ttk.Style(self)
        st.theme_use("clam")              # the only built-in theme that recolours fully
        st.configure(".", background=BG, foreground=TEXT, font=(MONO, 10),
                     fieldbackground=PANEL, bordercolor=GRID, lightcolor=GRID,
                     darkcolor=GRID, troughcolor=BG, insertcolor=GREEN, arrowcolor=CYAN)
        st.configure("TButton", background=PANEL, foreground=CYAN, padding=(10, 4))
        st.map("TButton", background=[("active", GRID)],
               foreground=[("disabled", "#4a5d70"), ("active", GREEN)])
        st.map("TCheckbutton", background=[("active", BG)])
        st.map("TCombobox", fieldbackground=[("readonly", PANEL)],
               foreground=[("readonly", GREEN)])
        st.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                     foreground=TEXT, rowheight=24)
        st.map("Treeview", background=[("selected", "#155e75")])
        st.configure("Treeview.Heading", background=GRID, foreground=GREEN,
                     font=(MONO, 10, "bold"))
        st.map("Treeview.Heading", background=[("active", GRID)])
        self.option_add("*TCombobox*Listbox.background", PANEL)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)

    def banner(self):
        """Grid background, title and the live file counter."""
        c, w = self.header, self.header.winfo_width()
        c.delete("all")
        for x in range(0, w, 25):
            c.create_line(x, 0, x, 100, fill=GRID)
        for y in range(0, 101, 25):
            c.create_line(0, y, w, y, fill=GRID)
        c.create_image(42, 49, image=self.logo)
        c.create_text(80, 36, anchor="w", text=">_ FILE SCANNER", fill=GREEN,
                      font=(MONO, 22, "bold"))
        c.create_text(82, 70, anchor="w", text="[ system file analysis ]", fill=CYAN,
                      font=(MONO, 11))
        c.create_text(w - 20, 24, anchor="e", text="TOTAL FILES", fill=CYAN,
                      font=(MONO, 11, "bold"))
        c.create_text(w - 20, 62, anchor="e", fill=GREEN, font=(MONO, 30, "bold"),
                      text=f"{len(getattr(self, 'files', [])):,}")
        c.create_line(0, 98, w, 98, fill=CYAN, width=2)

    def close(self):
        self.stop.set()            # tell the workers to quit before the window goes
        self.destroy()

    def pick(self):
        if folder := filedialog.askdirectory():
            self.start([folder])

    def load_all(self):
        if os.name == "nt":
            roots = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
        else:
            roots = ["/"]
        self.start(roots)

    def typed(self, *_):
        if self.search_job:
            self.after_cancel(self.search_job)     # wait until typing pauses
        self.search_job = self.after(300, lambda: self.show(reset=True))

    def run_checks(self):
        if self.rows and not self.busy:
            self.start(None, list(self.rows))

    def start(self, roots, targets=None):
        self.stop.clear()
        self.busy = True
        if roots:
            self.watching = roots == [self.desktop]
        if roots and self.watching:
            self.seen = snapshot(self.desktop)
        for b in self.buttons:
            b.state(["disabled"])

        deep, began = self.deep.get(), time.time()
        if targets:
            for f in self.files:
                f["dup"] = ""

        def work():
            def report(m):
                self.q.put(("msg" if isinstance(m, str) else "list", m))
            try:
                if targets:
                    analyze(targets, report, self.stop, deep)
                    result = self.files, self.skipped
                else:
                    result = find(roots, report, self.stop)
                self.q.put(("done", (*result, time.time() - began)))
            except Exception as e:
                self.q.put(("error", str(e)))
        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        while not self.q.empty():
            kind, data = self.q.get()
            if kind == "msg":
                self.summary.config(text=data)
                continue
            if kind == "list":
                self.files, self.total, self.top = data, 0, 0
                self.show()
                continue
            self.busy = False
            for b in self.buttons:
                b.state(["!disabled"])
            if kind == "error":
                self.summary.config(text=f"Scan failed: {data}")
                continue
            self.files, skipped, seconds = data
            self.skipped = skipped
            self.total = sum(f["size"] for f in self.files)
            wasted = sum(f["size"] for f in self.files if "(duplicate)" in f["dup"])
            n = lambda s: sum(f["status"] == s for f in self.files)
            self.summary.config(text=(
                f"{'STOPPED (partial). ' if self.stop.is_set() else ''}"
                f"Total files: {len(self.files):,} | Storage: {human(self.total)} | "
                f"Duplicates: {sum('(duplicate)' in f['dup'] for f in self.files):,} "
                f"({human(wasted)} wasted) | Corrupted: {n('Corrupted'):,} | "
                f"Fake: {n('Fake'):,} | Skipped (no access): {skipped:,} | {seconds:.1f} s"))
            self.show()
        self.ticks += 1
        if self.busy and self.ticks % (15 if self.query.get() else 5) == 0:     # refresh the live list
            self.show()
        self.after(100, self.poll)

    def show(self, reset=False):
        v = self.view.get()
        if v == "All":
            self.rows = self.files
        else:
            self.rows = [f for f in self.files
                         if (v == "Duplicates" and f["dup"])
                         or (v == "Copies" and f["copy"]) or f["status"] == v]
        words = self.query.get().lower().split()
        if words:                      # every word must be in the name or location
            self.rows = [f for f in self.rows
                         if all(w in f["path"].lower() for w in words)]
        if v == "Duplicates":
            self.rows = list(self.rows)
            self.rows.sort(key=lambda f: int(f["dup"].split()[1]))
        if reset:
            self.top = 0
        self.draw()

    def visible(self):
        line = ttk.Style().lookup("Treeview", "rowheight") or 20
        return max(1, (self.tree.winfo_height() - 25) // int(line))

    def move(self, step):
        self.top += step
        self.draw()
        return "break"

    def scroll(self, action, value, unit=None):
        if action == "moveto":
            self.top = int(float(value) * len(self.rows))
        else:
            self.top += int(value) * (self.visible() if unit == "pages" else 1)
        self.draw()

    def draw(self):
        count, total = self.visible(), len(self.rows)
        self.top = max(0, min(self.top, total - count))
        part = self.rows[self.top:self.top + count]
        items = list(self.tree.get_children())
        while len(items) < len(part):
            items.append(self.tree.insert("", "end"))
        if len(items) > len(part):
            self.tree.delete(*items[len(part):])
        for item, f in zip(items, part):
            share = f"{100 * f['size'] / self.total:.2f}" if self.total else "-"
            self.tree.item(item, values=(f["name"], human(f["size"]), share,
                           f["status"], f["dup"], f["copy"], f["path"]))
        if total:
            self.sb.set(self.top / total, min(1, (self.top + count) / total))
        else:
            self.sb.set(0, 1)
        self.title(f"File Scanner - {total:,} of {len(self.files):,} files shown")
        self.banner()

    def open_folder(self, _):
        if not self.tree.selection():
            return
        folder = os.path.dirname(str(self.tree.item(self.tree.selection()[0], "values")[6]))
        if os.name == "nt":
            os.startfile(folder)
        else:
            subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", folder])

    def export(self):
        if not self.files:
            return
        if out := filedialog.asksaveasfilename(defaultextension=".csv"):
            with open(out, "w", newline="", encoding="utf-8-sig", errors="replace") as f:
                w = csv.DictWriter(f, ["name", "size", "status", "dup", "copy", "path"])
                w.writeheader()
                w.writerows(self.files)


if __name__ == "__main__":
    app = App()
    try:
        app.mainloop()
    except KeyboardInterrupt:      # Ctrl+C in the terminal
        pass
    finally:
        app.stop.set()