import math
import re
import secrets
import string
import tkinter as tk

BG, PANEL, GRID = "#0b0003", "#220008", "#3a000e"
RED, HOT, TEXT, DIM = "#ff1744", "#ff6b81", "#ffe3e8", "#a34a5a"
FONT = "Consolas"

LEVELS = [
    (20, "VERY VERY WEAK", "#b00020"),
    (28, "VERY WEAK", "#d5002b"),
    (36, "WEAK", "#ff1744"),
    (60, "MEDIUM", "#ff4563"),
    (80, "STRONG", "#ff7a90"),
    (100, "VERY STRONG", "#ffb3bf"),
    (math.inf, "VERY VERY STRONG", "#ffffff"),
]
COMMON = ["password", "123456", "qwerty", "admin", "welcome", "letmein",
          "iloveyou", "monkey", "dragon", "abc123", "nepal", "kathmandu"]
LEET = str.maketrans("@4301!$57", "aaeoiisst")


def pool_size(pw):
    groups = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^a-zA-Z0-9]", 33)]
    return sum(size for pattern, size in groups if re.search(pattern, pw))


def effective_length(pw):
    """Repeats (aaa) and sequences (abc, 321) count for much less."""
    total = 0.0
    for i, ch in enumerate(pw):
        predictable = i > 0 and abs(ord(ch) - ord(pw[i - 1])) <= 1
        total += 0.25 if predictable else 1.0
    return total


def analyze(pw):
    """Return (bits, level_index, warnings)."""
    if not pw:
        return 0.0, 0, []
    bits = effective_length(pw) * math.log2(pool_size(pw))
    warnings = []
    lower = pw.lower()
    for word in COMMON:
        if word in lower or word in lower.translate(LEET):
            # A known word is guessed early; only the extra characters help.
            bits = min(bits, 10 + 4 * max(0, len(pw) - len(word)))
            warnings.append(f"Contains a common pattern: '{word}'")
            break
    if effective_length(pw) < len(pw) * 0.75:
        warnings.append("Too many repeats or sequences")
    if re.search(r"(19|20)\d\d", pw):
        warnings.append("Looks like it contains a year")
        bits = max(0, bits - 8)
    level = next(i for i, (limit, _, _) in enumerate(LEVELS) if bits < limit)
    return bits, level, warnings


def crack_time(bits):
    """Average time at 10 billion guesses per second (fast offline attack)."""
    seconds = 2 ** min(bits, 200) / 2 / 1e10
    if seconds < 1:
        return "instantly"
    if seconds >= 31_536_000 * 1e6:
        return "millions of years+"
    for name, size in [("years", 31_536_000), ("days", 86400),
                       ("hours", 3600), ("minutes", 60), ("seconds", 1)]:
        if seconds >= size:
            return f"{seconds / size:,.0f} {name}"


def generate(length=18):
    chars = string.ascii_letters + string.digits + "!@#$%^&*?-_"
    while True:
        pw = "".join(secrets.choice(chars) for _ in range(length))
        if analyze(pw)[1] == len(LEVELS) - 1:
            return pw


class App:
    W = 660

    def __init__(self, root):
        self.root = root
        root.title("CYBER//VAULT - Password Analyzer")
        root.configure(bg=BG)
        root.resizable(False, False)

        self.draw_header()

        box = tk.Frame(root, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(padx=30, pady=8, fill="x")
        self.var = tk.StringVar()
        self.entry = tk.Entry(box, textvariable=self.var, show="•", font=(FONT, 18),
                              bg=PANEL, fg=RED, insertbackground=HOT, relief="flat")
        self.entry.pack(padx=14, pady=8, fill="x")

        row = tk.Frame(root, bg=BG)
        row.pack()
        self.show_btn = self.button(row, "SHOW", self.toggle)
        self.button(row, "GENERATE", self.make_password)
        self.button(row, "COPY", self.copy)
        self.button(row, "CLEAR", lambda: self.var.set(""))

        self.meter = tk.Canvas(root, width=600, height=40, bg=BG, highlightthickness=0)
        self.meter.pack(pady=(8, 2))
        self.status = tk.Label(root, font=(FONT, 22, "bold"), bg=BG)
        self.status.pack()
        self.info = tk.Label(root, font=(FONT, 11), bg=BG, fg=TEXT)
        self.info.pack(pady=4)

        panel = tk.Frame(root, bg=PANEL, highlightbackground=HOT, highlightthickness=2)
        panel.pack(padx=30, pady=(4, 12), fill="x")
        self.checks = []
        for text, test in [
            ("12 or more characters", lambda p: len(p) >= 12),
            ("Lowercase letter", lambda p: re.search(r"[a-z]", p)),
            ("Uppercase letter", lambda p: re.search(r"[A-Z]", p)),
            ("Number", lambda p: re.search(r"\d", p)),
            ("Symbol", lambda p: re.search(r"[^a-zA-Z0-9]", p)),
        ]:
            label = tk.Label(panel, font=(FONT, 11), bg=PANEL, anchor="w")
            label.pack(fill="x", padx=16, pady=1)
            self.checks.append((label, text, test))
        self.warn = tk.Label(panel, font=(FONT, 10), bg=PANEL, fg=HOT,
                             anchor="w", justify="left", height=3)
        self.warn.pack(fill="x", padx=16, pady=6)

        self.var.trace_add("write", lambda *_: self.update())
        self.entry.focus()
        self.update()

    def draw_header(self):
        """Red HUD: grid, circuit traces, targeting rings and a skull key."""
        c = tk.Canvas(self.root, width=self.W, height=230, bg=BG, highlightthickness=0)
        c.pack()
        for x in range(0, self.W, 30):
            c.create_line(x, 0, x, 230, fill="#1c0007")
        for y in range(0, 230, 23):
            c.create_line(0, y, self.W, y, fill="#1c0007")

        cx, cy = self.W // 2, 92
        for side in (-1, 1):  # circuit traces
            for y, bend in [(40, -18), (92, 0), (144, 18)]:
                pts = [cx + side * 92, y, cx + side * 180, y,
                       cx + side * 205, y + bend, cx + side * 290, y + bend]
                c.create_line(*pts, fill=DIM, width=1)
                for px, py in [pts[:2], pts[-2:]]:
                    c.create_oval(px - 4, py - 4, px + 4, py + 4, outline=RED)

        for r, start, extent, width in [(86, 20, 130, 6), (86, 200, 100, 6),
                                        (74, 0, 359, 1), (64, 100, 220, 3)]:
            c.create_arc(cx - r, cy - r, cx + r, cy + r, start=start,
                         extent=extent, style="arc", outline=RED, width=width)

        for width, colour in [(10, "#70001a"), (5, RED), (2, TEXT)]:  # neon glow
            c.create_oval(cx - 30, cy - 66, cx + 30, cy - 6, outline=colour, width=width)
            c.create_line(cx, cy - 6, cx, cy + 62, fill=colour, width=width)
            c.create_line(cx, cy + 36, cx + 15, cy + 36, cx + 15, cy + 46,
                          cx, cy + 46, fill=colour, width=width)
            c.create_line(cx, cy + 56, cx + 12, cy + 56, fill=colour, width=width)

        c.create_oval(cx - 17, cy - 55, cx + 17, cy - 25, fill=HOT, outline="")
        c.create_rectangle(cx - 9, cy - 32, cx + 9, cy - 17, fill=HOT, outline="")
        for dx in (-7, 7):  # eyes
            c.create_oval(cx + dx - 5, cy - 45, cx + dx + 5, cy - 35, fill=BG, outline="")
        c.create_polygon(cx, cy - 35, cx - 3, cy - 29, cx + 3, cy - 29, fill=BG)
        for dx in (-4, 0, 4):  # teeth
            c.create_line(cx + dx, cy - 24, cx + dx, cy - 17, fill=BG)

        for dx, colour in [(-3, RED), (3, "#70001a"), (0, TEXT)]:
            c.create_text(cx + dx, 204, text="CYBER//VAULT",
                          font=(FONT, 28, "bold"), fill=colour)

    def button(self, parent, text, command):
        b = tk.Button(parent, text=text, command=command, font=(FONT, 11, "bold"),
                      bg=PANEL, fg=RED, activebackground=HOT, activeforeground=BG,
                      relief="flat", width=10, pady=6, cursor="hand2")
        b.pack(side="left", padx=6)
        b.bind("<Enter>", lambda e: b.config(bg=RED, fg=BG))
        b.bind("<Leave>", lambda e: b.config(bg=PANEL, fg=RED))
        return b

    def toggle(self):
        hidden = self.entry.cget("show") != ""
        self.entry.config(show="" if hidden else "•")
        self.show_btn.config(text="HIDE" if hidden else "SHOW")

    def make_password(self):
        self.var.set(generate())
        if self.entry.cget("show"):
            self.toggle()

    def copy(self):
        if self.var.get():
            self.root.clipboard_clear()
            self.root.clipboard_append(self.var.get())

    def update(self):
        pw = self.var.get()
        bits, level, warnings = analyze(pw)
        _, name, colour = LEVELS[level]

        self.meter.delete("all")
        for i in range(len(LEVELS)):  # slanted neon segments
            x = 8 + i * 84
            lit = pw and i <= level
            self.meter.create_polygon(x + 12, 6, x + 84, 6, x + 72, 34, x, 34,
                                      fill=colour if lit else PANEL,
                                      outline=colour if lit else GRID, width=2)

        self.status.config(text=name if pw else "AWAITING INPUT",
                           fg=colour if pw else DIM)
        self.info.config(text=f"Entropy: {bits:.0f} bits  |  Crack time: "
                              f"{crack_time(bits)}" if pw else "Type a password above")
        for label, text, test in self.checks:
            ok = bool(test(pw))
            label.config(text=("[✔] " if ok else "[ ] ") + text,
                         fg="#ffb3bf" if ok else DIM)
        self.warn.config(text="\n".join("! " + w for w in warnings))


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()