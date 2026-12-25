"""Desktop workspace for Lab 5 security exercises."""

import base64
import json
import socket
import ssl
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "img-hidden"))
sys.path.insert(0, str(ROOT / "blockchain"))
from steganography import hide, reveal
from blockchain import Blockchain

BG = "#F4F7FA"
PANEL = "#FFFFFF"
INK = "#172536"
MUTED = "#6B7C8F"
NAV = "#142638"
ACCENT = "#087E8B"
ACCENT_DARK = "#066873"
LINE = "#E1E8EF"


class Lab5App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Lab 5 | Security Studio")
        self.geometry("1060x700")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self.server_process = None
        self.chain = Blockchain(difficulty=2)
        self._style()
        self._layout()
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.show_page("home")

    def _style(self):
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TButton", font=("TkDefaultFont", 10), padding=(12, 8),
                        background="#E8EEF3", foreground=INK, borderwidth=0)
        style.map("TButton", background=[("active", "#DDE7EF")])
        style.configure("Accent.TButton", background=ACCENT, foreground="white")
        style.map("Accent.TButton", background=[("active", ACCENT_DARK)], foreground=[("active", "white")])
        style.configure("TEntry", padding=9, fieldbackground="white", bordercolor=LINE)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("Treeview", rowheight=30, background="white", fieldbackground="white",
                        foreground=INK, borderwidth=0)
        style.configure("Treeview.Heading", font=("TkDefaultFont", 9, "bold"),
                        background="#EDF2F6", foreground=MUTED, relief="flat")

    def _layout(self):
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        sidebar = tk.Frame(self, bg=NAV, width=218)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_propagate(False)

        brand = tk.Frame(sidebar, bg=NAV)
        brand.pack(fill="x", padx=22, pady=(25, 30))
        tk.Label(brand, text="PIS  /  LAB 05", bg=NAV, fg="#80D5D7",
                 font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
        tk.Label(brand, text="Security\nStudio", bg=NAV, fg="white",
                 font=("TkDefaultFont", 22, "bold"), justify="left").pack(anchor="w", pady=(7, 0))

        tk.Label(sidebar, text="WORKSPACE", bg=NAV, fg="#8094A8",
                 font=("TkDefaultFont", 8, "bold")).pack(anchor="w", padx=22, pady=(0, 9))
        self.nav_buttons = {}
        for key, label, icon in [
            ("home", "Overview", "⌂"),
            ("base64", "Base64", "↔"),
            ("tls", "TLS connection", "◈"),
            ("blockchain", "Blockchain", "▦"),
            ("stego", "Image steganography", "▧"),
        ]:
            button = tk.Button(sidebar, text=f"{icon}   {label}", anchor="w", relief="flat",
                               borderwidth=0, padx=18, pady=11, bg=NAV, fg="#C4D0DB",
                               activebackground="#203B52", activeforeground="white",
                               font=("TkDefaultFont", 10), command=lambda page=key: self.show_page(page))
            button.pack(fill="x", padx=10, pady=2)
            self.nav_buttons[key] = button
        tk.Label(sidebar, text="LOCAL DEMO  •  PYTHON", bg=NAV, fg="#8094A8",
                 font=("TkDefaultFont", 8, "bold")).pack(side="bottom", anchor="w", padx=22, pady=20)

        main = tk.Frame(self, bg=BG)
        main.grid(row=0, column=1, sticky="nsew")
        main.rowconfigure(1, weight=1)
        main.columnconfigure(0, weight=1)
        header = tk.Frame(main, bg=BG)
        header.grid(row=0, column=0, sticky="ew", padx=34, pady=(26, 16))
        header.columnconfigure(0, weight=1)
        self.page_title = tk.Label(header, text="", bg=BG, fg=INK,
                                   font=("TkDefaultFont", 22, "bold"))
        self.page_title.grid(row=0, column=0, sticky="w")
        self.page_subtitle = tk.Label(header, text="", bg=BG, fg=MUTED,
                                      font=("TkDefaultFont", 10))
        self.page_subtitle.grid(row=1, column=0, sticky="w", pady=(5, 0))
        tk.Label(header, text="LAB 05", bg="#DDEFF0", fg=ACCENT_DARK,
                 font=("TkDefaultFont", 9, "bold"), padx=11, pady=6).grid(row=0, column=1, rowspan=2, sticky="e")
        self.body = tk.Frame(main, bg=BG)
        self.body.grid(row=1, column=0, sticky="nsew", padx=34, pady=(0, 26))
        self.body.rowconfigure(0, weight=1)
        self.body.columnconfigure(0, weight=1)
        self.pages = {}
        for key in ("home", "base64", "tls", "blockchain", "stego"):
            page = tk.Frame(self.body, bg=BG)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
        self._home_page(self.pages["home"])
        self._base64_page(self.pages["base64"])
        self._tls_page(self.pages["tls"])
        self._blockchain_page(self.pages["blockchain"])
        self._stego_page(self.pages["stego"])

    def show_page(self, key):
        labels = {
            "home": ("Security exercises", "A small desktop workspace for the four Lab 5 demonstrations."),
            "base64": ("Base64 converter", "Encode UTF-8 text or decode a Base64 value."),
            "tls": ("TLS connection", "Start the local server and send a verified encrypted message."),
            "blockchain": ("Blockchain explorer", "Add transactions, mine a block, and inspect chain validity."),
            "stego": ("Image steganography", "Hide a message in an image and extract it from the PNG result."),
        }
        self.page_title.configure(text=labels[key][0])
        self.page_subtitle.configure(text=labels[key][1])
        for name, button in self.nav_buttons.items():
            button.configure(bg="#203B52" if name == key else NAV,
                             fg="white" if name == key else "#C4D0DB")
        self.pages[key].tkraise()

    @staticmethod
    def _card(parent, **grid_options):
        frame = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1,
                         padx=20, pady=18)
        frame.grid(**grid_options)
        return frame

    @staticmethod
    def _label(parent, text, size=10, color=INK, bold=False, **kwargs):
        return tk.Label(parent, text=text, bg=PANEL, fg=color,
                        font=("TkDefaultFont", size, "bold" if bold else "normal"), **kwargs)

    def _home_page(self, page):
        page.columnconfigure(0, weight=1)
        page.rowconfigure(1, weight=1)
        hero = tk.Frame(page, bg=NAV, padx=26, pady=24)
        hero.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        tk.Label(hero, text="LEARN BY BUILDING", bg=NAV, fg="#80D5D7",
                 font=("TkDefaultFont", 9, "bold")).pack(anchor="w")
        tk.Label(hero, text="Explore four security concepts\nin one place.", bg=NAV, fg="white",
                 justify="left", font=("TkDefaultFont", 20, "bold")).pack(anchor="w", pady=(8, 5))
        tk.Label(hero, text="Choose a module from the left to start a demonstration.", bg=NAV,
                 fg="#C4D0DB", font=("TkDefaultFont", 10)).pack(anchor="w")
        grid = tk.Frame(page, bg=BG)
        grid.grid(row=1, column=0, sticky="nsew")
        for index in range(2):
            grid.columnconfigure(index, weight=1, uniform="cards")
            grid.rowconfigure(index, weight=1, uniform="cards")
        items = [
            ("01", "Base64", "Text representation", "base64"),
            ("02", "TLS", "Verified local connection", "tls"),
            ("03", "Blockchain", "Transactions + proof of work", "blockchain"),
            ("04", "Image steganography", "Hide and extract a message", "stego"),
        ]
        for i, (num, title, desc, key) in enumerate(items):
            card = tk.Frame(grid, bg=PANEL, highlightbackground=LINE, highlightthickness=1, padx=18, pady=15)
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0, 8) if i % 2 == 0 else (8, 0),
                      pady=(0, 8) if i < 2 else (8, 0))
            tk.Label(card, text=num, bg="#E4F2F2", fg=ACCENT_DARK, padx=9, pady=4,
                     font=("TkDefaultFont", 9, "bold")).pack(anchor="w")
            tk.Label(card, text=title, bg=PANEL, fg=INK,
                     font=("TkDefaultFont", 13, "bold")).pack(anchor="w", pady=(10, 3))
            tk.Label(card, text=desc, bg=PANEL, fg=MUTED,
                     font=("TkDefaultFont", 9)).pack(anchor="w")
            ttk.Button(card, text="Open module  →", command=lambda target=key: self.show_page(target)).pack(anchor="w", pady=(11, 0))

    def _base64_page(self, page):
        page.columnconfigure(0, weight=1, uniform="base64")
        page.columnconfigure(1, weight=1, uniform="base64")
        page.rowconfigure(0, weight=1)
        left = self._card(page, row=0, column=0, sticky="nsew", padx=(0, 8))
        right = self._card(page, row=0, column=1, sticky="nsew", padx=(8, 0))
        self._label(left, "INPUT", 9, MUTED, True).pack(anchor="w")
        self._label(left, "Enter text or Base64", 14, INK, True).pack(anchor="w", pady=(6, 12))
        self.base_input = tk.Text(left, height=15, wrap="word", bg="#F8FAFC", fg=INK,
                                  relief="flat", padx=12, pady=12, font=("TkFixedFont", 10),
                                  insertbackground=ACCENT)
        self.base_input.pack(fill="both", expand=True)
        actions = tk.Frame(left, bg=PANEL)
        actions.pack(anchor="w", pady=(14, 0))
        ttk.Button(actions, text="Encode", style="Accent.TButton", command=lambda: self._convert(True)).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Decode", command=lambda: self._convert(False)).pack(side="left")
        self._label(right, "RESULT", 9, MUTED, True).pack(anchor="w")
        self._label(right, "Converted value", 14, INK, True).pack(anchor="w", pady=(6, 12))
        self.base_output = tk.Text(right, height=15, wrap="word", bg="#F8FAFC", fg=INK,
                                   relief="flat", padx=12, pady=12, font=("TkFixedFont", 10),
                                   state="disabled")
        self.base_output.pack(fill="both", expand=True)
        ttk.Button(right, text="Copy result", command=self._copy_base64).pack(anchor="w", pady=(14, 0))
        self._label(right, "Base64 is encoding, not encryption.", 9, MUTED).pack(anchor="w", pady=(12, 0))

    def _convert(self, encode):
        value = self.base_input.get("1.0", "end-1c")
        try:
            result = base64.b64encode(value.encode("utf-8")).decode("ascii") if encode else base64.b64decode(value, validate=True).decode("utf-8")
            self.base_output.configure(state="normal")
            self.base_output.delete("1.0", "end")
            self.base_output.insert("1.0", result)
            self.base_output.configure(state="disabled")
        except (ValueError, UnicodeDecodeError) as exc:
            messagebox.showerror("Cannot convert", str(exc), parent=self)

    def _copy_base64(self):
        value = self.base_output.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(value)

    def _tls_page(self, page):
        page.columnconfigure(0, weight=1)
        page.rowconfigure(1, weight=1)
        server = self._card(page, row=0, column=0, sticky="ew", pady=(0, 12))
        server.columnconfigure(1, weight=1)
        self._label(server, "LOCAL TLS SERVER", 9, MUTED, True).grid(row=0, column=0, sticky="w")
        self.tls_status = tk.StringVar(value="Stopped")
        self.tls_status_label = tk.Label(server, textvariable=self.tls_status, bg="#F0F4F7", fg=MUTED,
                                         padx=10, pady=6, font=("TkDefaultFont", 9, "bold"))
        self.tls_status_label.grid(row=0, column=1, sticky="w", padx=14)
        controls = tk.Frame(server, bg=PANEL)
        controls.grid(row=0, column=2, rowspan=2, sticky="e")
        ttk.Button(controls, text="Start server", style="Accent.TButton", command=self._start_tls_server).pack(side="left", padx=(0, 8))
        ttk.Button(controls, text="Stop", command=self._stop_tls_server).pack(side="left")
        client = self._card(page, row=1, column=0, sticky="nsew")
        client.columnconfigure(0, weight=1)
        self._label(client, "TLS CLIENT", 9, MUTED, True).pack(anchor="w")
        self._label(client, "Send a message", 15, INK, True).pack(anchor="w", pady=(6, 12))
        self.tls_message = tk.StringVar(value="Hello from the Lab 5 desktop client")
        ttk.Entry(client, textvariable=self.tls_message).pack(fill="x")
        ttk.Button(client, text="Send securely", style="Accent.TButton", command=self._send_tls).pack(anchor="w", pady=12)
        self.tls_response = tk.StringVar(value="The server response will appear here.")
        tk.Label(client, textvariable=self.tls_response, bg="#F2F7F8", fg=INK, anchor="w",
                 padx=14, pady=14, font=("TkDefaultFont", 10), wraplength=650).pack(fill="x")
        tk.Label(client, text="The client verifies the self-signed localhost certificate generated for this exercise.",
                 bg=PANEL, fg=MUTED, anchor="w", font=("TkDefaultFont", 9)).pack(fill="x", pady=(12, 0))

    def _start_tls_server(self):
        cert_dir = ROOT / "ssl" / "certificates"
        if not (cert_dir / "server-cert.crt").exists() or not (cert_dir / "server-key.key").exists():
            messagebox.showerror("Certificate required", "Create the local certificate first. See README.md.", parent=self)
            return
        if self.server_process and self.server_process.poll() is None:
            self.tls_status.set("Running · 127.0.0.1:8443")
            return
        try:
            print("[TLS] Starting local server at 127.0.0.1:8443", flush=True)
            self.server_process = subprocess.Popen(
                [sys.executable, "-u", str(ROOT / "ssl" / "server.py")], cwd=ROOT,
            )
            self.tls_status.set("Running · 127.0.0.1:8443")
        except OSError as exc:
            messagebox.showerror("Could not start server", str(exc), parent=self)

    def _send_tls(self):
        cert = ROOT / "ssl" / "certificates" / "server-cert.crt"
        if not cert.exists():
            messagebox.showerror("Certificate required", "Create the local certificate first. See README.md.", parent=self)
            return
        try:
            print("[TLS client] Connecting to localhost:8443", flush=True)
            context = ssl.create_default_context(cafile=str(cert))
            with socket.create_connection(("127.0.0.1", 8443), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as conn:
                    message = self.tls_message.get()
                    print(f"[TLS client] Sending: {message}", flush=True)
                    conn.sendall(message.encode("utf-8"))
                    response = conn.recv(4096).decode("utf-8")
                    print(f"[TLS client] Received: {response}", flush=True)
                    self.tls_response.set(response)
        except (OSError, ssl.SSLError) as exc:
            messagebox.showerror("TLS connection failed", str(exc), parent=self)

    def _stop_tls_server(self):
        if self.server_process and self.server_process.poll() is None:
            self.server_process.terminate()
            self.server_process = None
            print("[TLS] Server stopped from desktop", flush=True)
        self.tls_status.set("Stopped")

    def _stego_page(self, page):
        page.columnconfigure(0, weight=1)
        page.rowconfigure(1, weight=1)
        source = self._card(page, row=0, column=0, sticky="ew", pady=(0, 12))
        source.columnconfigure(1, weight=1)
        self._label(source, "COVER IMAGE", 9, MUTED, True).grid(row=0, column=0, sticky="w")
        self.image_path = tk.StringVar(value="No image selected")
        tk.Label(source, textvariable=self.image_path, bg="#F7F9FB", fg=MUTED, anchor="w",
                 padx=10, pady=9, font=("TkDefaultFont", 9)).grid(row=0, column=1, sticky="ew", padx=12)
        ttk.Button(source, text="Choose image", command=self._choose_image).grid(row=0, column=2)
        editor = self._card(page, row=1, column=0, sticky="nsew")
        editor.columnconfigure(0, weight=1)
        editor.rowconfigure(1, weight=1)
        self._label(editor, "SECRET MESSAGE", 9, MUTED, True).grid(row=0, column=0, sticky="w")
        self.stego_message = tk.Text(editor, height=8, wrap="word", bg="#F8FAFC", fg=INK,
                                     relief="flat", padx=12, pady=12, font=("TkDefaultFont", 10))
        self.stego_message.grid(row=1, column=0, sticky="nsew", pady=(9, 12))
        row = tk.Frame(editor, bg=PANEL)
        row.grid(row=2, column=0, sticky="ew")
        ttk.Button(row, text="Hide and save PNG", style="Accent.TButton", command=self._hide).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Extract from image…", command=self._reveal).pack(side="left")
        tk.Label(editor, text="Use PNG for the encoded result. JPEG recompression can destroy the hidden bits.",
                 bg=PANEL, fg=MUTED, font=("TkDefaultFont", 9)).grid(row=3, column=0, sticky="w", pady=(12, 0))

    def _choose_image(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Image files", "*.png *.jpg *.jpeg *.bmp"), ("All files", "*.*")])
        if path:
            self.image_path.set(path)

    def _hide(self):
        path = self.image_path.get()
        if path == "No image selected":
            messagebox.showwarning("Choose an image", "Select a cover image first.", parent=self)
            return
        output = filedialog.asksaveasfilename(parent=self, defaultextension=".png", filetypes=[("PNG image", "*.png")])
        if output:
            try:
                hide(path, output, self.stego_message.get("1.0", "end-1c"))
                messagebox.showinfo("Message hidden", f"Saved encoded image to:\n{output}", parent=self)
            except Exception as exc:
                messagebox.showerror("Could not hide message", str(exc), parent=self)

    def _reveal(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Images", "*.png *.bmp *.jpg *.jpeg"), ("All files", "*.*")])
        if path:
            try:
                self.stego_message.delete("1.0", "end")
                self.stego_message.insert("1.0", reveal(path))
            except Exception as exc:
                messagebox.showerror("Could not extract message", str(exc), parent=self)

    def _blockchain_page(self, page):
        page.columnconfigure(0, weight=1)
        page.rowconfigure(2, weight=1)
        form = self._card(page, row=0, column=0, sticky="ew", pady=(0, 12))
        for column in range(3):
            form.columnconfigure(column, weight=1)
        self._label(form, "NEW TRANSACTION", 9, MUTED, True).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 12))
        self.sender = tk.StringVar()
        self.recipient = tk.StringVar()
        self.amount = tk.StringVar()
        for column, (label, variable) in enumerate((("Sender", self.sender), ("Recipient", self.recipient), ("Amount", self.amount))):
            tk.Label(form, text=label, bg=PANEL, fg=MUTED, font=("TkDefaultFont", 9, "bold")).grid(row=1, column=column, sticky="w", padx=(0, 10))
            ttk.Entry(form, textvariable=variable).grid(row=2, column=column, sticky="ew", padx=(0, 10), pady=(5, 0))
        controls = tk.Frame(form, bg=PANEL)
        controls.grid(row=3, column=0, columnspan=3, sticky="w", pady=(13, 0))
        ttk.Button(controls, text="Add transaction", command=self._add_transaction).pack(side="left", padx=(0, 8))
        ttk.Button(controls, text="Mine block", style="Accent.TButton", command=self._mine).pack(side="left")

        pending = self._card(page, row=1, column=0, sticky="ew", pady=(0, 12))
        pending.columnconfigure(0, weight=1)
        pending_header = tk.Frame(pending, bg=PANEL)
        pending_header.pack(fill="x", pady=(0, 8))
        self._label(pending_header, "PENDING TRANSACTIONS", 9, MUTED, True).pack(side="left")
        self.pending_count = tk.Label(pending_header, text="0", bg="#EDF2F6", fg=MUTED,
                                      padx=8, pady=3, font=("TkDefaultFont", 8, "bold"))
        self.pending_count.pack(side="right")
        self.pending_tree = ttk.Treeview(pending, columns=("sender", "recipient", "amount"),
                                         show="headings", height=3)
        for key, title, width in (("sender", "SENDER", 220), ("recipient", "RECIPIENT", 220), ("amount", "AMOUNT", 120)):
            self.pending_tree.heading(key, text=title)
            self.pending_tree.column(key, width=width, anchor="w")
        self.pending_tree.pack(fill="x")

        viewer = self._card(page, row=2, column=0, sticky="nsew")
        viewer.columnconfigure(0, weight=1)
        viewer.rowconfigure(1, weight=1)
        bar = tk.Frame(viewer, bg=PANEL)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self._label(bar, "CHAIN", 9, MUTED, True).pack(side="left")
        self.chain_valid = tk.Label(bar, text="VALID", bg="#E3F3EA", fg="#247548", padx=9, pady=4,
                                    font=("TkDefaultFont", 8, "bold"))
        self.chain_valid.pack(side="right")
        columns = ("index", "transactions", "proof", "hash")
        self.chain_tree = ttk.Treeview(viewer, columns=columns, show="headings")
        for key, title, width in (("index", "BLOCK", 80), ("transactions", "TRANSACTIONS", 250),
                                  ("proof", "PROOF", 100), ("hash", "HASH", 300)):
            self.chain_tree.heading(key, text=title)
            self.chain_tree.column(key, width=width, anchor="w")
        self.chain_tree.grid(row=1, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(viewer, orient="vertical", command=self.chain_tree.yview)
        scrollbar.grid(row=1, column=1, sticky="ns")
        self.chain_tree.configure(yscrollcommand=scrollbar.set)
        self.chain_tree.bind("<<TreeviewSelect>>", self._show_block_details)
        self._label(viewer, "SELECTED BLOCK DETAILS", 9, MUTED, True).grid(row=2, column=0, sticky="w", pady=(13, 6))
        self.block_details = tk.Text(viewer, height=6, wrap="word", bg="#F8FAFC", fg=INK,
                                     relief="flat", padx=10, pady=8,
                                     font=("TkFixedFont", 9), state="disabled")
        self.block_details.grid(row=3, column=0, columnspan=2, sticky="ew")
        self._refresh_chain()

    def _add_transaction(self):
        try:
            self.chain.add_transaction(self.sender.get(), self.recipient.get(), float(self.amount.get()))
            self.sender.set("")
            self.recipient.set("")
            self.amount.set("")
            self._refresh_pending()
        except (ValueError, TypeError) as exc:
            messagebox.showerror("Invalid transaction", str(exc), parent=self)

    def _mine(self):
        try:
            self.chain.mine()
            self._refresh_pending()
            self._refresh_chain()
        except Exception as exc:
            messagebox.showerror("Mining failed", str(exc), parent=self)

    def _refresh_chain(self):
        for item in self.chain_tree.get_children():
            self.chain_tree.delete(item)
        for block in self.chain.chain:
            self.chain_tree.insert("", "end", values=(block.index, len(block.transactions), block.proof, block.compute_hash()))
        children = self.chain_tree.get_children()
        if children:
            self.chain_tree.selection_set(children[-1])
            self.chain_tree.focus(children[-1])
            self._show_block_details()
        is_valid = self.chain.is_valid()
        self.chain_valid.configure(text="VALID" if is_valid else "INVALID",
                                   bg="#E3F3EA" if is_valid else "#FCE9E8",
                                   fg="#247548" if is_valid else "#A93226")

    def _show_block_details(self, _event=None):
        selection = self.chain_tree.selection()
        if not selection:
            return
        index = int(self.chain_tree.item(selection[0], "values")[0])
        block = next((item for item in self.chain.chain if item.index == index), None)
        if block is None:
            return
        details = block.to_dict() | {"hash": block.compute_hash()}
        self.block_details.configure(state="normal")
        self.block_details.delete("1.0", "end")
        self.block_details.insert("1.0", json.dumps(details, indent=2, ensure_ascii=False))
        self.block_details.configure(state="disabled")

    def _refresh_pending(self):
        for item in self.pending_tree.get_children():
            self.pending_tree.delete(item)
        for transaction in self.chain.pending_transactions:
            self.pending_tree.insert("", "end", values=(transaction["sender"],
                                                          transaction["recipient"],
                                                          transaction["amount"]))
        count = len(self.chain.pending_transactions)
        self.pending_count.configure(text=str(count),
                                     bg="#E4F2F2" if count else "#EDF2F6",
                                     fg=ACCENT_DARK if count else MUTED)

    def _close(self):
        if self.server_process and self.server_process.poll() is None:
            print("[TLS] Stopping local server while closing desktop", flush=True)
            self.server_process.terminate()
        self.destroy()


if __name__ == "__main__":
    Lab5App().mainloop()
