"""ProxyHunter desktop app — scanner and lightweight profile manager."""
import asyncio
import json
import os
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import ttk, messagebox, filedialog
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hunter

APP_DIR = Path(os.getenv("APPDATA", str(Path.home()))) / "ProxyHunter"
PROFILE_FILE = APP_DIR / "profiles.json"


class ProxyHunterApp:
    def __init__(self, root):
        self.root = root
        self.root.title("ProxyHunter")
        self.root.geometry("1080x700")
        self.root.minsize(820, 560)
        self.root.configure(bg="#0f172a")
        self.results = {"MTProto": [], "SOCKS5": [], "V2Ray": [], "HTTP": []}
        self.running = False
        self._style()
        self._build()

    def _style(self):
        s = ttk.Style(); s.theme_use("clam")
        s.configure("Treeview", background="#1e293b", foreground="#e2e8f0",
                    fieldbackground="#1e293b", rowheight=30, borderwidth=0)
        s.configure("Treeview.Heading", background="#334155", foreground="#f8fafc")
        s.map("Treeview", background=[("selected", "#2563eb")])
        s.configure("TButton", padding=8)

    def _build(self):
        top = tk.Frame(self.root, bg="#0f172a"); top.pack(fill="x", padx=18, pady=(16, 8))
        tk.Label(top, text="PROXYHUNTER", fg="#f8fafc", bg="#0f172a",
                 font=("Segoe UI", 22, "bold")).pack(side="left")
        tk.Label(top, text="  Scanner  •  Profile Manager  •  VPN Client Bridge",
                 fg="#94a3b8", bg="#0f172a", font=("Segoe UI", 10)).pack(side="left", padx=8, pady=(10, 0))

        controls = tk.Frame(self.root, bg="#0f172a"); controls.pack(fill="x", padx=18, pady=8)
        self.scan_btn = ttk.Button(controls, text="▶  Scan all", command=self.start_scan); self.scan_btn.pack(side="left")
        ttk.Button(controls, text="Connect / Open", command=self.connect_selected).pack(side="left", padx=7)
        ttk.Button(controls, text="Save selected", command=self.save_selected).pack(side="left")
        ttk.Button(controls, text="Saved profiles", command=self.show_saved).pack(side="left", padx=7)
        ttk.Button(controls, text="Copy selected", command=self.copy_selected).pack(side="left")
        ttk.Button(controls, text="Export results", command=self.export).pack(side="left", padx=7)

        self.status = tk.StringVar(value="Ready — disable other VPNs for meaningful latency tests")
        tk.Label(self.root, textvariable=self.status, fg="#93c5fd", bg="#0f172a", anchor="w").pack(fill="x", padx=20, pady=(4, 8))
        self.tabs = ttk.Notebook(self.root); self.tabs.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        self.trees = {}
        for name in self.results:
            frame = ttk.Frame(self.tabs); self.tabs.add(frame, text=name)
            cols = ("proxy", "latency", "status")
            tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="extended")
            tree.heading("proxy", text="Proxy / Configuration"); tree.heading("latency", text="Latency"); tree.heading("status", text="Result")
            tree.column("proxy", width=740, anchor="w"); tree.column("latency", width=100, anchor="center"); tree.column("status", width=120, anchor="center")
            scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview); tree.configure(yscrollcommand=scroll.set)
            tree.pack(side="left", fill="both", expand=True); scroll.pack(side="right", fill="y")
            tree.bind("<Double-1>", lambda _e: self.connect_selected())
            self.trees[name] = tree
        footer = tk.Label(self.root,
            text="V2Ray checks currently measure TCP reachability only. A compatible VPN client/engine is required for a real tunnel.",
            fg="#64748b", bg="#0f172a", font=("Segoe UI", 9))
        footer.pack(fill="x", padx=20, pady=(0, 8))

    def log(self, msg): self.root.after(0, self.status.set, msg)

    def start_scan(self):
        if self.running: return
        self.running = True; self.scan_btn.configure(state="disabled")
        for tree in self.trees.values(): tree.delete(*tree.get_children())
        for key in self.results: self.results[key] = []
        threading.Thread(target=self.scan_worker, daemon=True).start()

    def scan_worker(self):
        try: asyncio.run(self.scan_async())
        except Exception as e: self.log(f"Scan failed: {e}")
        finally:
            self.running = False
            self.root.after(0, lambda: self.scan_btn.configure(state="normal"))

    async def scan_async(self):
        jobs = [
            ("MTProto", hunter.MTPROTO_SOURCES, hunter.parse_mtproto, hunter.test_mtproto, hunter.TOP["mtproto"]),
            ("SOCKS5", hunter.SOCKS_SOURCES, hunter.parse_ipport, hunter.test_socks, hunter.TOP["socks"]),
            ("V2Ray", hunter.V2RAY_SOURCES, hunter.parse_v2ray, hunter.test_v2ray, hunter.TOP["v2ray"]),
            ("HTTP", hunter.HTTP_SOURCES, hunter.parse_ipport, hunter.test_http, hunter.TOP["http"]),
        ]
        for name, sources, parser, tester, limit in jobs:
            self.log(f"Downloading {name} sources…")
            items = await asyncio.to_thread(hunter.gather, sources, parser)
            if name in ("SOCKS5", "HTTP"): items = items[:hunter.MAX_TEST]
            self.log(f"Testing {name}: {len(items)} candidates…")
            good = (await hunter.run_tests(items, tester, name))[:limit]
            rows = []
            for result in good:
                if name == "MTProto":
                    item, ms = result; host, port, secret = item
                    link = hunter.tg_proxy(host, port, secret); label = f"{host}:{port}"
                elif name == "SOCKS5":
                    (host, port), ms = result; link = hunter.tg_socks(host, port); label = f"{host}:{port}"
                elif name == "HTTP":
                    (host, port), ms = result; link = f"{host}:{port}"; label = link
                else:
                    link, proto, ms = result; label = f"{proto.upper()}  {link[:180]}"
                rows.append({"kind": name, "value": link, "label": label, "ms": ms})
            self.results[name] = rows
            self.root.after(0, self.populate, name, rows)
        self.log("Scan complete.")

    def populate(self, name, rows):
        tree = self.trees[name]
        for index, row in enumerate(rows):
            tree.insert("", "end", iid=str(index), values=(row["label"], f'{row["ms"]:.0f} ms', "Reachable"))

    def current_selection(self):
        name = self.tabs.tab(self.tabs.select(), "text"); tree = self.trees[name]
        return name, [self.results[name][int(i)] for i in tree.selection() if i.isdigit() and int(i) < len(self.results[name])]

    def copy_selected(self):
        _, rows = self.current_selection()
        if not rows: messagebox.showinfo("ProxyHunter", "Select one or more results first."); return
        self.copy_text("\n".join(r["value"] for r in rows)); self.status.set(f"Copied {len(rows)} profile(s).")

    def copy_text(self, text):
        self.root.clipboard_clear(); self.root.clipboard_append(text)

    def connect_selected(self):
        _, rows = self.current_selection()
        if not rows: messagebox.showinfo("ProxyHunter", "Select a profile first."); return
        row = rows[0]; kind = row["kind"]; value = row["value"]
        if kind in ("MTProto", "SOCKS5"):
            try: webbrowser.open(value)
            except Exception: self.copy_text(value)
        elif kind == "V2Ray":
            self.copy_text(value)
            messagebox.showinfo("ProxyHunter", "Profile copied. Import it from clipboard in a compatible client such as v2rayN or Hiddify.")
        else:
            self.copy_text(value)
            messagebox.showinfo("ProxyHunter", "HTTP proxy copied. Configure the host and port in your browser or system proxy settings.")

    def load_profiles(self):
        try:
            with open(PROFILE_FILE, encoding="utf-8") as f: data = json.load(f)
            return data if isinstance(data, list) else []
        except (OSError, ValueError): return []

    def save_profiles(self, profiles):
        APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(PROFILE_FILE, "w", encoding="utf-8") as f: json.dump(profiles, f, ensure_ascii=False, indent=2)

    def save_selected(self):
        _, rows = self.current_selection()
        if not rows: messagebox.showinfo("ProxyHunter", "Select one or more results first."); return
        profiles = self.load_profiles(); known = {p.get("value") for p in profiles}
        for row in rows:
            if row["value"] not in known: profiles.append(row); known.add(row["value"])
        self.save_profiles(profiles); self.status.set(f"Saved {len(rows)} selected profile(s).")

    def show_saved(self):
        profiles = self.load_profiles()
        if not profiles: messagebox.showinfo("Saved profiles", "No saved profiles yet."); return
        win = tk.Toplevel(self.root); win.title("Saved Profiles"); win.geometry("850x440"); win.configure(bg="#0f172a")
        tree = ttk.Treeview(win, columns=("kind", "profile", "latency"), show="headings", selectmode="extended")
        for col, title, width in (("kind", "Type", 100), ("profile", "Profile", 620), ("latency", "Latency", 90)):
            tree.heading(col, text=title); tree.column(col, width=width)
        for i, p in enumerate(profiles): tree.insert("", "end", iid=str(i), values=(p.get("kind", ""), p.get("label", p.get("value", "")), f'{p.get("ms", 0):.0f} ms'))
        tree.pack(fill="both", expand=True, padx=12, pady=12)
        bar = ttk.Frame(win); bar.pack(fill="x", padx=12, pady=(0, 12))
        def selected(): return [int(i) for i in tree.selection()]
        def open_saved():
            ids = selected()
            if not ids: return
            p = profiles[ids[0]]; self._handle_profile(p); 
        def delete_saved():
            ids = set(selected())
            if not ids: return
            updated = [p for i, p in enumerate(profiles) if i not in ids]
            self.save_profiles(updated); win.destroy(); self.show_saved()
        ttk.Button(bar, text="Connect / Open", command=open_saved).pack(side="left")
        ttk.Button(bar, text="Copy", command=lambda: self.copy_text("\n".join(profiles[i]["value"] for i in selected())) if selected() else None).pack(side="left", padx=8)
        ttk.Button(bar, text="Delete", command=delete_saved).pack(side="left")

    def _handle_profile(self, row):
        kind, value = row.get("kind"), row.get("value", "")
        if kind in ("MTProto", "SOCKS5"):
            webbrowser.open(value)
        elif kind == "V2Ray":
            self.copy_text(value); messagebox.showinfo("ProxyHunter", "Copied. Import from clipboard in v2rayN or Hiddify.")
        else:
            self.copy_text(value); messagebox.showinfo("ProxyHunter", "HTTP proxy copied.")

    def export(self):
        path = filedialog.asksaveasfilename(title="Export ProxyHunter results", defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")], initialfile="proxyhunter_results.txt")
        if not path: return
        with open(path, "w", encoding="utf-8") as f:
            for name, rows in self.results.items():
                f.write(f"## {name}\n")
                for row in rows: f.write(f'{row["value"]}\t{row["ms"]:.0f} ms\n')
                f.write("\n")
        self.status.set(f"Saved: {path}")


if __name__ == "__main__":
    root = tk.Tk(); ProxyHunterApp(root); root.mainloop()
