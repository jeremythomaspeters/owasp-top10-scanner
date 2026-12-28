#!/usr/bin/env python3
"""Graphical front end for the OWASP Top 10 scanner.

A thin tkinter wrapper around scanner.py: pick a file or folder, choose
the options, press Run, and read the results in the window. It shells out
to scanner.py, so every check, rule, and output format is the scanner's
own -- this file adds no detection logic of its own.

Run it with:

    python3 scanner_gui.py

It needs tkinter (python3-tk on Ubuntu; bundled with Python on Windows
and macOS). Under WSL the window appears through WSLg on Windows 11.
The Gemini API key, when given for --ai-triage, is passed to the scan
process through its environment for that one run only and is never
saved to disk.
"""

import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

VERSION = "0.1.0"

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER_PATH = os.path.join(HERE, "scanner.py")

SEVERITIES = ("low", "medium", "high", "critical")


def build_command(target, min_severity="low", as_json=False, as_sarif=False,
                  include_tests=False, ai_triage=False):
    """Build the scanner command line for the chosen options.

    Raises ValueError when --json and --sarif are both requested, matching
    the scanner's own argparse rule.
    """
    if as_json and as_sarif:
        raise ValueError("--json and --sarif cannot be used together")
    cmd = [sys.executable, SCANNER_PATH, target]
    if min_severity and min_severity != "low":
        cmd += ["--min-severity", min_severity]
    if as_json:
        cmd.append("--json")
    if as_sarif:
        cmd.append("--sarif")
    if include_tests:
        cmd.append("--include-tests")
    if ai_triage:
        cmd.append("--ai-triage")
    return cmd


def summarize_output(stdout, exit_code):
    """One-line summary of a scan run for the status bar.

    Counts findings when the output is JSON (a plain finding list) or
    SARIF (runs[0].results); otherwise reports the exit code.
    """
    text = stdout.strip()
    if text:
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            data = None
        if isinstance(data, list):
            n = len(data)
            return f"{n} finding{'s' if n != 1 else ''}" if n else "No findings"
        if isinstance(data, dict):
            runs = data.get("runs") or []
            if runs and isinstance(runs[0], dict):
                n = len(runs[0].get("results") or [])
                return (f"{n} finding{'s' if n != 1 else ''}"
                        if n else "No findings")
    if exit_code == 0:
        return "No findings"
    return "Scan complete"


class ScannerGui:
    def __init__(self, root):
        self.root = root
        self.root.title("OWASP Top 10 Scanner")
        self.root.geometry("900x620")
        self._scan_thread = None
        self._scan_result = None

        self.target_var = tk.StringVar()
        self.severity_var = tk.StringVar(value="low")
        self.json_var = tk.BooleanVar(value=False)
        self.sarif_var = tk.BooleanVar(value=False)
        self.tests_var = tk.BooleanVar(value=False)
        self.ai_var = tk.BooleanVar(value=False)
        self.key_var = tk.StringVar()

        default_target = os.path.join(HERE, "examples", "vulnerable.py")
        if os.path.exists(default_target):
            self.target_var.set(default_target)

        self._build_widgets()

    def _build_widgets(self):
        pad = {"padx": 6, "pady": 4}

        target_frame = ttk.Frame(self.root)
        target_frame.pack(fill=tk.X, **pad)
        ttk.Label(target_frame, text="Scan target:").pack(side=tk.LEFT)
        ttk.Entry(target_frame, textvariable=self.target_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(target_frame, text="Browse file...",
                   command=self._browse_file).pack(side=tk.LEFT)
        ttk.Button(target_frame, text="Browse folder...",
                   command=self._browse_folder).pack(side=tk.LEFT, padx=6)

        options = ttk.LabelFrame(self.root, text="Options")
        options.pack(fill=tk.X, **pad)

        ttk.Label(options, text="Minimum severity:").grid(
            row=0, column=0, sticky=tk.W, padx=6, pady=4)
        ttk.OptionMenu(options, self.severity_var, "low",
                       *SEVERITIES).grid(row=0, column=1, sticky=tk.W)

        ttk.Checkbutton(options, text="JSON output (--json)",
                        variable=self.json_var,
                        command=self._on_json_toggled).grid(
            row=1, column=0, sticky=tk.W, padx=6)
        ttk.Checkbutton(options, text="SARIF output (--sarif)",
                        variable=self.sarif_var,
                        command=self._on_sarif_toggled).grid(
            row=1, column=1, sticky=tk.W, padx=6)
        ttk.Checkbutton(options, text="Include test files (--include-tests)",
                        variable=self.tests_var).grid(
            row=2, column=0, sticky=tk.W, padx=6)
        ttk.Checkbutton(options, text="AI triage (--ai-triage)",
                        variable=self.ai_var,
                        command=self._on_ai_toggled).grid(
            row=2, column=1, sticky=tk.W, padx=6)

        key_frame = ttk.Frame(options)
        key_frame.grid(row=3, column=0, columnspan=2, sticky=tk.EW,
                       padx=6, pady=4)
        ttk.Label(key_frame, text="Gemini API key:").pack(side=tk.LEFT)
        self.key_entry = ttk.Entry(key_frame, textvariable=self.key_var,
                                   show="\u2022", state=tk.DISABLED, width=40)
        self.key_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Label(key_frame,
                  text="Only used for this run, never saved.").pack(
            side=tk.LEFT)

        actions = ttk.Frame(self.root)
        actions.pack(fill=tk.X, **pad)
        self.run_button = ttk.Button(actions, text="Run scan",
                                     command=self.on_run)
        self.run_button.pack(side=tk.LEFT)
        ttk.Button(actions, text="Clear results",
                   command=self._clear_results).pack(side=tk.LEFT, padx=6)
        ttk.Button(actions, text="Save output...",
                   command=self._save_output).pack(side=tk.LEFT)

        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(self.root, textvariable=self.status_var).pack(
            anchor=tk.W, **pad)

        self.results = scrolledtext.ScrolledText(
            self.root, wrap=tk.WORD, font=("TkFixedFont", 10))
        self.results.pack(fill=tk.BOTH, expand=True, **pad)

    def _browse_file(self):
        path = filedialog.askopenfilename(title="Choose a file to scan")
        if path:
            self.target_var.set(path)

    def _browse_folder(self):
        path = filedialog.askdirectory(title="Choose a folder to scan")
        if path:
            self.target_var.set(path)

    def _on_json_toggled(self):
        if self.json_var.get():
            self.sarif_var.set(False)

    def _on_sarif_toggled(self):
        if self.sarif_var.get():
            self.json_var.set(False)

    def _on_ai_toggled(self):
        self.key_entry.configure(
            state=tk.NORMAL if self.ai_var.get() else tk.DISABLED)

    def _clear_results(self):
        self.results.delete("1.0", tk.END)
        self.status_var.set("Ready.")

    def _save_output(self):
        text = self.results.get("1.0", tk.END).strip()
        if not text:
            messagebox.showinfo("Nothing to save",
                                "Run a scan first, then save its output.")
            return
        path = filedialog.asksaveasfilename(
            title="Save scan output",
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"),
                       ("JSON files", "*.json"),
                       ("SARIF files", "*.sarif"),
                       ("All files", "*.*")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.status_var.set(f"Saved to {path}")

    def on_run(self):
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No target",
                                   "Pick a file or folder to scan first.")
            return
        if not os.path.exists(target):
            messagebox.showwarning("Target not found",
                                   f"No such file or folder: {target}")
            return
        if not os.path.exists(SCANNER_PATH):
            messagebox.showerror("Scanner not found",
                                 f"Could not find scanner.py next to this "
                                 f"file:\n{SCANNER_PATH}")
            return
        if self.ai_var.get():
            key = self.key_var.get().strip()
            if not key and not os.environ.get("GEMINI_API_KEY"):
                messagebox.showwarning(
                    "API key needed",
                    "AI triage needs a Gemini API key. Enter it in the "
                    "Gemini API key box (it is only used for this run).")
                return
        else:
            key = ""

        try:
            cmd = build_command(
                target,
                min_severity=self.severity_var.get(),
                as_json=self.json_var.get(),
                as_sarif=self.sarif_var.get(),
                include_tests=self.tests_var.get(),
                ai_triage=self.ai_var.get())
        except ValueError as exc:
            messagebox.showerror("Options conflict", str(exc))
            return

        self.run_button.configure(state=tk.DISABLED)
        self.results.delete("1.0", tk.END)
        self.status_var.set("Running...")
        self._scan_result = None
        env = dict(os.environ)
        if key:
            env["GEMINI_API_KEY"] = key

        def work():
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  env=env, stdin=subprocess.DEVNULL)
            self._scan_result = proc

        self._scan_thread = threading.Thread(target=work, daemon=True)
        self._scan_thread.start()
        self.root.after(100, self._poll_scan)

    def _poll_scan(self):
        if self._scan_thread.is_alive():
            self.root.after(100, self._poll_scan)
            return
        proc = self._scan_result
        self.run_button.configure(state=tk.NORMAL)
        output = proc.stdout or ""
        if proc.stderr:
            output += ("\n" if output else "") + proc.stderr
        self.results.insert(tk.END, output)
        self.results.see("1.0")
        self.status_var.set(
            summarize_output(proc.stdout, proc.returncode) +
            f"  (exit code {proc.returncode})")


def build_root():
    root = tk.Tk()
    ScannerGui(root)
    return root


def main():
    root = build_root()
    root.mainloop()


if __name__ == "__main__":
    main()
