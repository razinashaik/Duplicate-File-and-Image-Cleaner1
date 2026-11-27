import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
  sys.path.insert(0, PROJECT_ROOT)
os.chdir(PROJECT_ROOT)

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from main import run_pipeline


class StegoGuardGUI:

  def __init__(self, root: tk.Tk):
    self.root = root
    self.root.title("StegoGuard — Hybrid Stegomalware Detection & Quarantine")
    self.root.geometry("760x540")
    self.root.configure(bg="#181825")

    self.input_var = tk.StringVar(value=os.path.abspath("data/benchmark/test"))
    self.quarantine_var = tk.StringVar(
        value=os.path.abspath("data/quarantine")
    )
    self.release_var = tk.StringVar(value=os.path.abspath("data/released"))

    self._build_ui()

  def _build_ui(self):
    tk.Label(
        self.root,
        text="Verification-Driven Stegomalware Defense Pipeline",
        font=("Segoe UI", 15, "bold"),
        bg="#181825",
        fg="#cdd6f4",
    ).pack(pady=(14, 2))
    tk.Label(
        self.root,
        text=(
            "Multi-Branch Detection (Residual CNN + DCT/Wavelet + Structure) ->"
            " Adaptive Sanitization -> Verified Quarantine"
        ),
        font=("Segoe UI", 9),
        bg="#181825",
        fg="#a6adc8",
    ).pack(pady=(0, 12))

    grid = tk.Frame(self.root, bg="#181825")
    grid.pack(padx=20, fill="x")

    rows = [
        ("Input Folder:", self.input_var, self._browse_input),
        ("Quarantine Dir:", self.quarantine_var, self._browse_quarantine),
        ("Release Dir:", self.release_var, self._browse_release),
    ]
    for idx, (label, var, cmd) in enumerate(rows):
      tk.Label(
          grid, text=label, bg="#181825", fg="#cdd6f4", width=15, anchor="w"
      ).grid(row=idx, column=0, pady=5)
      tk.Entry(
          grid,
          textvariable=var,
          width=62,
          bg="#313244",
          fg="#ffffff",
          relief="flat",
      ).grid(row=idx, column=1, padx=6, ipady=4)
      tk.Button(
          grid,
          text="Browse",
          command=cmd,
          bg="#45475a",
          fg="#ffffff",
          relief="flat",
          width=10,
      ).grid(row=idx, column=2)

    tk.Button(
        self.root,
        text="Run Detection, Adaptive Sanitization & Verification",
        command=self._execute,
        bg="#89b4fa",
        fg="#11111b",
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=18,
        pady=8,
    ).pack(pady=14)

    self.console = scrolledtext.ScrolledText(
        self.root,
        width=88,
        height=17,
        bg="#11111b",
        fg="#cdd6f4",
        font=("Consolas", 9),
        relief="flat",
    )
    self.console.pack(padx=20, pady=(0, 15))
    self._log(
        "Ready. Select an input corpus directory and run the verification"
        " pipeline."
    )

  def _log(self, msg: str):
    self.console.insert(tk.END, msg + "\n")
    self.console.see(tk.END)

  def _browse_input(self):
    d = filedialog.askdirectory()
    if d:
      self.input_var.set(d)

  def _browse_quarantine(self):
    d = filedialog.askdirectory()
    if d:
      self.quarantine_var.set(d)

  def _browse_release(self):
    d = filedialog.askdirectory()
    if d:
      self.release_var.set(d)

  def _execute(self):
    in_dir = self.input_var.get()
    if not os.path.exists(in_dir):
      messagebox.showerror(
          "Missing Directory", "Selected input directory does not exist."
      )
      return

    self.console.delete(1.0, tk.END)
    self._log(f"[*] Inspecting corpus: {in_dir}")
    records = run_pipeline(
        input_dir=in_dir,
        quarantine_dir=self.quarantine_var.get(),
        release_dir=self.release_var.get(),
    )
    for rec in records:
      fname = os.path.basename(rec["file"])
      disp = rec["disposition"]["disposition"]
      reason = rec["disposition"]["reason"]
      score = rec.get("detection", {}).get("threat_score", "N/A")
      ssim = rec.get("verification", {}).get("ssim", "N/A")
      self._log(f"[{disp}] {fname} | Threat={score} | SSIM={ssim} | {reason}")

    self._log(
        f"\n[+] Done. Processed {len(records)} artifact(s). Audit saved to"
        " logs/pipeline_audit.json."
    )


if __name__ == "__main__":
  root = tk.Tk()
  app = StegoGuardGUI(root)
  root.mainloop()