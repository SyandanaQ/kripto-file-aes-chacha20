"""
app.py
GUI aplikasi enkripsi & dekripsi file (CustomTkinter).
Jalankan:  python app.py
"""

import os
import queue
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk

import crypto_engine as ce

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Aplikasi Kriptografi File - AES-256 & ChaCha20")
        self.geometry("760x680")
        self.minsize(680, 620)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        self.q = queue.Queue()
        self.busy = False

        # ---- judul
        ctk.CTkLabel(
            self, text="Enkripsi & Dekripsi File",
            font=ctk.CTkFont(size=24, weight="bold"),
        ).grid(row=0, column=0, padx=20, pady=(18, 0), sticky="w")
        ctk.CTkLabel(
            self, text="Mendukung semua jenis file (teks, gambar, dokumen, video)",
            text_color="gray70",
        ).grid(row=1, column=0, padx=20, pady=(0, 10), sticky="w")

        # ---- pengaturan
        box = ctk.CTkFrame(self)
        box.grid(row=2, column=0, padx=20, pady=6, sticky="ew")
        box.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(box, text="File").grid(row=0, column=0, padx=12, pady=10, sticky="w")
        self.path_var = ctk.StringVar()
        ctk.CTkEntry(box, textvariable=self.path_var,
                     placeholder_text="Pilih file yang akan dienkripsi / didekripsi...",
                     ).grid(row=0, column=1, padx=6, pady=10, sticky="ew")
        ctk.CTkButton(box, text="Pilih File", width=100, command=self.browse
                      ).grid(row=0, column=2, padx=12, pady=10)

        ctk.CTkLabel(box, text="Password").grid(row=1, column=0, padx=12, pady=10, sticky="w")
        self.pw_entry = ctk.CTkEntry(box, show="•", placeholder_text="Masukkan password")
        self.pw_entry.grid(row=1, column=1, padx=6, pady=10, sticky="ew")
        self.show_pw = ctk.CTkCheckBox(box, text="Tampilkan", width=100,
                                       command=self.toggle_pw)
        self.show_pw.grid(row=1, column=2, padx=12, pady=10)

        ctk.CTkLabel(box, text="Algoritma").grid(row=2, column=0, padx=12, pady=10, sticky="w")
        self.algo_var = ctk.StringVar(value="AES-256-CBC")
        ctk.CTkOptionMenu(box, values=list(ce.ALGOS), variable=self.algo_var, width=200
                          ).grid(row=2, column=1, padx=6, pady=10, sticky="w")
        ctk.CTkLabel(box, text="(untuk dekripsi, algoritma dibaca otomatis dari file)",
                     text_color="gray60", font=ctk.CTkFont(size=11)
                     ).grid(row=2, column=2, padx=12, pady=10, sticky="e")

        # ---- tombol aksi
        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=3, column=0, padx=20, pady=6, sticky="ew")
        btns.grid_columnconfigure((0, 1), weight=1)
        self.btn_enc = ctk.CTkButton(btns, text="🔒  Enkripsi", height=42,
                                     command=lambda: self.start("encrypt"))
        self.btn_enc.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.btn_dec = ctk.CTkButton(btns, text="🔓  Dekripsi", height=42,
                                     fg_color="#2e8b57", hover_color="#236b43",
                                     command=lambda: self.start("decrypt"))
        self.btn_dec.grid(row=0, column=1, padx=(6, 0), sticky="ew")

        # ---- hasil / log
        res = ctk.CTkFrame(self)
        res.grid(row=4, column=0, padx=20, pady=(6, 6), sticky="nsew")
        res.grid_columnconfigure(0, weight=1)
        res.grid_rowconfigure(2, weight=1)
        ctk.CTkLabel(res, text="Hasil & Log Proses",
                     font=ctk.CTkFont(weight="bold")
                     ).grid(row=0, column=0, padx=12, pady=(10, 4), sticky="w")
        self.progress = ctk.CTkProgressBar(res)
        self.progress.set(0)
        self.progress.grid(row=1, column=0, padx=12, pady=4, sticky="ew")
        self.log = ctk.CTkTextbox(res, font=ctk.CTkFont(family="Consolas", size=12))
        self.log.grid(row=2, column=0, padx=12, pady=(4, 12), sticky="nsew")
        self.log.configure(state="disabled")

        # ---- status bar
        self.status = ctk.CTkLabel(self, text="Siap.", anchor="w", text_color="gray70")
        self.status.grid(row=5, column=0, padx=20, pady=(0, 10), sticky="ew")

    # ------------------------------------------------------------- helper UI
    def toggle_pw(self):
        self.pw_entry.configure(show="" if self.show_pw.get() else "•")

    def browse(self):
        path = filedialog.askopenfilename(title="Pilih file")
        if path:
            self.path_var.set(path)

    def write_log(self, text: str):
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def set_busy(self, busy: bool):
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.btn_enc.configure(state=state)
        self.btn_dec.configure(state=state)

    # ----------------------------------------------------------- jalankan
    def start(self, mode: str):
        if self.busy:
            return
        path = self.path_var.get().strip()
        pw = self.pw_entry.get()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("Peringatan", "Pilih file yang valid terlebih dahulu.")
            return
        if not pw:
            messagebox.showwarning("Peringatan", "Password tidak boleh kosong.")
            return

        self.progress.set(0)
        self.set_busy(True)
        label = "Mengenkripsi" if mode == "encrypt" else "Mendekripsi"
        self.status.configure(text=f"{label} {os.path.basename(path)} ...")
        self.write_log(f"--- {label}: {os.path.basename(path)} ---")

        algo = self.algo_var.get()
        threading.Thread(target=self.worker, args=(mode, path, pw, algo),
                         daemon=True).start()
        self.after(80, self.poll)

    def worker(self, mode, path, pw, algo):
        """Berjalan di thread terpisah agar GUI tidak freeze."""
        def cb(done, total):
            self.q.put(("progress", done / total if total else 1.0))
        try:
            if mode == "encrypt":
                res = ce.encrypt_file(path, pw, algo, cb)
            else:
                res = ce.decrypt_file(path, pw, cb)
            self.q.put(("done", res))
        except ce.CryptoError as e:
            self.q.put(("error", str(e)))
        except Exception as e:  # error tak terduga
            self.q.put(("error", f"Terjadi kesalahan: {e}"))

    def poll(self):
        finished = False
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "progress":
                    self.progress.set(payload)
                elif kind == "done":
                    self.on_done(payload)
                    finished = True
                elif kind == "error":
                    self.on_error(payload)
                    finished = True
        except queue.Empty:
            pass
        if not finished:
            self.after(80, self.poll)

    def on_done(self, r):
        self.progress.set(1)
        speed = (r["in_size"] / (1024 * 1024)) / r["elapsed"] if r["elapsed"] > 0 else 0
        aksi = "ENKRIPSI" if r["mode"] == "encrypt" else "DEKRIPSI"
        self.write_log(f"[{aksi} BERHASIL]")
        self.write_log(f"Algoritma     : {r['algo']}")
        self.write_log(f"File input    : {r['in_path']}  ({fmt_size(r['in_size'])})")
        self.write_log(f"File output   : {r['out_path']}  ({fmt_size(r['out_size'])})")
        self.write_log(f"Waktu proses  : {r['elapsed']:.3f} detik  (~{speed:.1f} MB/s)")
        label = "SHA-256 asli " if r["mode"] == "encrypt" else "SHA-256 hasil"
        self.write_log(f"{label} : {r['sha256']}")
        if r["verified"]:
            self.write_log("Verifikasi    : ✔ hash cocok, file hasil dekripsi identik dengan aslinya")
        self.write_log("")
        self.status.configure(text=f"Selesai dalam {r['elapsed']:.3f} detik.")
        self.set_busy(False)

    def on_error(self, msg):
        self.progress.set(0)
        self.write_log(f"[GAGAL] {msg}\n")
        self.status.configure(text="Gagal.")
        self.set_busy(False)
        messagebox.showerror("Gagal", msg)


if __name__ == "__main__":
    App().mainloop()
