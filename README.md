# Aplikasi Kriptografi File: AES-256 & ChaCha20

Aplikasi desktop (GUI) untuk **mengenkripsi dan mendekripsi file** dengan dua algoritma modern: **AES-256-CBC** (cipher blok) dan **ChaCha20** (cipher aliran). Mendukung semua jenis file (teks, gambar, dokumen, hingga **video**) karena file diproses sebagai data biner mentah.

Proyek ini dibuat untuk tugas mata kuliah **Kriptografi**, Universitas Dian Nuswantoro (UDINUS).

## Fitur

- Dua algoritma: **AES-256-CBC** dan **ChaCha20**
- Mendukung semua ekstensi file (`.txt`, `.jpg`, `.png`, `.pdf`, `.mp4`, dll.)
- Pemrosesan **per potongan (chunk) 1 MB**, sehingga file besar atau video tidak memenuhi RAM
- Kunci diturunkan dari password menggunakan **scrypt** dengan salt acak untuk setiap file
- **Deteksi password salah** sebelum proses dekripsi dimulai
- **Verifikasi integritas SHA-256** otomatis setelah dekripsi
- Ekstensi file asli disimpan di header, jadi hasil dekripsi kembali ke format semula
- Algoritma dikenali otomatis dari header saat dekripsi
- GUI responsif: proses berjalan di thread terpisah dengan progress bar
- Menampilkan **waktu proses** dan kecepatan (MB/s) untuk keperluan analisis
- File yang sudah ada tidak akan tertimpa

## Teknologi

| Komponen    | Pustaka                                                         |
| ----------- | --------------------------------------------------------------- |
| Bahasa      | Python 3.10+                                                    |
| GUI         | [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) |
| Kriptografi | [PyCryptodome](https://pycryptodome.readthedocs.io/)            |

## Instalasi

```bash
# 1. Clone repositori
git clone https://github.com/<SyandanaQ>/<kripto-file-aes-chacha20>.git
cd <kripto-file-aes-chacha20>

# 2. Buat virtual environment
python -m venv venv

# 3. Aktifkan (Windows PowerShell)
venv\Scripts\activate
# Mac/Linux: source venv/bin/activate

# 4. Install dependensi
pip install -r requirements.txt
```

> Jika PowerShell menolak menjalankan skrip aktivasi, jalankan sekali:
> `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`

## Cara Penggunaan

```bash
python app.py
```

1. Klik **Pilih File**, lalu pilih file yang akan diproses.
2. Masukkan **password**.
3. Pilih **algoritma** (hanya berlaku untuk enkripsi).
4. Klik **Enkripsi** → hasil disimpan di folder yang sama dengan akhiran `.enc`.
5. Untuk membuka kembali, pilih file `.enc`, masukkan password yang sama, lalu klik **Dekripsi** → hasil disimpan dengan akhiran `_dekripsi` dan ekstensi aslinya.

## Cara Kerja

### Alur enkripsi

```
password ──scrypt(salt)──► kunci 32 byte (enkripsi) + 32 byte (pengecekan password)
file asli ──baca per 1 MB──► AES-256-CBC / ChaCha20 ──► file .enc
                         └─► SHA-256 (dihitung bersamaan, disimpan di akhir file)
```

### Format file terenkripsi (`.enc`)

| Bagian            | Ukuran                             | Keterangan                           |
| ----------------- | ---------------------------------- | ------------------------------------ |
| Magic             | 4 byte                             | Penanda `UKRP`                       |
| Algoritma         | 1 byte                             | 1 = AES-256-CBC, 2 = ChaCha20        |
| Salt              | 16 byte                            | Acak, untuk scrypt                   |
| IV / Nonce        | 16 byte (AES) / 12 byte (ChaCha20) | Acak                                 |
| Key check         | 32 byte                            | HMAC untuk mendeteksi password salah |
| Panjang ekstensi  | 1 byte                             |                                      |
| Ekstensi asli     | variabel                           | Contoh: `.mp4`                       |
| Data terenkripsi  | variabel                           | Padding PKCS7 pada AES-CBC           |
| SHA-256 plaintext | 32 byte                            | Verifikasi integritas saat dekripsi  |

## Struktur Proyek

```
.
├── app.py              # GUI (CustomTkinter)
├── crypto_engine.py    # Logika enkripsi/dekripsi
├── requirements.txt    # Dependensi
├── .gitignore
└── README.md
```

## Hasil Pengujian (Contoh)

Seluruh hasil dekripsi **identik** dengan file asli (hash SHA-256 cocok). Angka di bawah berasal dari satu kali percobaan, bukan rata-rata, dan dipengaruhi spesifikasi perangkat serta cache sistem.

| File         | Ukuran   | Algoritma   | Enkripsi (s) | Dekripsi (s) | Hash |
| ------------ | -------- | ----------- | ------------ | ------------ | ---- |
| Video `.mp4` | 92,49 MB | ChaCha20    | 0,270        | 0,269        | ✔    |
| Video `.mp4` | 92,49 MB | AES-256-CBC | 0,352        | 0,389        | ✔    |
| PDF          | 95,61 KB | AES-256-CBC | 0,026        | 0,002        | ✔    |
| JPEG         | 1,42 MB  | AES-256-CBC | 0,008        | 0,007        | ✔    |

Skenario negatif yang sudah diuji:

- Password salah → ditolak dengan pesan "Password salah."
- File terenkripsi diubah 1 byte → terdeteksi lewat ketidakcocokan hash, dan file hasil tidak dibuat.

## Catatan Keamanan

Proyek ini dibuat untuk **tujuan pembelajaran**.

- Hash SHA-256 di akhir file mendeteksi kerusakan atau perubahan **tidak sengaja**, tetapi **bukan autentikasi** terhadap penyerang yang sengaja memodifikasi file (hash dapat dihitung ulang tanpa kunci). Untuk kebutuhan produksi, gunakan mode terautentikasi seperti AES-GCM atau ChaCha20-Poly1305.
- Keamanan sepenuhnya bergantung pada **kekuatan password**. Gunakan password yang panjang dan unik.
- Password yang hilang tidak dapat dipulihkan.

## Tim

| Nama               | NIM            |
| ------------------ | -------------- |
| Yudi Irawan        | F11.2025.00209 |
| Syandana Qatrunada | F11.2025.00206 |

Mata Kuliah Kriptografi · Teknik Informatika · UDINUS · 2026

## Lisensi

Dibuat untuk keperluan akademik. Silakan tambahkan berkas `LICENSE` (misalnya MIT) jika repositori ini akan dibuka untuk umum.
