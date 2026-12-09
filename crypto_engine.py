"""
crypto_engine.py
Mesin enkripsi/dekripsi file untuk tugas Kriptografi.

Algoritma  : AES-256-CBC (cipher blok) dan ChaCha20 (cipher aliran)
Kunci      : diturunkan dari password dengan scrypt (salt acak per file)
Pemrosesan : per potongan (chunk) 1 MB, jadi file besar/video tidak memenuhi RAM
Integritas : SHA-256 file asli disimpan di akhir file terenkripsi, lalu
             diverifikasi otomatis saat dekripsi.

Format file terenkripsi (.enc):
  [MAGIC 4B][algo 1B][salt 16B][iv/nonce 16B atau 12B][key-check 32B]
  [panjang ekstensi 1B][ekstensi asli][isi terenkripsi ...][SHA-256 plaintext 32B]
"""

import hashlib
import hmac
import os
import time

from Crypto.Cipher import AES, ChaCha20
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

MAGIC = b"UKRP"
CHUNK = 1024 * 1024  # 1 MB (kelipatan 16, wajib untuk AES-CBC)
SALT_LEN = 16
CHECK_LEN = 32
TAG_LEN = 32

ALGOS = {"AES-256-CBC": 1, "ChaCha20": 2}
IV_LEN = {1: 16, 2: 12}  # AES-CBC: IV 16 byte, ChaCha20: nonce 12 byte


class CryptoError(Exception):
    """Error yang pesannya aman ditampilkan langsung ke pengguna."""


# ----------------------------------------------------------------- utilitas
def derive_keys(password: str, salt: bytes):
    """Turunkan 64 byte dari password: 32 byte kunci enkripsi + 32 byte kunci cek."""
    material = scrypt(password.encode("utf-8"), salt, 64, N=2 ** 14, r=8, p=1)
    return material[:32], material[32:]


def _key_check(check_key: bytes) -> bytes:
    return hmac.new(check_key, b"uas-kripto-check", hashlib.sha256).digest()


def _unique_path(path: str) -> str:
    """Jangan menimpa file yang sudah ada: tambahkan _1, _2, dst."""
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base}_{i}{ext}"):
        i += 1
    return f"{base}_{i}{ext}"


def sha256_file(path: str, progress_cb=None) -> str:
    h = hashlib.sha256()
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as f:
        while True:
            data = f.read(CHUNK)
            if not data:
                break
            h.update(data)
            done += len(data)
            if progress_cb:
                progress_cb(done, total)
    return h.hexdigest()


def _read_header(fin):
    try:
        if fin.read(4) != MAGIC:
            raise CryptoError("Ini bukan file hasil enkripsi program ini.")
        algo_id = fin.read(1)[0]
        if algo_id not in IV_LEN:
            raise CryptoError("Algoritma pada header tidak dikenal.")
        salt = fin.read(SALT_LEN)
        iv = fin.read(IV_LEN[algo_id])
        keycheck = fin.read(CHECK_LEN)
        ext_len = fin.read(1)[0]
        ext = fin.read(ext_len).decode("utf-8")
        if len(salt) != SALT_LEN or len(iv) != IV_LEN[algo_id] or len(keycheck) != CHECK_LEN:
            raise CryptoError("Header file rusak atau terpotong.")
    except (IndexError, UnicodeDecodeError):
        raise CryptoError("Header file rusak atau terpotong.")
    return algo_id, salt, iv, keycheck, ext, fin.tell()


# ---------------------------------------------------------------- enkripsi
def encrypt_file(in_path, password, algo_name, progress_cb=None):
    """Enkripsi file. Hasil disimpan di samping file asli dengan akhiran .enc"""
    if algo_name not in ALGOS:
        raise CryptoError("Algoritma tidak dikenal.")
    algo_id = ALGOS[algo_name]

    salt = get_random_bytes(SALT_LEN)
    iv = get_random_bytes(IV_LEN[algo_id])
    key, check_key = derive_keys(password, salt)
    ext = os.path.splitext(in_path)[1].encode("utf-8")[:255]
    header = (MAGIC + bytes([algo_id]) + salt + iv + _key_check(check_key)
              + bytes([len(ext)]) + ext)

    total = os.path.getsize(in_path)
    out_path = _unique_path(in_path + ".enc")
    h = hashlib.sha256()

    start = time.perf_counter()  # waktu proses (di luar derivasi kunci)
    try:
        with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
            fout.write(header)
            if algo_id == 1:
                _encrypt_cbc(fin, fout, key, iv, total, h, progress_cb)
            else:
                _encrypt_stream(fin, fout, key, iv, total, h, progress_cb)
            fout.write(h.digest())
    except BaseException:
        if os.path.exists(out_path):
            os.remove(out_path)
        raise
    elapsed = time.perf_counter() - start

    return {
        "mode": "encrypt", "algo": algo_name, "in_path": in_path,
        "out_path": out_path, "in_size": total,
        "out_size": os.path.getsize(out_path),
        "elapsed": elapsed, "sha256": h.hexdigest(), "verified": None,
    }


def _encrypt_cbc(fin, fout, key, iv, total, h, cb):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    remaining, done = total, 0
    while True:
        data = fin.read(min(CHUNK, remaining))
        remaining -= len(data)
        done += len(data)
        h.update(data)
        if remaining <= 0:  # potongan terakhir: beri padding PKCS7
            fout.write(cipher.encrypt(pad(data, 16)))
            if cb:
                cb(done, total)
            break
        fout.write(cipher.encrypt(data))
        if cb:
            cb(done, total)


def _encrypt_stream(fin, fout, key, nonce, total, h, cb):
    cipher = ChaCha20.new(key=key, nonce=nonce)
    done = 0
    while done < total:
        data = fin.read(min(CHUNK, total - done))
        if not data:
            break
        h.update(data)
        fout.write(cipher.encrypt(data))
        done += len(data)
        if cb:
            cb(done, total)


# ---------------------------------------------------------------- dekripsi
def decrypt_file(in_path, password, progress_cb=None):
    """Dekripsi file .enc. Algoritma dibaca otomatis dari header file."""
    file_size = os.path.getsize(in_path)
    with open(in_path, "rb") as fin:
        algo_id, salt, iv, keycheck, ext, header_len = _read_header(fin)
        key, check_key = derive_keys(password, salt)
        if not hmac.compare_digest(keycheck, _key_check(check_key)):
            raise CryptoError("Password salah.")

        body_len = file_size - header_len - TAG_LEN
        if body_len < 0 or (algo_id == 1 and (body_len < 16 or body_len % 16)):
            raise CryptoError("File terenkripsi rusak atau terpotong.")

        base = in_path[:-4] if in_path.lower().endswith(".enc") else in_path
        out_path = _unique_path(os.path.splitext(base)[0] + "_dekripsi" + ext)
        h = hashlib.sha256()

        start = time.perf_counter()
        try:
            with open(out_path, "wb") as fout:
                if algo_id == 1:
                    _decrypt_cbc(fin, fout, key, iv, body_len, h, progress_cb)
                else:
                    _decrypt_stream(fin, fout, key, iv, body_len, h, progress_cb)
            tag = fin.read(TAG_LEN)
            if not hmac.compare_digest(tag, h.digest()):
                raise CryptoError("Hash SHA-256 tidak cocok: file rusak atau telah diubah.")
        except BaseException:
            if os.path.exists(out_path):
                os.remove(out_path)
            raise
        elapsed = time.perf_counter() - start

    algo_name = [k for k, v in ALGOS.items() if v == algo_id][0]
    return {
        "mode": "decrypt", "algo": algo_name, "in_path": in_path,
        "out_path": out_path, "in_size": file_size,
        "out_size": os.path.getsize(out_path),
        "elapsed": elapsed, "sha256": h.hexdigest(), "verified": True,
    }


def _decrypt_cbc(fin, fout, key, iv, body_len, h, cb):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    remaining, done = body_len, 0
    while remaining > 0:
        data = fin.read(min(CHUNK, remaining))
        remaining -= len(data)
        done += len(data)
        plain = cipher.decrypt(data)
        if remaining <= 0:
            try:
                plain = unpad(plain, 16)
            except ValueError:
                raise CryptoError("Padding tidak valid: file rusak.")
        h.update(plain)
        fout.write(plain)
        if cb:
            cb(done, body_len)


def _decrypt_stream(fin, fout, key, nonce, body_len, h, cb):
    cipher = ChaCha20.new(key=key, nonce=nonce)
    done = 0
    while done < body_len:
        data = fin.read(min(CHUNK, body_len - done))
        if not data:
            break
        plain = cipher.decrypt(data)
        h.update(plain)
        fout.write(plain)
        done += len(data)
        if cb:
            cb(done, body_len)
