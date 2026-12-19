"""
Soal 4 - Manajemen kunci dan integritas pesan.

Desain (Encrypt-then-MAC):
  kata sandi --[Argon2id / PBKDF2 + salt acak 16 byte]--> 64 byte materi kunci
      32 byte pertama  -> k_enc  (AES-256-CTR, kerahasiaan)
      32 byte terakhir -> k_mac  (HMAC-SHA-256, integritas + autentikasi)
  tag = HMAC(k_mac, header || nonce || ciphertext)
  Penerima MEMERIKSA tag dulu (perbandingan waktu-konstan) sebelum mendekripsi.

Kunci TIDAK ditulis di kode. Kata sandi diambil dari variabel lingkungan
UTS_KRIPTO_PASSWORD (lihat .env.example) atau diketik lewat getpass.
Salt dan parameter KDF disimpan bersama paket karena memang tidak rahasia.
"""
import base64
import getpass
import hashlib
import hmac
import json
import os
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# Parameter KDF (bisa dinaikkan seiring waktu; disimpan di paket agar bisa dibaca ulang)
ARGON2_PARAMS = {"t": 3, "m_kib": 64 * 1024, "p": 4}     # RFC 9106, opsi kedua
PBKDF2_ITER = 600_000                                     # OWASP untuk PBKDF2-HMAC-SHA256


class IntegrityError(Exception):
    """Dilempar bila tag HMAC tidak cocok -> pesan ditolak."""


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def get_password() -> bytes:
    pw = os.environ.get("UTS_KRIPTO_PASSWORD")
    if not pw:
        pw = getpass.getpass("Kata sandi (tidak ditampilkan): ")
    return pw.encode()


# ------------------------------------------------------------------- KDF ---
def derive_keys(password: bytes, kdf: dict) -> tuple[bytes, bytes]:
    salt = b64d(kdf["salt"])
    if kdf["alg"] == "argon2id":
        k = Argon2id(salt=salt, length=64, iterations=kdf["t"],
                     lanes=kdf["p"], memory_cost=kdf["m_kib"]).derive(password)
    elif kdf["alg"] == "pbkdf2-sha256":
        k = PBKDF2HMAC(algorithm=hashes.SHA256(), length=64, salt=salt,
                       iterations=kdf["iter"]).derive(password)
    else:
        raise ValueError("KDF tidak dikenal")
    return k[:32], k[32:]


def new_kdf_params(alg: str = "argon2id") -> dict:
    salt = b64e(os.urandom(16))           # salt acak BARU untuk tiap paket
    if alg == "argon2id":
        return {"alg": "argon2id", "salt": salt, **ARGON2_PARAMS}
    return {"alg": "pbkdf2-sha256", "salt": salt, "iter": PBKDF2_ITER}


# ------------------------------------------------------ protect / verify ---
def _mac_input(pkg: dict) -> bytes:
    header = {k: pkg[k] for k in ("v", "key_id", "kdf", "nonce")}
    canon = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    return canon + b"|" + b64d(pkg["ciphertext"])


def protect(plaintext: bytes, password: bytes, key_id: str, alg: str = "argon2id") -> dict:
    kdf = new_kdf_params(alg)
    k_enc, k_mac = derive_keys(password, kdf)
    nonce = os.urandom(16)
    enc = Cipher(algorithms.AES(k_enc), modes.CTR(nonce)).encryptor()
    pkg = {"v": 1, "key_id": key_id, "kdf": kdf, "nonce": b64e(nonce),
           "ciphertext": b64e(enc.update(plaintext) + enc.finalize())}
    pkg["hmac"] = hmac.new(k_mac, _mac_input(pkg), hashlib.sha256).hexdigest()
    return pkg


def verify_and_open(pkg: dict, password: bytes) -> bytes:
    k_enc, k_mac = derive_keys(password, pkg["kdf"])
    expected = hmac.new(k_mac, _mac_input(pkg), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, pkg["hmac"]):     # waktu-konstan
        raise IntegrityError("HMAC tidak cocok: pesan diubah atau kunci salah")
    dec = Cipher(algorithms.AES(k_enc), modes.CTR(b64d(pkg["nonce"]))).decryptor()
    return dec.update(b64d(pkg["ciphertext"])) + dec.finalize()


def decrypt_without_mac(pkg: dict, password: bytes) -> bytes:
    """HANYA untuk demonstrasi: dekripsi tanpa memeriksa HMAC (cara yang salah)."""
    k_enc, _ = derive_keys(password, pkg["kdf"])
    dec = Cipher(algorithms.AES(k_enc), modes.CTR(b64d(pkg["nonce"]))).decryptor()
    return dec.update(b64d(pkg["ciphertext"])) + dec.finalize()


def rotate(pkg: dict, old_pw: bytes, new_pw: bytes, new_key_id: str) -> dict:
    """Rotasi kunci: verifikasi dengan kunci lama, lindungi ulang dengan kunci baru
    (salt baru, key_id baru). Paket lama kemudian dihapus/diarsipkan."""
    return protect(verify_and_open(pkg, old_pw), new_pw, new_key_id, pkg["kdf"]["alg"])


def time_kdf(alg: str, password: bytes) -> float:
    t0 = time.perf_counter()
    derive_keys(password, new_kdf_params(alg))
    return time.perf_counter() - t0
