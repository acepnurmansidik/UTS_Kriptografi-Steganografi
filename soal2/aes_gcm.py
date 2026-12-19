"""
Soal 2b - Enkripsi AES-256-GCM dengan library terverifikasi `cryptography`
(pyca/cryptography, memakai OpenSSL di belakangnya). TIDAK membuat AES sendiri.

Demonstrasi:
1. Enkripsi & dekripsi data nilai dummy (dengan AAD = metadata yang tidak
   dirahasiakan tapi harus utuh).
2. Ciphertext diubah 1 bit  -> dekripsi DITOLAK (InvalidTag).
3. AAD diubah                -> dekripsi DITOLAK.
4. Kunci salah               -> dekripsi DITOLAK.
5. Plaintext sama dienkripsi 2x dengan nonce berbeda -> ciphertext berbeda.
6. Bahaya nonce dipakai ulang: XOR dua ciphertext = XOR dua plaintext.
"""
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)                 # 96-bit, acak, BARU untuk tiap pesan
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)   # ct = ciphertext || tag(16 byte)
    return nonce, ct


def decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, aad)  # melempar InvalidTag bila tidak utuh


def try_decrypt(label, key, nonce, ct, aad):
    try:
        pt = decrypt(key, nonce, ct, aad)
        print(f"  [{label}] DITERIMA -> {pt.decode()[:60]}...")
    except InvalidTag:
        print(f"  [{label}] DITOLAK (InvalidTag) - data/kunci tidak cocok")


def main():
    # Kunci sesi acak 256-bit. Pada sistem nyata kunci ini diturunkan/dikelola
    # seperti di Soal 4, tidak ditulis di kode dan tidak dicetak ke layar.
    key = AESGCM.generate_key(bit_length=256)

    record = {"nim": "DUMMY-0001", "mata_kuliah": "IF502", "uts": 85, "uas": None}
    plaintext = json.dumps(record).encode()
    aad = b"kampus=dummy;jenis=nilai;versi=1"

    print("=== SOAL 2b: AES-256-GCM (library cryptography) ===")
    print(f"Plaintext       : {plaintext.decode()}")
    print(f"AAD             : {aad.decode()}")
    nonce, ct = encrypt(key, plaintext, aad)
    print(f"Panjang kunci   : {len(key) * 8} bit (nilai kunci tidak ditampilkan)")
    print(f"Nonce (hex)     : {nonce.hex()}  ({len(nonce)} byte)")
    print(f"Ciphertext (hex): {ct[:-16].hex()}")
    print(f"Tag GCM (hex)   : {ct[-16:].hex()}  (16 byte)")
    print(f"Ukuran          : plaintext {len(plaintext)} B -> ciphertext+tag {len(ct)} B\n")

    print("Uji dekripsi:")
    try_decrypt("asli", key, nonce, ct, aad)
    tampered = bytearray(ct); tampered[5] ^= 0x01
    try_decrypt("ciphertext diubah 1 bit", key, nonce, bytes(tampered), aad)
    try_decrypt("AAD diubah", key, nonce, ct, b"kampus=dummy;jenis=nilai;versi=2")
    try_decrypt("kunci salah", AESGCM.generate_key(bit_length=256), nonce, ct, aad)
    try_decrypt("nonce salah", key, os.urandom(12), ct, aad)

    print("\nPlaintext sama, nonce berbeda:")
    n2, ct2 = encrypt(key, plaintext, aad)
    print(f"  ct #1 = {ct[:16].hex()}...")
    print(f"  ct #2 = {ct2[:16].hex()}...")
    print(f"  Sama? {ct == ct2}  -> pola plaintext tidak bocor")

    print("\nBahaya nonce dipakai ulang (JANGAN dilakukan):")
    p1 = b"NILAI MHS A = 85"
    p2 = b"NILAI MHS B = 60"
    fixed = os.urandom(12)
    c1 = AESGCM(key).encrypt(fixed, p1, None)[:-16]
    c2 = AESGCM(key).encrypt(fixed, p2, None)[:-16]
    xor_c = bytes(a ^ b for a, b in zip(c1, c2))
    xor_p = bytes(a ^ b for a, b in zip(p1, p2))
    print(f"  C1 XOR C2 = {xor_c.hex()}")
    print(f"  P1 XOR P2 = {xor_p.hex()}")
    print(f"  Sama? {xor_c == xor_p}  -> penyerang yang tahu P1 bisa memperoleh P2")
    recovered_p2 = bytes(a ^ b for a, b in zip(xor_c, p1))
    print(f"  P2 terungkap tanpa kunci: {recovered_p2.decode()}")


if __name__ == "__main__":
    main()
