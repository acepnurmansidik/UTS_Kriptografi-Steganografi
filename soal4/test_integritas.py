"""
Soal 4 - Skenario pengujian integritas.
Jalankan:  python test_integritas.py
Kata sandi diambil dari UTS_KRIPTO_PASSWORD. Bila tidak ada, program membuat
kata sandi acak sementara (tidak pernah dicetak) agar demo tetap berjalan.
"""
import copy
import json
import os
import secrets

from secure_message import (IntegrityError, b64d, b64e, decrypt_without_mac,
                            protect, rotate, time_kdf, verify_and_open)


def check(label, pkg, pw):
    try:
        pt = verify_and_open(pkg, pw)
        print(f"  [{label}]\n      -> DITERIMA: {pt.decode()}")
    except IntegrityError as e:
        print(f"  [{label}]\n      -> DITOLAK: {e}")


def main():
    pw = os.environ.get("UTS_KRIPTO_PASSWORD", "").encode() or secrets.token_urlsafe(16).encode()
    wrong_pw = secrets.token_urlsafe(16).encode()

    print("=== SOAL 4: KDF + HMAC-SHA-256 ===")
    print("Sumber kata sandi:", "variabel lingkungan" if os.environ.get("UTS_KRIPTO_PASSWORD")
          else "acak sementara (demo)", "- nilai tidak ditampilkan\n")

    print("Waktu penurunan kunci (1x):")
    print(f"  Argon2id (t=3, m=64 MiB, p=4)     : {time_kdf('argon2id', pw):.3f} detik")
    print(f"  PBKDF2-HMAC-SHA256 (600.000 iter) : {time_kdf('pbkdf2-sha256', pw):.3f} detik")
    print("  -> lambat secara sengaja agar tebakan kata sandi massal mahal\n")

    msg = b'{"nim":"DUMMY-0001","mk":"IF502","nilai_uts":85}'
    pkg = protect(msg, pw, key_id="kunci-2026-12")
    pkg2 = protect(msg, pw, key_id="kunci-2026-12")
    print("Paket terlindungi (disimpan/dikirim):")
    print("  " + json.dumps(pkg, indent=2).replace("\n", "\n  "))
    print(f"\nSalt pesan #1: {pkg['kdf']['salt']}")
    print(f"Salt pesan #2: {pkg2['kdf']['salt']}  (pesan & sandi sama, salt berbeda)")
    print(f"Ciphertext sama? {pkg['ciphertext'] == pkg2['ciphertext']}\n")

    print("Uji integritas:")
    check("1. Paket asli", pkg, pw)

    # Serangan bit-flipping: ubah '85' menjadi '95' tanpa tahu kunci.
    # Pada mode CTR, ciphertext = plaintext XOR keystream, jadi XOR yang sama
    # pada ciphertext langsung mengubah plaintext di posisi yang sama.
    t = copy.deepcopy(pkg)
    ct = bytearray(b64d(t["ciphertext"]))
    pos = msg.index(b"85")
    ct[pos] ^= ord("8") ^ ord("9")
    t["ciphertext"] = b64e(bytes(ct))
    print("  [2a. Nilai diubah 85 -> 95, dekripsi TANPA cek HMAC (cara salah)]")
    print(f"      -> {decrypt_without_mac(t, pw).decode()}   <- perubahan lolos tanpa terdeteksi!")
    check("2b. Paket yang sama, DENGAN cek HMAC", t, pw)

    t = copy.deepcopy(pkg); t["key_id"] = "kunci-palsu"
    check("3. Header key_id diubah", t, pw)
    t = copy.deepcopy(pkg); t["kdf"]["salt"] = b64e(os.urandom(16))
    check("4. Salt diganti", t, pw)
    t = copy.deepcopy(pkg); t["hmac"] = "0" * 64
    check("5. Tag HMAC dipalsukan", t, pw)
    check("6. Kata sandi salah", pkg, wrong_pw)

    print("\nRotasi kunci:")
    new_pw = secrets.token_urlsafe(16).encode()
    rotated = rotate(pkg, pw, new_pw, new_key_id="kunci-2027-03")
    print(f"  key_id lama: {pkg['key_id']} -> key_id baru: {rotated['key_id']}")
    check("7. Paket hasil rotasi dibuka dengan kunci baru", rotated, new_pw)
    check("8. Paket hasil rotasi dibuka dengan kunci lama", rotated, pw)


if __name__ == "__main__":
    main()
