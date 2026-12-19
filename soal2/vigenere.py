"""
Soal 2a - Cipher klasik Vigenere + serangan analisis frekuensi.

Alur program:
1. Enkripsi pesan dummy (data nilai) dengan Vigenere.
2. Penyerang HANYA memegang ciphertext (ciphertext-only attack):
   a. Menebak panjang kunci dengan Index of Coincidence (IC).
   b. Memecah ciphertext per kolom; tiap kolom = Caesar cipher biasa.
   c. Menebak geseran tiap kolom dengan uji chi-square terhadap
      frekuensi huruf bahasa Indonesia (dihitung dari korpus referensi).
3. Kunci ditemukan -> plaintext terbuka tanpa tahu kunci.

Semua data adalah data dummy buatan kelompok.
"""
from collections import Counter
from pathlib import Path
import string

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ALPHABET = string.ascii_uppercase
HERE = Path(__file__).parent
OUT = HERE.parent / "hasil"
OUT.mkdir(exist_ok=True)


# ---------------------------------------------------------------- cipher ---
def only_letters(text: str) -> str:
    """Ambil huruf A-Z saja (huruf besar), buang spasi/angka/tanda baca."""
    return "".join(c for c in text.upper() if c in ALPHABET)


def vigenere(text: str, key: str, decrypt: bool = False) -> str:
    """Enkripsi/dekripsi Vigenere. Karakter non-huruf dibiarkan apa adanya."""
    key = only_letters(key)
    out, j = [], 0
    for ch in text.upper():
        if ch in ALPHABET:
            shift = ALPHABET.index(key[j % len(key)])
            if decrypt:
                shift = -shift
            out.append(ALPHABET[(ALPHABET.index(ch) + shift) % 26])
            j += 1
        else:
            out.append(ch)
    return "".join(out)


# -------------------------------------------------------------- serangan ---
def letter_freq(text: str) -> dict:
    """Frekuensi relatif tiap huruf A-Z."""
    t = only_letters(text)
    c = Counter(t)
    return {a: c.get(a, 0) / len(t) for a in ALPHABET}


def index_of_coincidence(text: str) -> float:
    """IC = peluang dua huruf acak dari teks sama. Teks bahasa alami ~0,06-0,07,
    teks acak ~1/26 = 0,0385."""
    t = only_letters(text)
    n = len(t)
    c = Counter(t)
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1))


def guess_key_length(ct: str, max_len: int = 12):
    """Untuk tiap kandidat panjang kunci L, pecah ciphertext menjadi L kolom
    dan hitung rata-rata IC. Panjang kunci yang benar memberi IC tinggi
    (mirip bahasa alami) karena tiap kolom hanya digeser satu huruf yang sama."""
    t = only_letters(ct)
    scores = {}
    for L in range(1, max_len + 1):
        cols = [t[i::L] for i in range(L)]
        scores[L] = sum(index_of_coincidence(c) for c in cols) / L
    return scores


def chi_square(observed_text: str, expected: dict) -> float:
    n = len(observed_text)
    c = Counter(observed_text)
    return sum((c.get(a, 0) - n * expected[a]) ** 2 / (n * expected[a] + 1e-9)
               for a in ALPHABET)


def recover_key(ct: str, L: int, ref_freq: dict) -> str:
    """Tiap kolom dicoba digeser 0..25; geseran dengan chi-square terkecil
    (paling mirip bahasa Indonesia) dianggap huruf kunci."""
    t = only_letters(ct)
    key = ""
    for i in range(L):
        col = t[i::L]
        best = min(range(26), key=lambda s: chi_square(
            "".join(ALPHABET[(ALPHABET.index(ch) - s) % 26] for ch in col), ref_freq))
        key += ALPHABET[best]
    return key


# ------------------------------------------------------------------ main ---
def main():
    plaintext = (HERE / "plaintext_dummy.txt").read_text(encoding="utf-8")
    reference = (HERE / "korpus_referensi.txt").read_text(encoding="utf-8")
    KEY = "SIBERASIA"          # kunci dummy untuk demonstrasi saja

    ct = vigenere(plaintext, KEY)
    print("=== SOAL 2a: VIGENERE ===")
    print(f"Kunci (dummy)          : {KEY} (panjang {len(KEY)})")
    print(f"Jumlah huruf plaintext : {len(only_letters(plaintext))}")
    print("Plaintext (80 karakter pertama):\n ", plaintext[:80].replace("\n", " "))
    print("Ciphertext (80 karakter pertama):\n ", ct[:80].replace("\n", " "))
    assert vigenere(ct, KEY, decrypt=True) == plaintext.upper()
    print("Dekripsi dengan kunci benar -> kembali ke plaintext: OK\n")

    # --- Serangan: penyerang hanya punya ct ---
    ref = letter_freq(reference)
    print("--- Serangan ciphertext-only ---")
    print(f"IC plaintext  : {index_of_coincidence(plaintext):.4f}")
    print(f"IC ciphertext : {index_of_coincidence(ct):.4f}  (mendekati acak 0,0385)")
    scores = guess_key_length(ct)
    print("Rata-rata IC per kandidat panjang kunci:")
    for L, s in scores.items():
        print(f"  L={L:2d}  IC={s:.4f}" + ("   <-- tertinggi" if s == max(scores.values()) else ""))
    # ambil L terkecil yang IC-nya mendekati IC bahasa (hindari kelipatan)
    best_ic = max(scores.values())
    L = min(l for l, s in scores.items() if s >= 0.9 * best_ic)
    print(f"Tebakan panjang kunci  : {L}")
    found = recover_key(ct, L, ref)
    print(f"Kunci hasil serangan   : {found}")
    recovered = vigenere(ct, found, decrypt=True)
    print("Plaintext hasil serangan (80 karakter pertama):\n ",
          recovered[:80].replace("\n", " "))
    print(f"Serangan berhasil?     : {found == KEY}")

    # --- Grafik frekuensi ---
    fp, fc = letter_freq(plaintext), letter_freq(ct)
    x = range(26)
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar([i - 0.2 for i in x], [fp[a] * 100 for a in ALPHABET], 0.4,
           label="Plaintext", color="#2a6f97")
    ax.bar([i + 0.2 for i in x], [fc[a] * 100 for a in ALPHABET], 0.4,
           label="Ciphertext Vigenere", color="#e07a5f")
    ax.set_xticks(list(x)); ax.set_xticklabels(list(ALPHABET))
    ax.set_ylabel("Frekuensi (%)")
    ax.set_title("Frekuensi huruf: plaintext vs ciphertext Vigenere")
    ax.legend(); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(OUT / "soal2_frekuensi_vigenere.png", dpi=150)

    fig, ax = plt.subplots(figsize=(8, 3.5))
    ax.bar(list(scores.keys()), list(scores.values()), color="#2a6f97")
    ax.axhline(0.0385, ls="--", color="gray", label="Teks acak (0,0385)")
    ax.set_xlabel("Kandidat panjang kunci"); ax.set_ylabel("Rata-rata IC")
    ax.set_title("Index of Coincidence per panjang kunci")
    ax.legend(); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(OUT / "soal2_ic_panjang_kunci.png", dpi=150)


if __name__ == "__main__":
    main()
