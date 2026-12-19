"""
Soal 3 - Steganografi LSB pada citra.

Cara kerja:
- Pesan diubah ke bit. 32 bit pertama = panjang pesan (byte), lalu isi pesan.
- Bit disisipkan ke Least Significant Bit (bit ke-0) tiap kanal R, G, B,
  berurutan dari piksel kiri-atas. Nilai piksel berubah paling banyak +-1.
- Citra hasil WAJIB disimpan lossless (PNG). JPEG akan merusak LSB.

Pengujian:
1. Kualitas: PSNR, MSE, SSIM untuk beberapa ukuran payload.
2. Ketahanan: kompresi JPEG (q=95/75/50) dan perubahan ukuran (50% lalu kembali).
3. Deteksi: histogram (pasangan nilai/PoV) dan serangan chi-square Westfeld-Pfitzmann.

Penggunaan:  python lsb_stego.py [path_citra_cover]
(default: cover.png = citra 'coffee' dari scikit-image, lisensi CC0.
 Kelompok disarankan memakai foto milik sendiri.)
"""
import io
import os
import sys
from pathlib import Path

import numpy as np
from PIL import Image
from scipy.stats import chi2
from skimage.metrics import structural_similarity
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).parent
OUT = HERE.parent / "hasil"
OUT.mkdir(exist_ok=True)
HEADER_BITS = 32


# ------------------------------------------------------------ embed/extract ---
def capacity_bytes(img: np.ndarray) -> int:
    return img.size // 8 - HEADER_BITS // 8


def embed(cover: np.ndarray, message: bytes) -> np.ndarray:
    if len(message) > capacity_bytes(cover):
        raise ValueError("Pesan terlalu besar untuk citra ini")
    header = len(message).to_bytes(4, "big")
    bits = np.unpackbits(np.frombuffer(header + message, dtype=np.uint8))
    flat = cover.flatten()                       # salinan
    flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits   # ganti bit terakhir
    return flat.reshape(cover.shape)


def extract(stego: np.ndarray) -> bytes:
    flat = stego.flatten()
    n = int.from_bytes(np.packbits(flat[:HEADER_BITS] & 1).tobytes(), "big")
    if n <= 0 or n > capacity_bytes(stego):
        raise ValueError(f"Header panjang tidak valid ({n}) - pesan rusak")
    bits = flat[HEADER_BITS: HEADER_BITS + n * 8] & 1
    return np.packbits(bits).tobytes()


def raw_payload_bits(stego: np.ndarray, nbits: int) -> np.ndarray:
    return stego.flatten()[:nbits] & 1


# ----------------------------------------------------------------- metrik ---
def mse(a, b):
    return float(np.mean((a.astype(np.float64) - b.astype(np.float64)) ** 2))


def psnr(a, b):
    m = mse(a, b)
    return float("inf") if m == 0 else 10 * np.log10(255 ** 2 / m)


def ssim(a, b):
    return structural_similarity(a, b, channel_axis=2, data_range=255)


# ------------------------------------------------------------- serangan ---
def jpeg(img, quality):
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, "JPEG", quality=quality)
    return np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))


def resize_back(img, scale=0.5):
    h, w = img.shape[:2]
    small = Image.fromarray(img).resize((int(w * scale), int(h * scale)), Image.BILINEAR)
    return np.array(small.resize((w, h), Image.BILINEAR))


def chi_square_attack(img: np.ndarray, fraction: float) -> float:
    """Serangan chi-square (Westfeld & Pfitzmann, 1999).
    Penyisipan LSB membuat jumlah nilai 2k dan 2k+1 (pasangan nilai/PoV)
    cenderung sama. Uji ini mengukur seberapa 'rata' pasangan tersebut pada
    bagian awal citra. p-value mendekati 1 -> kemungkinan besar ada pesan."""
    flat = img.flatten()
    sample = flat[: max(1, int(flat.size * fraction))]
    hist = np.bincount(sample, minlength=256).astype(np.float64)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2
    mask = expected > 4                      # syarat uji chi-square
    stat = np.sum((even[mask] - expected[mask]) ** 2 / expected[mask])
    dof = int(mask.sum()) - 1
    return float(1 - chi2.cdf(stat, dof)) if dof > 0 else 0.0


# ------------------------------------------------------------------- main ---
def make_plain(nbytes: int) -> bytes:
    base = ("[DATA DUMMY] Rekap nilai UTS Kriptografi kelas uji: "
            "DUMMY-0001=85; DUMMY-0002=78; DUMMY-0003=90; DUMMY-0004=62. ").encode()
    return (base * (nbytes // len(base) + 1))[:nbytes]


# Pesan dienkripsi dulu dengan AES-256-GCM (Soal 2) sebelum disembunyikan:
# steganografi menyembunyikan KEBERADAAN pesan, kriptografi menyembunyikan ISI.
# Kunci dibuat acak saat program berjalan dan tidak ditampilkan.
STEGO_KEY = AESGCM.generate_key(bit_length=256)


def make_message(nbytes: int) -> bytes:
    """Hasil: nonce(12) || ciphertext || tag(16), total tepat nbytes byte."""
    nonce = os.urandom(12)
    return nonce + AESGCM(STEGO_KEY).encrypt(nonce, make_plain(nbytes - 28), None)


def open_message(blob: bytes) -> bytes:
    return AESGCM(STEGO_KEY).decrypt(blob[:12], blob[12:], None)


def main():
    cover_path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "cover.png"
    cover = np.array(Image.open(cover_path).convert("RGB"))
    cap = capacity_bytes(cover)
    print("=== SOAL 3: STEGANOGRAFI LSB ===")
    print("Pesan dummy dienkripsi AES-256-GCM dulu, lalu disisipkan (encrypt-then-embed).")
    print(f"Citra cover : {cover_path.name}  {cover.shape[1]}x{cover.shape[0]} piksel, RGB")
    print(f"Kapasitas   : {cap} byte (1 bit per kanal warna)\n")

    payloads = {"kecil (~1%)": int(cap * 0.01), "25%": int(cap * 0.25),
                "50%": int(cap * 0.50), "100%": cap}
    stegos = {}

    # ---------- 1. kualitas ----------
    print("Tabel 1. Kualitas citra stego dibanding cover")
    print(f"{'Payload':<12}{'Byte':>8}{'MSE':>10}{'PSNR (dB)':>11}{'SSIM':>9}{'Ekstrak OK':>12}")
    rows_q = []
    for name, n in payloads.items():
        msg = make_message(n)
        st = embed(cover, msg)
        stegos[name] = (st, msg)
        ok = extract(st) == msg and open_message(extract(st)) == make_plain(n - 28)
        r = (name, n, mse(cover, st), psnr(cover, st), ssim(cover, st), ok)
        rows_q.append(r)
        print(f"{r[0]:<12}{r[1]:>8}{r[2]:>10.4f}{r[3]:>11.2f}{r[4]:>9.5f}{str(r[5]):>12}")
    Image.fromarray(stegos["kecil (~1%)"][0]).save(OUT / "soal3_stego_kecil.png")
    Image.fromarray(stegos["100%"][0]).save(OUT / "soal3_stego_100persen.png")
    Image.fromarray(cover).save(OUT / "soal3_cover.png")

    # ---------- 2. ketahanan ----------
    st, msg = stegos["kecil (~1%)"]
    nbits = HEADER_BITS + len(msg) * 8
    ref_bits = raw_payload_bits(st, nbits)
    attacks = {"Tanpa serangan (PNG)": st,
               "JPEG q=95": jpeg(st, 95), "JPEG q=75": jpeg(st, 75),
               "JPEG q=50": jpeg(st, 50), "Resize 50% lalu kembali": resize_back(st)}
    print(f"\nTabel 2. Ketahanan pesan (payload kecil, {len(msg)} byte)")
    print(f"{'Perlakuan':<26}{'Bit benar':>11}{'PSNR vs stego':>15}{'Pesan utuh':>12}")
    rows_r = []
    for name, im in attacks.items():
        acc = float(np.mean(raw_payload_bits(im, nbits) == ref_bits)) * 100
        try:
            intact = extract(im) == msg
        except ValueError:
            intact = False
        p = psnr(st, im)
        rows_r.append((name, acc, p, intact))
        ptxt = "-" if p == float("inf") else f"{p:.2f}"
        print(f"{name:<26}{acc:>10.2f}%{ptxt:>15}{str(intact):>12}")
    Image.fromarray(attacks["JPEG q=75"]).save(OUT / "soal3_stego_setelah_jpeg75.jpg", quality=95)

    # ---------- 3. deteksi ----------
    fracs = np.linspace(0.01, 1.0, 50)
    print("\nTabel 3. Serangan chi-square (p-value; ~1 = terdeteksi ada pesan)")
    print(f"{'Citra':<24}{'5% awal':>10}{'25% awal':>10}{'100%':>10}")
    curves = {"Cover (asli)": cover}
    curves.update({f"Stego {k}": v[0] for k, v in stegos.items()})
    plain_full = embed(cover, make_plain(cap))
    curves["Stego 100% teks polos"] = plain_full
    rows_c = []
    for name, im in curves.items():
        vals = [chi_square_attack(im, f) for f in (0.05, 0.25, 1.0)]
        rows_c.append((name, *vals))
        print(f"{name:<24}{vals[0]:>10.4f}{vals[1]:>10.4f}{vals[2]:>10.4f}")

    # grafik chi-square
    fig, ax = plt.subplots(figsize=(9, 4))
    colors = ["#333333", "#90be6d", "#f9c74f", "#f8961e", "#e63946", "#7b2cbf"]
    for (name, im), c in zip(curves.items(), colors):
        ax.plot(fracs * 100, [chi_square_attack(im, f) for f in fracs], label=name, color=c, lw=2,
                ls="--" if "polos" in name else "-")
    ax.set_xlabel("Bagian citra yang diuji (%) dari kiri-atas")
    ax.set_ylabel("p-value (peluang ada penyisipan)")
    ax.set_title("Serangan chi-square pada citra cover dan stego")
    ax.legend(); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(OUT / "soal3_chisquare.png", dpi=150)

    # grafik histogram (kanal merah, rentang sempit agar pasangan nilai terlihat)
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6), sharey=True)
    lo, hi = 100, 140
    for ax, (name, im) in zip(axes, [("Cover", cover), ("Stego 100%", stegos["100%"][0])]):
        h = np.bincount(im[..., 0].ravel(), minlength=256)[lo:hi]
        ax.bar(range(lo, hi), h, color=["#2a6f97" if v % 2 == 0 else "#e07a5f" for v in range(lo, hi)])
        ax.set_title(f"Histogram kanal R - {name}")
        ax.set_xlabel("Nilai piksel (biru = genap, oranye = ganjil)")
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Jumlah piksel")
    fig.tight_layout(); fig.savefig(OUT / "soal3_histogram.png", dpi=150)

    # perbandingan visual + bidang LSB
    fig, axes = plt.subplots(2, 3, figsize=(12, 5.6))
    panels = [("Cover", cover), ("Stego kecil (~1%)", stegos["kecil (~1%)"][0]),
              ("Stego 100%", stegos["100%"][0])]
    for i, (name, im) in enumerate(panels):
        axes[0, i].imshow(im); axes[0, i].set_title(name)
        axes[1, i].imshow((im[..., 0] & 1) * 255, cmap="gray")
        axes[1, i].set_title(f"Bidang LSB kanal R - {name}")
    for a in axes.ravel():
        a.axis("off")
    fig.tight_layout(); fig.savefig(OUT / "soal3_perbandingan_visual.png", dpi=130)


if __name__ == "__main__":
    main()
