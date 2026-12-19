# Proyek UTS Kriptografi & Steganografi (data dummy)

## Persiapan
```
python -m venv .venv
# Windows: .venv\Scripts\activate   |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Menjalankan
| Soal | Perintah | Hasil |
|---|---|---|
| 2a Vigenère + analisis frekuensi | `python soal2/vigenere.py` | `hasil/soal2_frekuensi_vigenere.png`, `hasil/soal2_ic_panjang_kunci.png` |
| 2b AES-256-GCM | `python soal2/aes_gcm.py` | output terminal |
| 3 Steganografi LSB | `python soal3/lsb_stego.py [foto_kelompok.png]` | citra & grafik di `hasil/` |
| 4 KDF + HMAC | `cd soal4` lalu `python test_integritas.py` | output terminal |

Untuk Soal 4, isi kata sandi lewat variabel lingkungan `UTS_KRIPTO_PASSWORD`
(lihat `soal4/.env.example`). Jika kosong, program memakai kata sandi acak
sementara. Kata sandi/kunci tidak pernah dicetak.

Catatan: nonce, salt, dan ciphertext berubah tiap kali program dijalankan, jadi
angka heksadesimal di tangkapan layar kalian akan berbeda dari laporan — itu normal.
Hasil PSNR/chi-square bisa sedikit berbeda karena pesan terenkripsi acak.

Citra `soal3/cover.png` adalah citra "coffee" dari scikit-image (CC0).
Lebih baik ganti dengan foto milik kelompok sendiri.
# UTS_Kriptografi-Steganografi-
# UTS_Kriptografi-Steganografi-
# UTS_Kriptografi-Steganografi
