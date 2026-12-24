# BrankasKita

Brankas darurat digital: berkas dienkripsi AES-256-GCM di browser, kuncinya dipecah 3-dari-5 dengan Shamir's Secret Sharing. Tugas Kriptografi (UDINUS), tim BrankasKita - Raditya Adiputra (A11.2024.15580).

## Kebutuhan
- Python 3.9+ (hanya pustaka standar: http.server, sqlite3). Tidak ada dependensi pip.
- Browser modern (Chrome/Firefox) dengan Web Crypto, dibuka lewat `http://localhost`.
- Opsional untuk uji: `pip install playwright` lalu `playwright install chromium`.

## Menjalankan
```
python3 server.py        # lalu buka http://localhost:8000
python3 test/e2e.py      # uji otomatis (server harus berjalan)
```

## Struktur
- `server.py` : backend REST + penyimpanan SQLite (`brankas.db`). Hanya menerima ciphertext.
- `static/index.html` : frontend (Buat Brankas, Buka Brankas, Panduan).
- `static/shamir.js` : Shamir's Secret Sharing di GF(2^8), ditulis sendiri (lihat catatan).
- `test/` : data uji dan skrip uji end-to-end.

## Pengelolaan kunci
Kunci AES dibangkitkan di browser, dipecah, lalu dihapus dari memori. Kunci dan bagian kunci tidak pernah dikirim ke server dan tidak disimpan; hanya ditampilkan sekali kepada pemilik.

## Catatan
`shamir.js` adalah implementasi sendiri untuk keperluan belajar, belum diaudit. Untuk produksi, ganti dengan pustaka teraudit.
Gunakan hanya data uji; jangan simpan rahasia asli pada prototipe ini.
