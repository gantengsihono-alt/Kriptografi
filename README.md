# BrankasKita

Brankas darurat digital: berkas dienkripsi AES-256-GCM di browser, kuncinya dipecah 3-dari-5 dengan Shamir's Secret Sharing. Tugas Kriptografi (UDINUS), tim BrankasKita - Raditya Adiputra (A11.2024.15580).

## Kebutuhan
- Python 3.9+ (hanya pustaka standar: http.server, sqlite3). Tidak ada dependensi pip untuk aplikasi.
- Browser modern (Chrome/Firefox), dibuka lewat `http://localhost`.
- Untuk menjalankan uji otomatis: `pip install playwright` lalu `playwright install chromium`.

## Menjalankan aplikasi
```
python server.py        # lalu buka http://localhost:8000
```
Buat Brankas: pilih berkas (maks. 10 MB), simpan 5 bagian kunci yang tampil. Buka Brankas: tempel minimal 3 bagian kunci; brankas dikenali dari bagian kunci itu sendiri.

## Menjalankan uji otomatis
```
python tests/run_tests.py . 32 hasil.json
```
40 skenario (API dan antarmuka): alur normal, input tidak valid, kunci salah, data diubah, akses tanpa hak. Hasil tersimpan di `hasil.json`. Contoh hasil ada di `tests/hasil_awal.json` (sebelum perbaikan, 31/40) dan `tests/hasil_uji_ulang.json` (sesudah perbaikan, 40/40).

## Berkas
- `server.py` : backend REST + SQLite. Hanya menerima ciphertext, validasi ketat, tanpa daftar publik.
- `index.html` : frontend. `shamir.js` : Shamir's Secret Sharing di GF(2^8), ditulis sendiri.
- `tests/` : skrip uji dan hasil uji.

## Pengelolaan kunci
Kunci AES dibangkitkan di browser, dipecah, lalu dihapus dari memori. Kunci dan bagian kunci tidak pernah dikirim ke server dan tidak disimpan.

## Keterbatasan
`shamir.js` buatan sendiri dan belum diaudit; belum ada autentikasi/pembatasan laju untuk unggahan; hanya data uji.
