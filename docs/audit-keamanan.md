# Audit Keamanan KeyNest v1.1.3

Metode: skill `security-review` + `performing-cryptographic-audit-of-application`
(pemeriksaan manual kode Rust/frontend, dependensi, dan model ancaman).
Ini audit ahli lokal, bukan sertifikasi pihak ketiga.

## Desain kriptografi

| Bagian | Pilihan |
|---|---|
| Kunci brankas | acak 256-bit dari OsRng |
| Enkripsi data | XChaCha20-Poly1305 (AEAD), nonce acak 24 byte tiap simpan |
| KDF | Argon2id, 32 MiB, 3 iterasi, 1 lane, salt acak 16 byte per bungkus |
| Pembungkus kunci | password utama, 5 recovery code, jawaban 3 pertanyaan |
| Recovery code | 15 karakter alfabet 32 tanpa ambigu ≈ 75 bit entropi |
| Generator | OsRng, tiap kelas karakter dijamin muncul, Fisher–Yates |
| File di disk | `vault.json` ciphertext saja, izin 0600, tulis atomik tmp+rename |
| Anti tebak online | jeda bertingkat setelah 3× salah (5→300 detik) |
| Kunci di memori | `Zeroizing`, dihapus saat lock |

## Ancaman dari luar

- **HP hilang / file brankas dicuri**: penyerang hanya punya ciphertext.
  Kekuatan = password utama (Argon2id memperlambat tebakan offline).
  Password pendek/umum tetap bisa ditebak dengan GPU — meter kekuatan dan
  peringatan di aplikasi membantu, tidak menjamin.
- **Jawaban 3 pertanyaan** adalah mata rantai terlemah: hobi/makanan/umur
  sering bisa ditebak dari media sosial. Argon2id memperlambat, tapi
  pengguna diperingatkan memilih jawaban tidak umum. Ini trade-off yang
  diminta fitur lupa-password; recovery code jauh lebih kuat.
- **Recovery code bocor** = brankas terbuka. PDF berisi peringatan besar.
- **Favicon**: hanya HTTPS ke host yang dimasukkan pengguna, IP literal /
  localhost / .local ditolak, maks 256 KB, SVG ditolak (anti skrip),
  redirect maks 3. Sisa risiko: DNS rebinding ke IP lokal tidak sepenuhnya
  tertutup di level aplikasi; domain tujuan memang mengetahui IP pengguna
  saat logo diambil (dijelaskan di Kebijakan).
- **Clipboard**: password tersalin bisa dibaca aplikasi lain di Android
  lama; aplikasi mencoba mengosongkan clipboard setelah 30 detik.

## Ancaman dari dalam aplikasi

- XSS: semua data pengguna di-escape saat render; CSP ketat, tanpa
  script eksternal; logo hanya dataURL gambar raster terverifikasi magic byte.
- Password tidak pernah ditulis ke log; tidak ada telemetri/server.
- Saat terkunci, kunci dan password di memori di-zeroize; `get_vault`
  menolak bila terkunci. Saat terbuka, password entri ada di memori
  frontend (perlu untuk tampil/salin) — HP yang sudah di-root / malware
  dengan akses layar tetap bisa mencuri; tidak ada aplikasi yang kebal itu.
- Android: `allowBackup=false` dan `FLAG_SECURE` (anti screenshot/recent
  preview) dipasang pada proyek Android hasil generate.
- Dependensi: crate RustCrypto (argon2, chacha20poly1305), rand, zeroize,
  ureq (rustls). Versi terkunci di Cargo.lock.

## Batasan jujur

- Lupa password utama + semua recovery code + jawaban = data tidak bisa
  kembali. Tidak ada pintu belakang, sesuai desain.
- Belum ada biometrik, sinkronisasi, autofill, atau audit pihak ketiga.
- APK uji debug-signed; rilis publik perlu keystore sendiri.


Android: `scripts/patch-android.py` memasang `FLAG_SECURE` native di `MainActivity` (onCreate + onResume) saat workflow/local build membuat proyek Android, menghapus izin INTERNET, mematikan cleartext, dan `allowBackup=false`. Workflow gagal bila patch tidak terpasang.
