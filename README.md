# KeyNest — Password Manager Lokal (Rust)

Aplikasi Android (Tauri v2 + Rust) untuk menyimpan password per kategori/folder
bersarang. Semua data terenkripsi di HP sendiri, tanpa server dan tanpa akun.

## Fitur

- Folder di dalam folder, entri berisi nama,
  username, password, URL, catatan, favorit.
- Ikon akun lokal dari huruf awal nama; aplikasi **offline penuh** tanpa izin INTERNET dan tidak mengambil logo dari situs.

- Pertama kali dibuka tanpa password dan **tanpa data contoh**: folder,
  password, dan profil mulai kosong. Pengguna diarahkan membuat password
  utama di Pengaturan. Foto profil bisa diganti di Pengaturan.
- Navigasi bawah (bottom footer) terkunci di bawah layar; hanya area konten
  yang bergulir.
- Lupa password utama: 5 recovery code acak 15 karakter (disimpan sebagai PDF lewat pemilih lokasi Android)
  atau menjawab 3 pertanyaan (hobi, makanan kesukaan, umur).
- Generator password, analisis keamanan (lemah / dipakai ulang / lama),
  pencarian, auto-lock, salin password dengan pembersihan clipboard.
- Pengaturan ringkas: keterangan lengkap Kebijakan Privasi, Keamanan &
  Peringatan, dan Tentang dibuka dengan ketukan (expand), tidak memenuhi layar.
- Semua simbol memakai SVG inline lokal (tanpa emoji/font ikon), logo halaman
  pertama juga SVG inline sehingga tetap tampil offline di semua HP.
- Lima tema background (Ungu Senja, Biru Laut, Hijau Zamrud, Oranye Hangat,
  Malam Gelap) yang langsung berubah saat dipilih dan tersimpan di perangkat.

## Keamanan (ringkas)

- Kunci brankas acak 256-bit; data dienkripsi **XChaCha20-Poly1305**.
- Kunci dibungkus terpisah oleh password utama, tiap recovery code, dan
  jawaban pertanyaan; masing-masing diturunkan dengan **Argon2id**
  (32 MiB, 3 iterasi) + salt acak.
- Percobaan salah berulang diberi jeda bertingkat.
- Tidak ada telemetri. Tidak ada jaringan: izin INTERNET dihapus, ikon dibuat lokal.
- Detail dan batasan jujur: `docs/audit-keamanan.md`.

## Build

Cara termudah: upload isi project ke GitHub, workflow **Release (APK Android)**
membangun APK dan menerbitkan Release otomatis (lihat `docs/PUBLISH.md`).

Build lokal:

```bash
npm install
npx tauri android init
# hapus izin INTERNET dari src-tauri/gen/android/app/src/main/AndroidManifest.xml
npx tauri android build --apk --target aarch64
```

Butuh Rust target `aarch64-linux-android`, Android SDK + NDK, JDK 21.
APK rilis untuk publik harus ditandatangani keystore sendiri.

## Lisensi

MIT. Elemen visual original; gaya layar terinspirasi referensi pengguna.


Android: `scripts/patch-android.py` memasang `FLAG_SECURE` native di `MainActivity` (onCreate + onResume), jembatan simpan PDF recovery native (`ACTION_CREATE_DOCUMENT`, karena Android WebView mengabaikan unduhan Blob) saat workflow/local build membuat proyek Android, menghapus izin INTERNET, mematikan cleartext, dan `allowBackup=false`. Workflow gagal bila patch tidak terpasang.
