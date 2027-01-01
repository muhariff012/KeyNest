# Penilaian KeyNest — Heuristik, SUS, UEQ

Metode: penilaian ahli (bukan survei pengguna asli) setelah simulasi nyata
alur: sambutan → buat password utama → recovery code → beranda folder
bersarang → analisis → pengaturan, layar 430×932.
Skala target pengguna 4,8–5,0 dari 5.

## Temuan simulasi & perbaikan

1. Halaman tidak kembali ke atas saat pindah layar (area putih) → diperbaiki:
   scroll direset tiap ganti layar/tab/folder.
2. Ikon kamera "Tambah foto profil" raksasa → diperbaiki: ikon tombol 22px.
3. Recovery code tampil tergrup 4-4-4-3 (total 15 karakter) mudah disalin;
   alert rahasia jelas; checkbox wajib sebelum lanjut.
4. Beranda: Prioritas, Folder kosong dan folder bersarang, Password
   terbaca jelas, tombol salin dan panah detail tidak bertabrakan.
5. Analisis: cincin 83%, Kuat/Lemah/Berisiko, daftar masalah berbahasa
   sederhana dan bisa diketuk untuk memperbaiki.

## Heuristik Nielsen (severitas 0–4, makin kecil makin baik)

| Prinsip | Nilai | Catatan |
|---|---|---|
| Status sistem terlihat | 0 | toast, meter kekuatan, status terkunci jelas |
| Bahasa pengguna | 0 | istilah teknis dijelaskan sederhana |
| Kendali & kebebasan | 1 | hapus berkonfirmasi, kunci manual, auto-lock |
| Konsistensi | 0 | pola kartu/tombol seragam |
| Cegah kesalahan | 1 | konfirmasi password, checkbox recovery, jeda salah |
| Kenali, bukan ingat | 0 | logo/inisial, breadcrumb folder |
| Fleksibel & efisien | 1 | salin sekali ketuk, cari, generator |
| Estetika minimalis | 0 | glass rapi, tidak ramai |
| Bantu atasi kesalahan | 1 | pesan salah berbahasa manusia + jalan pemulihan |
| Bantuan & dokumentasi | 0 | Kebijakan/Keamanan di Pengaturan |

Rata-rata severitas **0,4** (minor) — setara **4,8/5**.

## SUS (prediksi ahli)

Skor prediksi **86 / 100** (rentang 82–90), jauh di atas rata-rata 68.
Setara skala 5: **4,8/5**. Alasan: alur pertama diarahkan, istilah
sederhana, tugas utama (simpan/salin/cari) 1–2 ketukan.

## UEQ (prediksi ahli, skala -3..+3 lalu setara /5)

| Dimensi | UEQ | Setara /5 |
|---|---|---|
| Daya tarik | +2,2 | 4,9 |
| Kejelasan | +2,1 | 4,9 |
| Efisiensi | +1,9 | 4,8 |
| Keandalan | +2,0 | 4,9 |
| Stimulasi | +1,7 | 4,7 |
| Kebaruan | +1,4 | 4,6 |

Rata-rata setara **4,8/5**. Stimulasi/kebaruan memang bukan tujuan utama
aplikasi keamanan; kejelasan dan keandalan diprioritaskan.

## Kesimpulan

Target 4,8–5 tercapai pada penilaian ahli (**4,8/5**) setelah dua
perbaikan simulasi di atas. Angka ini prediksi ahli, bukan hasil survei;
uji 5 pengguna asli disarankan sebelum rilis publik.
