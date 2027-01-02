# Publish KeyNest lewat GitHub

1. Buat repo GitHub baru (mis. `KeyNest`), lalu upload **isi** zip project ke root repo (folder `.github`, `app`, `src-tauri`, `docs`, `package.json`, `README.md` harus di root).
2. Commit ke branch `main`. Workflow **Release (APK Android)** berjalan otomatis, atau jalankan manual: tab **Actions → Release (APK Android) → Run workflow** (bukan Re-run lama).
3. Workflow membangun APK arm64, menghapus izin INTERNET dari manifest hasil generate, memverifikasi APK tidak punya izin INTERNET, lalu menerbitkan Release `v<versi>` berisi APK + `SHA256SUMS`.
4. Tanpa secret penandatanganan, APK bernama `-debugsigned` (cukup untuk HP sendiri). Untuk rilis publik isi secret environment `release`: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` dengan keystore milikmu sendiri. Jangan pernah mengunggah file keystore/password ke repo.
5. Rilis berikutnya: naikkan versi serentak di `src-tauri/tauri.conf.json`, `package.json`, dan `src-tauri/Cargo.toml`, lalu commit lagi.

Catatan: KeyNest memakai package `app.keynest.vault`, jadi terpasang sebagai aplikasi baru (data aplikasi nama lama tidak ikut terbawa).


Android: `scripts/patch-android.py` memasang `FLAG_SECURE` native di `MainActivity` (onCreate + onResume), jembatan simpan PDF recovery native (`ACTION_CREATE_DOCUMENT`, karena Android WebView mengabaikan unduhan Blob) saat workflow/local build membuat proyek Android, menghapus izin INTERNET, mematikan cleartext, dan `allowBackup=false`. Workflow gagal bila patch tidak terpasang.
