#!/usr/bin/env python3
"""Patch proyek Android hasil `tauri android init` untuk KeyNest.

- FLAG_SECURE native aktif sejak onCreate dan ditegaskan lagi onResume,
  sehingga screenshot, perekaman layar, dan pratinjau recent-apps diblokir
  Android di semua layar aplikasi.
- Izin INTERNET dihapus (offline penuh), cleartext dimatikan,
  allowBackup=false.
- Jembatan native `KeyNestNative.saveRecoveryPdf`: Android WebView
  mengabaikan unduhan Blob/<a download>, jadi PDF recovery disimpan lewat
  pemilih lokasi sistem (ACTION_CREATE_DOCUMENT, tanpa izin penyimpanan)
  lalu ditulis ke URI pilihan pengguna.
Gagal keras bila MainActivity/manifest tidak ditemukan atau patch tidak
terpasang, supaya workflow tidak menerbitkan APK tanpa perlindungan ini.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
ANDROID = ROOT / "src-tauri" / "gen" / "android"

SECURE_METHOD = """
    private fun applySecureWindow() {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }
"""

NATIVE_PDF_IMPORTS = [
    "import android.app.Activity",
    "import android.content.Intent",
    "import android.net.Uri",
    "import android.util.Base64",
    "import android.webkit.JavascriptInterface",
    "import android.webkit.WebView",
    "import android.widget.Toast",
]

NATIVE_PDF_BLOCK = """
    // ---- Simpan PDF recovery native (WebView tidak bisa unduh Blob) ----
    private var pendingRecoveryPdf: ByteArray? = null

    inner class RecoveryPdfBridge {
        @JavascriptInterface
        fun saveRecoveryPdf(base64Pdf: String): Boolean {
            val bytes = try {
                Base64.decode(base64Pdf, Base64.DEFAULT)
            } catch (e: Exception) {
                return false
            }
            // Hanya terima PDF kecil buatan aplikasi sendiri.
            if (bytes.size < 100 || bytes.size > 1_000_000) return false
            if (!bytes.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray())) return false
            runOnUiThread {
                pendingRecoveryPdf = bytes
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "application/pdf"
                    putExtra(Intent.EXTRA_TITLE, "KeyNest-Recovery-Code.pdf")
                }
                try {
                    launchActivityForResult(intent) { result ->
                        writeRecoveryPdf(result?.resultCode ?: Activity.RESULT_CANCELED, result?.data?.data)
                    }
                } catch (e: Exception) {
                    pendingRecoveryPdf = null
                    Toast.makeText(
                        this@MainActivity,
                        "Pemilih lokasi simpan tidak bisa dibuka. Tulis kodenya di kertas ya.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
            return true
        }
    }

    override fun onWebViewCreate(webView: WebView) {
        super.onWebViewCreate(webView)
        webView.addJavascriptInterface(RecoveryPdfBridge(), "KeyNestNative")
    }

    private fun writeRecoveryPdf(resultCode: Int, uri: Uri?) {
        val bytes = pendingRecoveryPdf
        pendingRecoveryPdf = null
        if (resultCode != Activity.RESULT_OK || uri == null || bytes == null) {
            Toast.makeText(
                this,
                "Penyimpanan PDF dibatalkan. Recovery code belum tersimpan sebagai PDF.",
                Toast.LENGTH_LONG
            ).show()
            return
        }
        Thread {
            val ok = try {
                contentResolver.openOutputStream(uri, "w")?.use { out ->
                    out.write(bytes)
                    out.flush()
                } != null
            } catch (e: Exception) {
                false
            }
            runOnUiThread {
                Toast.makeText(
                    this,
                    if (ok) {
                        "PDF recovery code tersimpan. Jaga file ini, jangan dibagikan!"
                    } else {
                        "PDF gagal ditulis. Coba lagi dan pilih folder lain ya."
                    },
                    Toast.LENGTH_LONG
                ).show()
            }
        }.start()
    }
"""

PROGUARD_KEEP = """
# Jembatan simpan PDF recovery: nama class/method dipanggil dari JavaScript.
-keep class app.keynest.vault.MainActivity$RecoveryPdfBridge { *; }
-keepclassmembers class app.keynest.vault.MainActivity$RecoveryPdfBridge {
    @android.webkit.JavascriptInterface <methods>;
}
"""


def patch_main_activity() -> Path:
    candidates = sorted(ANDROID.rglob("MainActivity.kt"))
    if not candidates:
        sys.exit("::error::MainActivity.kt tidak ditemukan di proyek Android")
    path = candidates[0]
    src = path.read_text()

    if "import android.view.WindowManager" not in src:
        src = re.sub(
            r"(^package\s+[\w.]+\s*\n)",
            r"\1\nimport android.view.WindowManager\n",
            src,
            count=1,
            flags=re.M,
        )
    if "import android.os.Bundle" not in src:
        src = src.replace(
            "import android.view.WindowManager\n",
            "import android.os.Bundle\nimport android.view.WindowManager\n",
            1,
        )

    if "applySecureWindow" not in src:
        # Sisipkan method tepat setelah kurung buka deklarasi class.
        src, n = re.subn(
            r"(class\s+MainActivity[^{]*\{)",
            r"\1" + SECURE_METHOD,
            src,
            count=1,
        )
        if n == 0:
            sys.exit("::error::Deklarasi class MainActivity tidak ditemukan")

    if "override fun onCreate" in src:
        if not re.search(r"override fun onCreate[\s\S]{0,400}?applySecureWindow\(\)", src):
            src, n = re.subn(
                r"(override fun onCreate\([^)]*\)\s*\{)",
                r"\1\n        applySecureWindow()",
                src,
                count=1,
            )
            if n == 0:
                sys.exit("::error::onCreate MainActivity tidak bisa dipatch")
    else:
        src, n = re.subn(
            r"(class\s+MainActivity[^{]*\{)",
            r"\1\n    override fun onCreate(savedInstanceState: Bundle?) {\n"
            r"        applySecureWindow()\n"
            r"        super.onCreate(savedInstanceState)\n"
            r"    }\n",
            src,
            count=1,
        )
        if n == 0:
            sys.exit("::error::onCreate tidak bisa ditambahkan")

    if "override fun onResume" not in src:
        idx = src.rstrip().rfind("}")
        if idx < 0:
            sys.exit("::error::onResume tidak bisa ditambahkan")
        src = (src[:idx]
               + "\n    override fun onResume() {\n"
               + "        super.onResume()\n"
               + "        applySecureWindow()\n"
               + "    }\n"
               + src[idx:])

    for imp in NATIVE_PDF_IMPORTS:
        if imp not in src:
            src = re.sub(
                r"(^package\s+[\w.]+\s*\n)",
                r"\1\n" + imp + "\n",
                src,
                count=1,
                flags=re.M,
            )

    if "KeyNestNative" not in src:
        idx = src.rstrip().rfind("}")
        if idx < 0:
            sys.exit("::error::Jembatan PDF native tidak bisa ditambahkan")
        src = src[:idx] + NATIVE_PDF_BLOCK + src[idx:]

    for needle in (
        "import android.view.WindowManager",
        "WindowManager.LayoutParams.FLAG_SECURE",
        "applySecureWindow()",
    ):
        if needle not in src:
            sys.exit(f"::error::Patch FLAG_SECURE gagal: {needle} tidak ada")
    if src.count("applySecureWindow()") < 3:  # definisi pemanggilan onCreate+onResume
        sys.exit("::error::applySecureWindow tidak dipanggil di onCreate dan onResume")
    for needle in (
        "Intent.ACTION_CREATE_DOCUMENT",
        "addJavascriptInterface(RecoveryPdfBridge(), \"KeyNestNative\")",
        "fun saveRecoveryPdf",
        "openOutputStream(uri",
    ):
        if needle not in src:
            sys.exit(f"::error::Patch PDF native gagal: {needle} tidak ada")

    path.write_text(src)
    print(f"FLAG_SECURE + simpan PDF native terpasang: {path.relative_to(ROOT)}")
    return path


def patch_manifest() -> Path:
    path = ANDROID / "app" / "src" / "main" / "AndroidManifest.xml"
    if not path.exists():
        sys.exit("::error::AndroidManifest.xml tidak ditemukan")
    src = path.read_text()
    src = re.sub(r".*android\.permission\.INTERNET.*\n", "", src)
    if 'android:usesCleartextTraffic="' in src:
        src = re.sub(
            r'android:usesCleartextTraffic="[^"]*"',
            'android:usesCleartextTraffic="false"',
            src,
        )
    else:
        src = src.replace("<application", '<application android:usesCleartextTraffic="false"', 1)
    if 'android:allowBackup="' in src:
        src = re.sub(r'android:allowBackup="[^"]*"', 'android:allowBackup="false"', src)
    else:
        src = src.replace("<application", '<application android:allowBackup="false"', 1)

    if "android.permission.INTERNET" in src:
        sys.exit("::error::Izin INTERNET masih ada di manifest")
    if 'android:usesCleartextTraffic="false"' not in src:
        sys.exit("::error::usesCleartextTraffic=false tidak terpasang")
    if 'android:allowBackup="false"' not in src:
        sys.exit("::error::allowBackup=false tidak terpasang")
    path.write_text(src)
    print(f"Manifest offline terpasang: {path.relative_to(ROOT)}")
    return path


def patch_proguard() -> Path:
    path = ANDROID / "app" / "proguard-rules.pro"
    if not path.exists():
        sys.exit("::error::proguard-rules.pro tidak ditemukan")
    src = path.read_text()
    if "RecoveryPdfBridge" not in src:
        src = src.rstrip() + "\n" + PROGUARD_KEEP
        path.write_text(src)
    if "RecoveryPdfBridge" not in path.read_text():
        sys.exit("::error::Aturan keep RecoveryPdfBridge tidak terpasang")
    print(f"Keep jembatan PDF native terpasang: {path.relative_to(ROOT)}")
    return path


if __name__ == "__main__":
    patch_main_activity()
    patch_manifest()
    patch_proguard()
