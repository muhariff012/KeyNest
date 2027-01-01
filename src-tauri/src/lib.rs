//! KeyNest — password manager lokal terenkripsi.
//! Kunci brankas acak 256-bit dibungkus (wrapped) terpisah oleh:
//! password utama, 5 recovery code, dan jawaban 3 pertanyaan.
//! KDF: Argon2id. Enkripsi: XChaCha20-Poly1305 (AEAD).
//! Tidak ada server, tidak ada telemetri. Jaringan hanya untuk
//! mengambil favicon dari situs yang dimasukkan pengguna.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, State};
use zeroize::{Zeroize, Zeroizing};

// Argon2id: 32 MiB, 3 iterasi, 1 lane (di atas rekomendasi minimum OWASP).
const ARGON_M_KIB: u32 = 32 * 1024;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;

// ---------- model data (di dalam brankas terenkripsi) ----------

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Folder {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Entry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub folder_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub logo: Option<String>,
    #[serde(default)]
    pub updated: u64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Profile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub photo: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct VaultData {
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub profile: Profile,
}

// ---------- envelope di disk ----------

#[derive(Serialize, Deserialize, Clone)]
struct Wrap {
    kind: String, // "master" | "recovery" | "answers"
    salt: String, // base64 16 byte
    nonce: String, // base64 24 byte
    ct: String,   // base64 ciphertext kunci brankas
}

#[derive(Serialize, Deserialize, Clone)]
struct Envelope {
    version: u32,
    kdf_m_kib: u32,
    kdf_t: u32,
    kdf_p: u32,
    wraps: Vec<Wrap>,
    data_nonce: String,
    data_ct: String,
    #[serde(default)]
    failed: u32,
    #[serde(default)]
    locked_until: u64,
}

struct Session {
    key: Zeroizing<[u8; 32]>,
    data: VaultData,
    path: PathBuf,
}

pub struct AppState {
    session: Mutex<Option<Session>>,
}

// ---------- util ----------

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn new_id() -> String {
    B64.encode(rand_bytes::<12>()).replace(['+', '/', '='], "")
}

fn vault_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("folder data tidak tersedia: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("vault.json"))
}

fn read_envelope(path: &PathBuf) -> Result<Option<Envelope>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let env: Envelope =
        serde_json::from_str(&raw).map_err(|_| "file brankas rusak / tidak dikenal".to_string())?;
    if env.version != 1 {
        return Err("versi brankas tidak didukung".into());
    }
    Ok(Some(env))
}

fn write_envelope(path: &PathBuf, env: &Envelope) -> Result<(), String> {
    let raw = serde_json::to_string(env).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn derive_kek(secret: &[u8], salt: &[u8], env: &Envelope) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(env.kdf_m_kib, env.kdf_t, env.kdf_p, Some(32))
        .map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(secret, salt, &mut *out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<(String, String), String> {
    let nonce = rand_bytes::<24>();
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| "enkripsi gagal".to_string())?;
    Ok((B64.encode(nonce), B64.encode(ct)))
}

fn decrypt(key: &[u8; 32], nonce_b64: &str, ct_b64: &str) -> Result<Vec<u8>, String> {
    let nonce = B64.decode(nonce_b64).map_err(|_| "data rusak".to_string())?;
    let ct = B64.decode(ct_b64).map_err(|_| "data rusak".to_string())?;
    if nonce.len() != 24 {
        return Err("data rusak".into());
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(XNonce::from_slice(&nonce), ct.as_ref())
        .map_err(|_| "password salah atau data rusak".to_string())
}

fn make_wrap(kind: &str, secret: &[u8], vault_key: &[u8; 32], env: &Envelope) -> Result<Wrap, String> {
    let salt = rand_bytes::<16>();
    let kek = derive_kek(secret, &salt, env)?;
    let (nonce, ct) = encrypt(&kek, vault_key)?;
    Ok(Wrap {
        kind: kind.into(),
        salt: B64.encode(salt),
        nonce,
        ct,
    })
}

fn try_unwrap(wrap: &Wrap, secret: &[u8], env: &Envelope) -> Option<Zeroizing<[u8; 32]>> {
    let salt = B64.decode(&wrap.salt).ok()?;
    let kek = derive_kek(secret, &salt, env).ok()?;
    let plain = decrypt(&kek, &wrap.nonce, &wrap.ct).ok()?;
    if plain.len() != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Some(key)
}

fn normalize_answer(s: &str) -> String {
    s.trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn answers_secret(answers: &[String]) -> Zeroizing<Vec<u8>> {
    let mut parts: Vec<String> = answers.iter().map(|a| normalize_answer(a)).collect();
    // Umur: hanya angka.
    if parts.len() >= 3 {
        parts[2] = parts[2].chars().filter(|c| c.is_ascii_digit()).collect();
    }
    Zeroizing::new(parts.join("\u{1f}").into_bytes())
}

fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_uppercase()
}

/// 15 karakter dari alfabet tanpa huruf ambigu (0/O, 1/I/L).
fn gen_recovery_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut rng = OsRng;
    (0..15)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn persist(session: &Session) -> Result<(), String> {
    let mut env = read_envelope(&session.path)?.ok_or("brankas tidak ditemukan")?;
    let plain = serde_json::to_vec(&session.data).map_err(|e| e.to_string())?;
    let (nonce, ct) = encrypt(&session.key, &plain)?;
    env.data_nonce = nonce;
    env.data_ct = ct;
    env.failed = 0;
    env.locked_until = 0;
    write_envelope(&session.path, &env)
}

fn open_session(
    state: &State<AppState>,
    path: PathBuf,
    env: &Envelope,
    key: Zeroizing<[u8; 32]>,
) -> Result<(), String> {
    let plain = decrypt(&key, &env.data_nonce, &env.data_ct)?;
    let data: VaultData =
        serde_json::from_slice(&plain).map_err(|_| "isi brankas rusak".to_string())?;
    let mut guard = state.session.lock().unwrap();
    *guard = Some(Session { key, data, path });
    Ok(())
}

fn check_lockout(env: &Envelope) -> Result<(), String> {
    let n = now();
    if env.locked_until > n {
        return Err(format!(
            "Terlalu banyak percobaan salah. Coba lagi dalam {} detik.",
            env.locked_until - n
        ));
    }
    Ok(())
}

fn register_failure(path: &PathBuf, env: &mut Envelope) {
    env.failed = env.failed.saturating_add(1);
    if env.failed >= 3 {
        // Jeda bertingkat: 5, 10, 20, ... maks 300 detik.
        let shift = (env.failed - 3).min(6);
        env.locked_until = now() + (5u64 << shift).min(300);
    }
    let _ = write_envelope(path, env);
}

fn unlock_with(
    state: &State<AppState>,
    app: &AppHandle,
    kind: &str,
    secret: &[u8],
) -> Result<bool, String> {
    let path = vault_path(app)?;
    let mut env = read_envelope(&path)?.ok_or("brankas belum dibuat")?;
    check_lockout(&env)?;
    for wrap in env.wraps.iter().filter(|w| w.kind == kind) {
        if let Some(key) = try_unwrap(wrap, secret, &env) {
            env.failed = 0;
            env.locked_until = 0;
            write_envelope(&path, &env)?;
            open_session(state, path, &env, key)?;
            return Ok(true);
        }
    }
    register_failure(&path, &mut env);
    Err("Password / kode salah. Periksa lagi ya.".into())
}

// ---------- commands ----------

#[derive(Serialize)]
pub struct VaultStatus {
    exists: bool,
    unlocked: bool,
    profile_name: String,
    has_photo: bool,
}

#[tauri::command]
fn vault_status(app: AppHandle, state: State<AppState>) -> Result<VaultStatus, String> {
    let path = vault_path(&app)?;
    let exists = path.exists();
    let guard = state.session.lock().unwrap();
    let (unlocked, profile_name, has_photo) = match &*guard {
        Some(s) => (
            true,
            s.data.profile.name.clone(),
            s.data.profile.photo.is_some(),
        ),
        None => (false, String::new(), false),
    };
    Ok(VaultStatus {
        exists,
        unlocked,
        profile_name,
        has_photo,
    })
}

#[derive(Serialize)]
pub struct CreateResult {
    recovery_codes: Vec<String>,
}

#[tauri::command]
fn create_vault(
    app: AppHandle,
    state: State<AppState>,
    password: String,
    answers: Vec<String>,
    profile_name: String,
) -> Result<CreateResult, String> {
    let path = vault_path(&app)?;
    if path.exists() {
        return Err("brankas sudah ada".into());
    }
    if password.chars().count() < 8 {
        return Err("password utama minimal 8 karakter".into());
    }
    if answers.len() != 3 || answers.iter().any(|a| normalize_answer(a).is_empty()) {
        return Err("isi ketiga pertanyaan keamanan".into());
    }
    let vault_key = Zeroizing::new(rand_bytes::<32>());
    let mut env = Envelope {
        version: 1,
        kdf_m_kib: ARGON_M_KIB,
        kdf_t: ARGON_T,
        kdf_p: ARGON_P,
        wraps: Vec::new(),
        data_nonce: String::new(),
        data_ct: String::new(),
        failed: 0,
        locked_until: 0,
    };
    env.wraps
        .push(make_wrap("master", password.as_bytes(), &vault_key, &env)?);
    let mut codes = Vec::new();
    let mut seen = HashSet::new();
    while codes.len() < 5 {
        let code = gen_recovery_code();
        if seen.insert(code.clone()) {
            env.wraps
                .push(make_wrap("recovery", code.as_bytes(), &vault_key, &env)?);
            codes.push(code);
        }
    }
    let secret = answers_secret(&answers);
    env.wraps
        .push(make_wrap("answers", &secret, &vault_key, &env)?);

    let data = VaultData {
        folders: Vec::new(),
        entries: Vec::new(),
        profile: Profile {
            name: profile_name.trim().to_string(),
            photo: None,
        },
    };
    let plain = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let (nonce, ct) = encrypt(&vault_key, &plain)?;
    env.data_nonce = nonce;
    env.data_ct = ct;
    write_envelope(&path, &env)?;
    open_session(&state, path, &env, vault_key)?;
    Ok(CreateResult {
        recovery_codes: codes,
    })
}

#[tauri::command]
fn unlock(app: AppHandle, state: State<AppState>, password: String) -> Result<bool, String> {
    unlock_with(&state, &app, "master", password.as_bytes())
}

#[tauri::command]
fn unlock_recovery(app: AppHandle, state: State<AppState>, code: String) -> Result<bool, String> {
    let normalized = normalize_code(&code);
    unlock_with(&state, &app, "recovery", normalized.as_bytes())
}

#[tauri::command]
fn unlock_answers(
    app: AppHandle,
    state: State<AppState>,
    answers: Vec<String>,
) -> Result<bool, String> {
    if answers.len() != 3 {
        return Err("isi ketiga jawaban".into());
    }
    let secret = answers_secret(&answers);
    unlock_with(&state, &app, "answers", &secret)
}

#[tauri::command]
fn change_master_password(
    app: AppHandle,
    state: State<AppState>,
    old_password: String,
    new_password: String,
) -> Result<bool, String> {
    if new_password.chars().count() < 8 {
        return Err("password baru minimal 8 karakter".into());
    }
    let path = vault_path(&app)?;
    let mut env = read_envelope(&path)?.ok_or("brankas belum dibuat")?;
    check_lockout(&env)?;
    // Verifikasi password lama terhadap wrap master.
    let mut verified: Option<Zeroizing<[u8; 32]>> = None;
    for wrap in env.wraps.iter().filter(|w| w.kind == "master") {
        if let Some(k) = try_unwrap(wrap, old_password.as_bytes(), &env) {
            verified = Some(k);
            break;
        }
    }
    let vault_key = match verified {
        Some(k) => k,
        None => {
            register_failure(&path, &mut env);
            return Err("password lama salah".into());
        }
    };
    env.wraps.retain(|w| w.kind != "master");
    env.wraps
        .push(make_wrap("master", new_password.as_bytes(), &vault_key, &env)?);
    env.failed = 0;
    env.locked_until = 0;
    write_envelope(&path, &env)?;
    // Recovery code & jawaban tetap berlaku (kunci brankas sama).
    if state.session.lock().unwrap().is_none() {
        open_session(&state, path, &env, vault_key)?;
    }
    Ok(true)
}

#[tauri::command]
fn lock(state: State<AppState>) -> Result<bool, String> {
    let mut guard = state.session.lock().unwrap();
    if let Some(mut s) = guard.take() {
        s.key.zeroize();
        for e in &mut s.data.entries {
            e.password.zeroize();
        }
    }
    Ok(true)
}

#[tauri::command]
fn get_vault(state: State<AppState>) -> Result<VaultData, String> {
    let guard = state.session.lock().unwrap();
    let s = guard.as_ref().ok_or("brankas terkunci")?;
    Ok(s.data.clone())
}

#[tauri::command]
fn save_folder(state: State<AppState>, folder: Folder) -> Result<Folder, String> {
    if folder.name.trim().is_empty() {
        return Err("nama folder kosong".into());
    }
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("brankas terkunci")?;
    // Cegah folder menjadi induk dirinya sendiri / siklus.
    if let Some(pid) = &folder.parent_id {
        if pid == &folder.id {
            return Err("folder tidak bisa di dalam dirinya sendiri".into());
        }
        let mut cur = Some(pid.clone());
        let mut hops = 0;
        while let Some(c) = cur {
            if c == folder.id {
                return Err("folder tidak bisa memutar ke dirinya sendiri".into());
            }
            cur = s
                .data
                .folders
                .iter()
                .find(|f| f.id == c)
                .and_then(|f| f.parent_id.clone());
            hops += 1;
            if hops > 100 {
                break;
            }
        }
    }
    let mut folder = folder;
    folder.name = folder.name.trim().to_string();
    if folder.id.is_empty() {
        folder.id = new_id();
        s.data.folders.push(folder.clone());
    } else if let Some(existing) = s.data.folders.iter_mut().find(|f| f.id == folder.id) {
        *existing = folder.clone();
    } else {
        s.data.folders.push(folder.clone());
    }
    persist(s)?;
    Ok(folder)
}

#[tauri::command]
fn delete_folder(state: State<AppState>, id: String) -> Result<bool, String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("brankas terkunci")?;
    // Kumpulkan folder ini + semua turunannya.
    let mut doomed: HashSet<String> = HashSet::new();
    doomed.insert(id);
    loop {
        let before = doomed.len();
        for f in &s.data.folders {
            if let Some(pid) = &f.parent_id {
                if doomed.contains(pid) {
                    doomed.insert(f.id.clone());
                }
            }
        }
        if doomed.len() == before {
            break;
        }
    }
    s.data.folders.retain(|f| !doomed.contains(&f.id));
    s.data
        .entries
        .retain(|e| e.folder_id.as_ref().map(|f| !doomed.contains(f)).unwrap_or(true));
    persist(s)?;
    Ok(true)
}

#[tauri::command]
fn save_entry(state: State<AppState>, entry: Entry) -> Result<Entry, String> {
    if entry.name.trim().is_empty() {
        return Err("nama entri kosong".into());
    }
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("brankas terkunci")?;
    let mut entry = entry;
    entry.name = entry.name.trim().to_string();
    entry.updated = now();
    if entry.id.is_empty() {
        entry.id = new_id();
        s.data.entries.push(entry.clone());
    } else if let Some(existing) = s.data.entries.iter_mut().find(|e| e.id == entry.id) {
        *existing = entry.clone();
    } else {
        s.data.entries.push(entry.clone());
    }
    persist(s)?;
    Ok(entry)
}

#[tauri::command]
fn delete_entry(state: State<AppState>, id: String) -> Result<bool, String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("brankas terkunci")?;
    s.data.entries.retain(|e| e.id != id);
    persist(s)?;
    Ok(true)
}

#[tauri::command]
fn save_profile(
    state: State<AppState>,
    name: String,
    photo: Option<String>,
) -> Result<bool, String> {
    if let Some(p) = &photo {
        if p.len() > 700_000 {
            return Err("foto terlalu besar, pilih foto lebih kecil".into());
        }
        if !p.starts_with("data:image/") {
            return Err("format foto tidak dikenal".into());
        }
    }
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("brankas terkunci")?;
    s.data.profile.name = name.trim().to_string();
    s.data.profile.photo = photo;
    persist(s)?;
    Ok(true)
}

#[tauri::command]
fn generate_password(
    length: usize,
    numbers: bool,
    symbols: bool,
    uppercase: bool,
    lowercase: bool,
) -> Result<String, String> {
    let length = length.clamp(8, 64);
    let mut classes: Vec<&[u8]> = Vec::new();
    if lowercase {
        classes.push(b"abcdefghjkmnpqrstuvwxyz");
    }
    if uppercase {
        classes.push(b"ABCDEFGHJKMNPQRSTUVWXYZ");
    }
    if numbers {
        classes.push(b"23456789");
    }
    if symbols {
        classes.push(b"!@#$%^&*()-_=+[]{}");
    }
    if classes.is_empty() {
        classes.push(b"abcdefghjkmnpqrstuvwxyz");
        classes.push(b"23456789");
    }
    let all: Vec<u8> = classes.concat();
    let mut rng = OsRng;
    let mut chars: Vec<u8> = classes
        .iter()
        .map(|c| c[rng.gen_range(0..c.len())])
        .collect();
    while chars.len() < length {
        chars.push(all[rng.gen_range(0..all.len())]);
    }
    // Fisher-Yates dengan RNG kriptografis.
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }
    Ok(String::from_utf8(chars).unwrap())
}

// ---------- PDF recovery (dibuat manual, tanpa crate tambahan) ----------

fn pdf_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

#[tauri::command]
fn export_recovery_pdf(codes: Vec<String>) -> Result<String, String> {
    if codes.is_empty() || codes.len() > 10 {
        return Err("kode tidak valid".into());
    }
    let mut lines: Vec<(u32, String)> = vec![
        (20, "KeyNest - Kode Cadangan (Recovery)".into()),
        (12, "RAHASIA! Jangan berikan kode ini ke siapa pun.".into()),
        (12, "Simpan kertas ini di tempat aman, jauh dari HP.".into()),
        (12, "Satu kode dipakai untuk membuka brankas bila lupa password utama.".into()),
        (12, "".into()),
    ];
    for (i, c) in codes.iter().enumerate() {
        let clean = normalize_code(c);
        lines.push((16, format!("Kode {}:  {}", i + 1, clean)));
    }
    lines.push((12, "".into()));
    lines.push((11, "Siapa pun yang memegang kode ini bisa membuka brankasmu.".into()));
    lines.push((11, "KeyNest tidak punya server: lupa semua = data tidak bisa kembali.".into()));

    let mut content = String::from("BT /F1 20 Tf 56 780 Td\n");
    let mut first = true;
    for (size, text) in &lines {
        if first {
            content.push_str(&format!("/F1 {size} Tf ({}) Tj\n", pdf_escape(text)));
            first = false;
        } else {
            content.push_str(&format!(
                "0 -{} Td /F1 {size} Tf ({}) Tj\n",
                if *size >= 16 { 30 } else { 22 },
                pdf_escape(text)
            ));
        }
    }
    content.push_str("ET\n");

    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".into(),
        format!(
            "<< /Length {} >>\nstream\n{}endstream",
            content.len(),
            content
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".into(),
    ];
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{}\nendobj\n", i + 1, obj));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1));
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    Ok(B64.encode(pdf.as_bytes()))
}

// ---------- entry ----------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            session: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            create_vault,
            unlock,
            unlock_recovery,
            unlock_answers,
            change_master_password,
            lock,
            get_vault,
            save_folder,
            delete_folder,
            save_entry,
            delete_entry,
            save_profile,
            generate_password,
            export_recovery_pdf
        ])
        .run(tauri::generate_context!())
        .expect("error while running KeyNest");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_env() -> Envelope {
        // Parameter ringan khusus tes agar cepat.
        Envelope {
            version: 1,
            kdf_m_kib: 8 * 1024,
            kdf_t: 1,
            kdf_p: 1,
            wraps: Vec::new(),
            data_nonce: String::new(),
            data_ct: String::new(),
            failed: 0,
            locked_until: 0,
        }
    }

    #[test]
    fn wrap_unwrap_roundtrip_and_wrong_secret_fails() {
        let env = test_env();
        let key = rand_bytes::<32>();
        let wrap = make_wrap("master", b"password-utama-kuat", &key, &env).unwrap();
        let opened = try_unwrap(&wrap, b"password-utama-kuat", &env).unwrap();
        assert_eq!(&*opened, &key);
        assert!(try_unwrap(&wrap, b"salah", &env).is_none());
    }

    #[test]
    fn data_encryption_detects_tampering() {
        let key = rand_bytes::<32>();
        let (nonce, ct) = encrypt(&key, b"rahasia").unwrap();
        assert_eq!(decrypt(&key, &nonce, &ct).unwrap(), b"rahasia");
        let mut raw = B64.decode(&ct).unwrap();
        raw[0] ^= 1;
        assert!(decrypt(&key, &nonce, &B64.encode(raw)).is_err());
    }

    #[test]
    fn recovery_codes_are_15_chars_unambiguous() {
        for _ in 0..50 {
            let c = gen_recovery_code();
            assert_eq!(c.len(), 15);
            assert!(!c.contains(['0', 'O', '1', 'I', 'L']));
        }
        assert_eq!(normalize_code("abcde-fghjk mnpqr"), "ABCDEFGHJKMNPQR");
    }

    #[test]
    fn answers_normalization() {
        let a = answers_secret(&["  Sepak   Bola ".into(), "NASI Padang".into(), "25 tahun".into()]);
        let b = answers_secret(&["sepak bola".into(), "nasi padang".into(), "25".into()]);
        assert_eq!(&*a, &*b);
    }

    #[test]
    fn generator_respects_classes_and_length() {
        let p = generate_password(20, true, true, true, true).unwrap();
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
    }


    #[test]
    fn pdf_export_is_valid_header() {
        let b64 = export_recovery_pdf(vec!["ABCDEFGHJKMNPQR".into()]).unwrap();
        let raw = B64.decode(b64).unwrap();
        assert!(raw.starts_with(b"%PDF-1.4"));
        assert!(String::from_utf8_lossy(&raw).contains("ABCDEFGHJKMNPQR"));
    }
}
