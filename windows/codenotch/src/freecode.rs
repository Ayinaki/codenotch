//! FreeCode daily allowance, through Codenotch's own FreeCode sign-in. Opt-in: nothing is sent to
//! FreeCode until the user presses Sign in under Settings → Accounts.
//!
//! Why a sign-in of its own: the FreeCode app keeps only a rotating refresh token and a DPoP key
//! (`~/.freecode/native/desktop/session.json`, sealed with Electron safeStorage). Every refresh can
//! replace that token, so borrowing it would sign the app out. Codenotch never reads that file.
//! Instead it runs FreeCode's own device sign-in (the user approves a code in the browser) and keeps
//! the resulting login to itself, sealed with DPAPI in `%APPDATA%\codenotch\freecode-login.bin`.
//!
//! Wire format (as FreeCode's own desktop client uses it):
//!   - `POST https://auth.freecode.sh/api/auth/device/code` → device_code, user_code, verification_uri
//!   - `POST https://auth.freecode.sh/api/auth/oauth2/token` (device_code or refresh_token grant),
//!     with a DPoP proof (ES256, `typ: dpop+jwt`, public JWK in the header, claims htm/htu/iat/jti)
//!   - `GET https://api.freecode.sh/api/workspace/usage` with `authorization: DPoP <access token>`
//!     and a proof carrying `ath` → `{ usage: { today: { usedRatio, resetsAt }, activity: { windowDays,
//!     days: [{ day, active, tokens }] }, totals: { messages, tokens } } }`
//!
//! Only that one GET is made on a schedule, every 15 minutes, plus a token refresh when the access
//! token runs out. No hardware or installation identifiers are sent.

use crate::usage::{LimitWindow, UsageSnapshot};
use crate::AppState;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use ring::rand::SecureRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

const AUTH_ORIGIN: &str = "https://auth.freecode.sh";
const API_ORIGIN: &str = "https://api.freecode.sh";
const CLIENT_ID: &str = "freecode-cli";
const SCOPE: &str = "openid profile email offline_access freecode:inference";
const DEVICE_CODE_PATH: &str = "/api/auth/device/code";
const TOKEN_PATH: &str = "/api/auth/oauth2/token";
const SERVER_TIME_PATH: &str = "/api/auth/freecode/time";
const USAGE_PATH: &str = "/api/workspace/usage";
/// Model promotions (e.g. Gemini Helium's weekly allowance), the second figure the app's profile menu shows
const FUNDED_MODELS_PATH: &str = "/api/workspace/funded-models";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The scheduled check: FreeCode's allowance moves slowly and this is someone else's server
const POLL_SECS: u64 = 15 * 60;
/// A manual refresh is honoured at most this often
const MANUAL_FLOOR_MS: u64 = 60 * 1000;

static REFRESH: AtomicBool = AtomicBool::new(false);
static SIGNING_IN: AtomicBool = AtomicBool::new(false);
/// Bumped by every Sign in press, so a newer sign-in replaces one still waiting for approval
static SIGN_IN_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Server time minus local time, in ms, so DPoP `iat` lands inside the server's tolerance
static CLOCK_SKEW_MS: AtomicI64 = AtomicI64::new(0);
/// The access token lives in memory only: (token, expires at ms)
static ACCESS: Mutex<Option<(String, u64)>> = Mutex::new(None);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn server_now_secs() -> i64 {
    (now_ms() as i64 + CLOCK_SKEW_MS.load(Ordering::Relaxed)) / 1000
}

fn login_path() -> PathBuf {
    crate::config::config_path().with_file_name("freecode-login.bin")
}

fn store_path() -> PathBuf {
    crate::config::config_path().with_file_name("freecode-usage.json")
}

pub fn signed_in() -> bool {
    login_path().is_file()
}

pub fn load_persisted() -> UsageSnapshot {
    if !signed_in() {
        return UsageSnapshot { status: "absent".into(), ..Default::default() };
    }
    std::fs::read_to_string(store_path())
        .ok()
        .and_then(|text| serde_json::from_str::<UsageSnapshot>(&text).ok())
        .map(|mut snap| {
            if !snap.windows.is_empty() {
                snap.status = "stale".into();
            }
            snap
        })
        .unwrap_or_default()
}

pub fn request_refresh() {
    REFRESH.store(true, Ordering::Relaxed);
}

/// For doctor: says whether Codenotch is signed in, never prints a token
pub fn probe() -> String {
    if signed_in() {
        format!("FreeCode: signed in with Codenotch's own login ({}), checks usage every 15 min", login_path().display())
    } else {
        "FreeCode: not signed in (opt-in; nothing is sent to FreeCode)".into()
    }
}

// ---------------- the login: refresh token + DPoP key, sealed with DPAPI ----------------

#[derive(serde::Serialize, serde::Deserialize)]
struct Login {
    refresh_token: String,
    /// PKCS#8 of the P-256 DPoP key, base64url
    dpop_pkcs8: String,
}

#[cfg(windows)]
fn dpapi(data: &[u8], seal: bool) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};
    let mut buf = data.to_vec();
    let input = CRYPT_INTEGER_BLOB { cbData: buf.len() as u32, pbData: buf.as_mut_ptr() };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if seal {
            CryptProtectData(&input, None, None, None, None, 0, &mut out).ok()?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, 0, &mut out).ok()?;
        }
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as _));
        Some(bytes)
    }
}

#[cfg(not(windows))]
fn dpapi(_data: &[u8], _seal: bool) -> Option<Vec<u8>> {
    None
}

fn load_login() -> Option<Login> {
    let sealed = std::fs::read(login_path()).ok()?;
    serde_json::from_slice(&dpapi(&sealed, false)?).ok()
}

fn save_login(login: &Login) -> Result<(), String> {
    let plain = serde_json::to_vec(login).map_err(|_| "could not encode the login")?;
    let sealed = dpapi(&plain, true).ok_or("Windows could not protect the login")?;
    let path = login_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("bin.tmp");
    std::fs::write(&tmp, sealed).map_err(|_| "could not save the login")?;
    std::fs::rename(&tmp, &path).map_err(|_| "could not save the login".to_string())
}

fn forget_login() {
    let _ = std::fs::remove_file(login_path());
    let _ = std::fs::remove_file(store_path());
    *ACCESS.lock().unwrap() = None;
}

// ---------------- DPoP (RFC 9449) ----------------

fn new_key() -> Option<String> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).ok()?;
    Some(B64URL.encode(pkcs8.as_ref()))
}

fn sha256_b64url(text: &str) -> String {
    B64URL.encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref())
}

/// The proof for one request. `htu` is the URL without query or fragment, as the spec says.
fn dpop_proof(pkcs8_b64: &str, method: &str, url: &str, access_token: Option<&str>) -> Option<String> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = B64URL.decode(pkcs8_b64).ok()?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).ok()?;
    let public = key.public_key().as_ref(); // 0x04 || x || y
    if public.len() != 65 {
        return None;
    }
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": { "kty": "EC", "crv": "P-256", "x": B64URL.encode(&public[1..33]), "y": B64URL.encode(&public[33..65]) }
    });
    let mut jti = [0u8; 16];
    rng.fill(&mut jti).ok()?;
    let htu = url.split(['?', '#']).next().unwrap_or(url);
    let mut claims = serde_json::json!({
        "htm": method,
        "htu": htu,
        "iat": server_now_secs(),
        "jti": jti.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    });
    if let Some(token) = access_token {
        claims["ath"] = serde_json::Value::String(sha256_b64url(token));
    }
    let input = format!("{}.{}", B64URL.encode(header.to_string()), B64URL.encode(claims.to_string()));
    let sig = key.sign(&rng, input.as_bytes()).ok()?;
    Some(format!("{input}.{}", B64URL.encode(sig.as_ref())))
}

// ---------------- HTTP ----------------

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build()
}

fn user_agent() -> String {
    format!("Codenotch/{} (usage display)", env!("CARGO_PKG_VERSION"))
}

/// FreeCode reports its clock in a header; DPoP proofs are dated by it
fn sync_clock() {
    if let Ok(resp) = agent().head(&format!("{AUTH_ORIGIN}{SERVER_TIME_PATH}")).set("user-agent", &user_agent()).call() {
        if let Some(ts) = resp.header("x-freecode-server-time").and_then(|v| v.parse::<i64>().ok()) {
            CLOCK_SKEW_MS.store(ts - now_ms() as i64, Ordering::Relaxed);
        }
    }
}

enum TokenErr {
    /// The login is gone for good (revoked, expired, or replaced): sign in again
    Retired,
    Pending { slow_down: bool },
    Denied,
    Other(String),
}

fn oauth_error(err: ureq::Error) -> TokenErr {
    match err {
        ureq::Error::Status(_, resp) => {
            let body: serde_json::Value = resp.into_json().unwrap_or_default();
            match body.get("error").and_then(|e| e.as_str()).unwrap_or("") {
                "invalid_grant" | "expired_token" | "invalid_token" => TokenErr::Retired,
                "authorization_pending" => TokenErr::Pending { slow_down: false },
                "slow_down" => TokenErr::Pending { slow_down: true },
                "access_denied" => TokenErr::Denied,
                other => TokenErr::Other(if other.is_empty() { "FreeCode refused the request".into() } else { format!("FreeCode: {other}") }),
            }
        }
        ureq::Error::Transport(_) => TokenErr::Other("FreeCode could not be reached".into()),
    }
}

/// One token-endpoint call; returns (access token, lifetime s, refresh token)
fn token_request(pkcs8: &str, form: &[(&str, &str)]) -> Result<(String, u64, Option<String>), TokenErr> {
    let url = format!("{AUTH_ORIGIN}{TOKEN_PATH}");
    let proof = dpop_proof(pkcs8, "POST", &url, None).ok_or_else(|| TokenErr::Other("could not sign the request".into()))?;
    let resp = agent()
        .post(&url)
        .set("accept", "application/json")
        .set("user-agent", &user_agent())
        .set("dpop", &proof)
        .send_form(form)
        .map_err(oauth_error)?;
    let body: serde_json::Value = resp.into_json().map_err(|_| TokenErr::Other("FreeCode sent an unreadable reply".into()))?;
    let access = body.get("access_token").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let lifetime = body.get("expires_in").and_then(|v| v.as_u64()).unwrap_or(300);
    let refresh = body.get("refresh_token").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_string);
    match access {
        Some(a) => Ok((a.to_string(), lifetime, refresh)),
        None => Err(TokenErr::Other("FreeCode sent no access token".into())),
    }
}

/// A live access token, refreshing (and saving the rotated refresh token first) when needed
fn access_token(login: &mut Login) -> Result<String, TokenErr> {
    if let Some((token, until)) = ACCESS.lock().unwrap().clone() {
        if now_ms() + 60_000 < until {
            return Ok(token);
        }
    }
    sync_clock();
    let refresh = login.refresh_token.clone();
    let (access, lifetime, rotated) = token_request(
        &login.dpop_pkcs8,
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh), ("client_id", CLIENT_ID)],
    )?;
    if let Some(next) = rotated {
        login.refresh_token = next;
        // Saved before anything else happens: losing the rotated token would sign Codenotch out
        save_login(login).map_err(TokenErr::Other)?;
    }
    *ACCESS.lock().unwrap() = Some((access.clone(), now_ms() + lifetime * 1000));
    Ok(access)
}

enum FetchErr {
    NeedsAuth,
    Other(String),
}

/// The usage reply, plus the promotions reply under `fundedModels` when that one answers
fn fetch_usage() -> Result<serde_json::Value, FetchErr> {
    let mut login = load_login().ok_or(FetchErr::NeedsAuth)?;
    let token = match access_token(&mut login) {
        Ok(t) => t,
        Err(TokenErr::Retired) => {
            forget_login();
            return Err(FetchErr::NeedsAuth);
        }
        Err(TokenErr::Other(m)) => return Err(FetchErr::Other(m)),
        Err(_) => return Err(FetchErr::Other("FreeCode refused the login".into())),
    };
    let mut body = get_json(&login, &token, USAGE_PATH)?;
    // Best effort: a promotions reply that fails leaves the daily allowance standing
    if let Ok(funded) = get_json(&login, &token, FUNDED_MODELS_PATH) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("fundedModels".into(), funded);
        }
    }
    Ok(body)
}

fn get_json(login: &Login, token: &str, path: &str) -> Result<serde_json::Value, FetchErr> {
    let url = format!("{API_ORIGIN}{path}");
    let proof = dpop_proof(&login.dpop_pkcs8, "GET", &url, Some(token)).ok_or_else(|| FetchErr::Other("could not sign the request".into()))?;
    match agent()
        .get(&url)
        .set("accept", "application/json")
        .set("user-agent", &user_agent())
        .set("authorization", &format!("DPoP {token}"))
        .set("dpop", &proof)
        .call()
    {
        Ok(resp) => resp.into_json().map_err(|_| FetchErr::Other("FreeCode sent an unreadable reply".into())),
        Err(ureq::Error::Status(401, _)) => {
            // The access token was refused: drop it so the next attempt refreshes
            *ACCESS.lock().unwrap() = None;
            Err(FetchErr::Other("FreeCode refused the access token; retrying later".into()))
        }
        Err(ureq::Error::Status(code, _)) => Err(FetchErr::Other(format!("FreeCode usage: HTTP {code}"))),
        Err(ureq::Error::Transport(_)) => Err(FetchErr::Other("FreeCode could not be reached".into())),
    }
}

// ---------------- the reading ----------------

fn iso_ms(v: Option<&serde_json::Value>) -> Option<u64> {
    v.and_then(|x| x.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.timestamp_millis().max(0) as u64)
}

fn format_tokens(n: u64) -> String {
    match n {
        n if n >= 1_000_000_000 => format!("{:.2}B tok", n as f64 / 1e9),
        n if n >= 1_000_000 => format!("{:.2}M tok", n as f64 / 1e6),
        n if n >= 1_000 => format!("{:.1}K tok", n as f64 / 1e3),
        n => format!("{n} tok"),
    }
}

/// The windows from FreeCode's reply. Split out so the mapping is testable without a server.
fn windows_from(body: &serde_json::Value) -> Vec<LimitWindow> {
    let usage = body.get("usage").unwrap_or(body);
    let mut windows = Vec::new();
    let today = usage.get("today");
    if let Some(ratio) = today.and_then(|t| t.get("usedRatio")).and_then(|v| v.as_f64()).filter(|r| r.is_finite()) {
        windows.push(LimitWindow {
            id: "today".into(),
            label: "Shared daily allowance".into(),
            used: ratio.clamp(0.0, 1.0),
            resets_at: iso_ms(today.and_then(|t| t.get("resetsAt"))),
            duration_ms: Some(24 * 60 * 60 * 1000),
            ..Default::default()
        });
    }
    // Model promotions: each is its own allowance with its own reset (Gemini Helium is weekly)
    if let Some(funded) = body.get("fundedModels") {
        for (key, id) in [("promotion", "promo"), ("astraPromotion", "promo2")] {
            let Some(p) = funded.get(key) else { continue };
            let Some(ratio) = p.get("usedRatio").and_then(|v| v.as_f64()).filter(|r| r.is_finite()) else { continue };
            let label = p.get("label").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("Promotion");
            windows.push(LimitWindow {
                id: id.into(),
                label: label.to_string(),
                used: ratio.clamp(0.0, 1.0),
                resets_at: iso_ms(p.get("resetsAt")),
                ..Default::default()
            });
        }
    }
    if let Some(activity) = usage.get("activity") {
        let days = activity.get("windowDays").and_then(|v| v.as_u64()).unwrap_or(0);
        let tokens: u64 = activity
            .get("days")
            .and_then(|d| d.as_array())
            .map(|a| a.iter().filter_map(|d| d.get("tokens").and_then(|t| t.as_u64())).sum())
            .unwrap_or(0);
        if days > 0 {
            windows.push(LimitWindow {
                id: "activity".into(),
                label: format!("Tokens, last {days} days"),
                amount: Some(format_tokens(tokens)),
                ..Default::default()
            });
        }
    }
    if let Some(totals) = usage.get("totals") {
        if let (Some(messages), Some(tokens)) = (
            totals.get("messages").and_then(|v| v.as_u64()),
            totals.get("tokens").and_then(|v| v.as_u64()),
        ) {
            windows.push(LimitWindow {
                id: "totals".into(),
                label: "All-time total".into(),
                amount: Some(format!("{messages} msgs · {}", format_tokens(tokens))),
                ..Default::default()
            });
        }
    }
    windows
}

fn read_once() -> UsageSnapshot {
    let mut snap = UsageSnapshot::default();
    if !signed_in() {
        snap.status = "absent".into();
        return snap;
    }
    match fetch_usage() {
        Ok(body) => {
            let windows = windows_from(&body);
            if windows.is_empty() {
                snap.status = "none".into();
                snap.note = "FreeCode returned no usage for this account".into();
            } else {
                snap.status = "ok".into();
                snap.windows = windows;
                snap.fetched_at = now_ms();
            }
        }
        Err(FetchErr::NeedsAuth) => {
            snap.status = "absent".into();
            snap.note = "Signed out of FreeCode: sign in again under Settings → Accounts".into();
        }
        Err(FetchErr::Other(m)) => {
            snap.status = "error".into();
            snap.note = m;
        }
    }
    snap
}

fn broadcast(app: &AppHandle, mut snap: UsageSnapshot) {
    let state = app.state::<AppState>();
    let mut previous = state.freecode.lock().unwrap();
    // A failed check keeps the last reading, marked stale, rather than blanking the ring
    if snap.status == "error" && !previous.windows.is_empty() {
        snap.windows = previous.windows.clone();
        snap.fetched_at = previous.fetched_at;
        snap.status = "stale".into();
    }
    *previous = snap.clone();
    drop(previous);
    if snap.status != "absent" {
        if let Ok(text) = serde_json::to_string_pretty(&snap) {
            let _ = std::fs::write(store_path(), text);
        }
    }
    let _ = app.emit("freecode", &snap);
    crate::tray::refresh_menu(app);
}

pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last = 0u64;
        loop {
            if signed_in() && !SIGNING_IN.load(Ordering::Relaxed) {
                last = now_ms();
                broadcast(&app, read_once());
            }
            let mut waited = 0;
            while waited < POLL_SECS {
                std::thread::sleep(Duration::from_secs(1));
                waited += 1;
                if REFRESH.swap(false, Ordering::Relaxed) && now_ms().saturating_sub(last) >= MANUAL_FLOOR_MS {
                    break;
                }
            }
        }
    });
}

// ---------------- sign-in (device flow) and sign-out ----------------

/// FreeCode's approval page lives on its main site (`https://freecode.sh/activate`), not on the auth host
fn is_freecode_page(url: &str) -> bool {
    url.starts_with("https://freecode.sh/") || url.starts_with(&format!("{AUTH_ORIGIN}/"))
}

fn open_browser(url: &str) {
    // Only FreeCode's own sign-in pages are opened
    if !is_freecode_page(url) {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).creation_flags(0x0800_0000).spawn();
    }
}

fn pending_snapshot(note: String) -> UsageSnapshot {
    UsageSnapshot { status: "absent".into(), note, ..Default::default() }
}

#[derive(serde::Serialize)]
pub struct SignInStart {
    user_code: String,
    url: String,
}

/// Starts FreeCode's device sign-in, opens the approval page, and waits for it in the background.
/// Settings shows the code; the notch picks the account up once it is approved.
#[tauri::command]
pub fn freecode_sign_in(app: AppHandle) -> Result<SignInStart, String> {
    SIGNING_IN.store(true, Ordering::SeqCst);
    let generation = SIGN_IN_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let started = (|| -> Result<(serde_json::Value, String), String> {
        let pkcs8 = new_key().ok_or("could not create a signing key")?;
        let body: serde_json::Value = agent()
            .post(&format!("{AUTH_ORIGIN}{DEVICE_CODE_PATH}"))
            .set("accept", "application/json")
            .set("user-agent", &user_agent())
            .send_json(serde_json::json!({ "client_id": CLIENT_ID, "scope": SCOPE, "resource": API_ORIGIN }))
            .map_err(|_| "FreeCode could not start a sign-in".to_string())?
            .into_json()
            .map_err(|_| "FreeCode sent an unreadable reply".to_string())?;
        Ok((body, pkcs8))
    })();
    let (body, pkcs8) = match started {
        Ok(v) => v,
        Err(e) => {
            SIGNING_IN.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let field = |k: &str| body.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let (device_code, user_code) = (field("device_code"), field("user_code"));
    let url = Some(field("verification_uri_complete")).filter(|s| !s.is_empty()).unwrap_or_else(|| field("verification_uri"));
    let mut interval = body.get("interval").and_then(|v| v.as_u64()).unwrap_or(5).max(1);
    let expires = now_ms() + body.get("expires_in").and_then(|v| v.as_u64()).unwrap_or(600) * 1000;
    if device_code.is_empty() || user_code.is_empty() || !is_freecode_page(&url) {
        SIGNING_IN.store(false, Ordering::SeqCst);
        return Err("FreeCode sent an incomplete sign-in".into());
    }
    open_browser(&url);
    broadcast(&app, pending_snapshot(format!("Approve code {user_code} at {url} to finish signing in")));

    let handle = app.clone();
    std::thread::spawn(move || {
        sync_clock();
        let result = loop {
            std::thread::sleep(Duration::from_secs(interval));
            if SIGN_IN_GEN.load(Ordering::SeqCst) != generation {
                return; // a newer Sign in press took over
            }
            if now_ms() > expires {
                break Err("The FreeCode sign-in code expired; press Sign in again".to_string());
            }
            match token_request(&pkcs8, &[("grant_type", DEVICE_GRANT), ("device_code", &device_code), ("client_id", CLIENT_ID)]) {
                Ok((access, lifetime, Some(refresh))) => {
                    let saved = save_login(&Login { refresh_token: refresh, dpop_pkcs8: pkcs8.clone() });
                    if saved.is_ok() {
                        *ACCESS.lock().unwrap() = Some((access, now_ms() + lifetime * 1000));
                    }
                    break saved;
                }
                Ok((_, _, None)) => break Err("FreeCode did not grant a lasting login".into()),
                Err(TokenErr::Pending { slow_down }) => {
                    if slow_down {
                        interval += 5;
                    }
                }
                Err(TokenErr::Denied) => break Err("The FreeCode sign-in was declined".into()),
                Err(TokenErr::Retired) => break Err("The FreeCode sign-in code expired; press Sign in again".into()),
                Err(TokenErr::Other(m)) => break Err(m),
            }
        };
        SIGNING_IN.store(false, Ordering::SeqCst);
        match result {
            Ok(()) => {
                show_on_notch(&handle);
                broadcast(&handle, read_once());
            }
            Err(m) => broadcast(&handle, pending_snapshot(m)),
        }
    });
    Ok(SignInStart { user_code, url })
}

/// A notch selection saved before signing in gets FreeCode added, so the new ring appears
fn show_on_notch(app: &AppHandle) {
    let state = app.state::<AppState>();
    let mut cfg = state.cfg.lock().unwrap();
    if !cfg.notch_slots.is_empty() && !cfg.notch_slots.iter().any(|s| s.provider == "freecode") {
        cfg.notch_slots.push(crate::config::TraySlot { provider: "freecode".into() });
        crate::config::save(&cfg);
    }
}

/// Forgets Codenotch's FreeCode login. The FreeCode app's own sign-in is not touched.
#[tauri::command]
pub fn freecode_sign_out(app: AppHandle) {
    forget_login();
    broadcast(&app, UsageSnapshot { status: "absent".into(), ..Default::default() });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reply_maps_to_a_daily_ring_and_amounts() {
        let body = serde_json::json!({ "usage": {
            "today": { "usedRatio": 0.42, "resetsAt": "2026-12-20T00:00:00Z" },
            "activity": { "windowDays": 7, "days": [
                { "day": "2026-12-18", "active": true, "tokens": 1_500_000 },
                { "day": "2026-12-19", "active": true, "tokens": 500_000 },
                { "day": "2026-12-17", "active": false } ] },
            "totals": { "messages": 1234, "tokens": 9_000_000_000u64 } } });
        let w = windows_from(&body);
        assert_eq!(w.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["today", "activity", "totals"]);
        assert!((w[0].used - 0.42).abs() < 1e-9 && w[0].metered());
        assert_eq!(w[0].resets_at, Some(1_797_724_800_000));
        assert_eq!(w[1].label, "Tokens, last 7 days");
        assert_eq!(w[1].amount.as_deref(), Some("2.00M tok"));
        assert_eq!(w[2].amount.as_deref(), Some("1234 msgs · 9.00B tok"));
    }

    #[test]
    fn promotions_become_their_own_windows() {
        let body = serde_json::json!({
            "usage": { "today": { "usedRatio": 0.0 } },
            "fundedModels": { "models": [], "defaultModel": "free",
                "promotion": { "model": "gemini-helium", "label": "Gemini Helium", "usedRatio": 0.18, "available": true, "resetsAt": "2026-12-25T02:00:00Z" } } });
        let w = windows_from(&body);
        assert_eq!(w.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["today", "promo"]);
        assert_eq!(w[1].label, "Gemini Helium");
        assert!((w[1].used - 0.18).abs() < 1e-9 && w[1].metered());
        assert!(w[1].resets_at.is_some());
    }

    #[test]
    fn a_missing_ratio_draws_no_ring_and_overuse_is_clamped() {
        let none = serde_json::json!({ "usage": { "today": {}, "activity": { "windowDays": 0, "days": [] } } });
        assert!(windows_from(&none).is_empty());
        let over = serde_json::json!({ "usage": { "today": { "usedRatio": 1.7 } } });
        assert_eq!(windows_from(&over)[0].used, 1.0);
    }

    #[test]
    fn a_dpop_proof_is_a_signed_es256_jwt_bound_to_the_token() {
        let key = new_key().unwrap();
        let proof = dpop_proof(&key, "GET", "https://api.freecode.sh/api/workspace/usage?x=1", Some("tok")).unwrap();
        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value = serde_json::from_slice(&B64URL.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&B64URL.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        assert!(header["jwk"].get("d").is_none(), "the private key never leaves");
        assert_eq!(claims["htu"], "https://api.freecode.sh/api/workspace/usage", "no query in htu");
        assert_eq!(claims["ath"], sha256_b64url("tok"));
        // The signature verifies against the public key in the header
        let x = B64URL.decode(header["jwk"]["x"].as_str().unwrap()).unwrap();
        let y = B64URL.decode(header["jwk"]["y"].as_str().unwrap()).unwrap();
        let public = [&[4u8][..], &x, &y].concat();
        let verifier = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, public);
        let signed = format!("{}.{}", parts[0], parts[1]);
        assert!(verifier.verify(signed.as_bytes(), &B64URL.decode(parts[2]).unwrap()).is_ok());
    }

    #[test]
    fn only_freecode_sign_in_pages_are_opened() {
        assert!(is_freecode_page("https://freecode.sh/activate?user_code=ABCD1234"), "the page FreeCode really sends");
        assert!(is_freecode_page("https://auth.freecode.sh/device"));
        assert!(!is_freecode_page("https://freecode.sh.evil.example/activate"));
        assert!(!is_freecode_page("https://auth.freecode.sh.evil.example/x"));
        assert!(!is_freecode_page("http://freecode.sh/activate"), "plain http is refused");
    }
}
