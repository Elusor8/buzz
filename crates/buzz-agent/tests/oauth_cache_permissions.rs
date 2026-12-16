//! Security property: Databricks OAuth material written by the agent must not
//! be readable by another local account.
//!
//! These tests run the production cache path (`cache_dir_override: None`,
//! under `$HOME/.config/buzz-agent/oauth/databricks/`) with a permissive umask
//! and a home directory other accounts can traverse. They fail while a
//! refresh token written by login or refresh can be opened by another uid.
//!
//! Covered writers, all of which persist through `PkceOAuthTokenSource`:
//! - `authenticate_databricks` (interactive login)
//! - `TokenSource::bearer` when the cached access token is expired
//! - `TokenSource::refresh_now` after the provider rejects an access token
//! - `TokenSource::bearer_no_browser` (model discovery / headless refresh)
//!
//! `TokenSource::bearer`'s browser fallback writes through the same login
//! save as `authenticate_databricks` and is not invoked as its own case.
//! `Llm::new` reaches the same directory creation via `build_token_source`
//! → `PkceOAuthTokenSource::new`; the constructors below are that call.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::Form;
use axum::{routing::get, routing::post, Json, Router};
use buzz_agent::auth::{PkceOAuthConfig, PkceOAuthTokenSource, TokenSource};
use buzz_agent::authenticate_databricks;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

const NEW_ACCESS: &str = "PLACEHOLDER_ACCESS";
const NEW_REFRESH: &str = "PLACEHOLDER_REFRESH";
const STALE_ACCESS: &str = "PLACEHOLDER_STALE_ACCESS";
const STALE_REFRESH: &str = "PLACEHOLDER_STALE_REFRESH";
const CLIENT_ID: &str = "databricks-cli";

fn set_permissive_umask() {
    unsafe {
        umask(0o022);
    }
}

extern "C" {
    fn umask(mask: u32) -> u32;
}

fn mode_bits(path: &Path) -> u32 {
    fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

/// Whether a local account that is not the owner and not in the file's group
/// can open `path`, using the mode bits the kernel applies to "other".
fn unix_other_can_read(path: &Path) -> bool {
    let mut cursor = PathBuf::new();
    for component in path.components() {
        cursor.push(component);
        if cursor.parent().is_none() {
            continue;
        }
        let mode = mode_bits(&cursor);
        let is_leaf = cursor == path;
        let needed = if is_leaf { 0o004 } else { 0o001 };
        if mode & needed == 0 {
            return false;
        }
    }
    true
}

/// Run `/usr/bin/test -r` as `nobody`. `Some` is that account's result.
/// `None` means this environment cannot switch uid, and the caller falls
/// back to the mode-bit check.
fn nobody_can_read(path: &Path) -> Option<bool> {
    let output = Command::new("sudo")
        .args(["-n", "-u", "nobody", "/usr/bin/test", "-r"])
        .arg(path)
        .output()
        .ok()?;
    if output.status.success() {
        return Some(true);
    }
    let err = String::from_utf8_lossy(&output.stderr);
    if err.contains("password")
        || err.contains("not allowed")
        || err.contains("a terminal is required")
        || err.contains("must be owned")
    {
        return None;
    }
    Some(false)
}

fn other_local_account_can_read(path: &Path) -> bool {
    match nobody_can_read(path) {
        Some(readable) => {
            let via_mode = unix_other_can_read(path);
            assert_eq!(
                readable,
                via_mode,
                "nobody's read of {} disagreed with mode {:o}",
                path.display(),
                mode_bits(path)
            );
            readable
        }
        None => unix_other_can_read(path),
    }
}

fn tree_modes(root: &Path) -> String {
    let mut lines = Vec::new();
    fn walk(dir: &Path, lines: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            lines.push(format!("{:o} {}", mode_bits(&path), path.display()));
            if path.is_dir() {
                walk(&path, lines);
            }
        }
    }
    if root.exists() {
        lines.push(format!("{:o} {}", mode_bits(root), root.display()));
        walk(root, &mut lines);
    }
    lines.join("\n")
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                walk(&path, out);
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    walk(dir, &mut out);
    out
}

/// The owner must have persisted `NEW_REFRESH`, and no file under the home
/// config tree that contains a refresh-token placeholder may be readable by
/// another local account.
fn assert_refresh_token_hidden(home: &Path) {
    let config = home.join(".config");
    assert!(
        mode_bits(home) & 0o001 != 0,
        "test home {} is not traversable by other accounts (mode {:o})",
        home.display(),
        mode_bits(home)
    );
    let mut found_new = false;
    for path in files_under(&config) {
        let bytes =
            fs::read(&path).unwrap_or_else(|e| panic!("owner read {}: {e}", path.display()));
        let text = String::from_utf8_lossy(&bytes);
        let carries_refresh = text.contains(NEW_REFRESH) || text.contains(STALE_REFRESH);
        if text.contains(NEW_REFRESH) {
            found_new = true;
        }
        if carries_refresh {
            assert!(
                !other_local_account_can_read(&path),
                "another local account can read OAuth refresh material in {} (mode {:o})\n{}",
                path.display(),
                mode_bits(&path),
                tree_modes(&config)
            );
        }
    }
    assert!(
        found_new,
        "login/refresh did not persist the refresh token under {}\n{}",
        config.display(),
        tree_modes(&config)
    );
}

fn home_dir() -> PathBuf {
    let home = std::env::var_os("HOME").expect("HOME");
    PathBuf::from(home)
}

fn cache_file(discovery_url: &str, scopes: &[String]) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(discovery_url.as_bytes());
    hasher.update(b"|");
    hasher.update(CLIENT_ID.as_bytes());
    hasher.update(b"|");
    hasher.update(scopes.join(",").as_bytes());
    let hash = hex::encode(hasher.finalize());
    home_dir()
        .join(".config")
        .join("buzz-agent")
        .join("oauth")
        .join("databricks")
        .join(format!("{hash}.json"))
}

fn production_config(discovery_url: &str, scopes: Vec<String>) -> PkceOAuthConfig {
    PkceOAuthConfig {
        discovery_url: discovery_url.to_string(),
        client_id: CLIENT_ID.to_string(),
        scopes,
        cache_namespace: "databricks".into(),
        cache_dir_override: None,
    }
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
}

async fn spawn_oidc() -> String {
    let listener = tokio::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind oidc");
    let addr = listener.local_addr().expect("oidc addr");
    let base = format!("http://{addr}");
    let discovery_base = base.clone();
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let base = discovery_base.clone();
                async move {
                    Json(json!({
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                    }))
                }
            }),
        )
        .route(
            "/oidc/.well-known/oauth-authorization-server",
            get({
                let base = base.clone();
                move || {
                    let base = base.clone();
                    async move {
                        Json(json!({
                            "authorization_endpoint": format!("{base}/authorize"),
                            "token_endpoint": format!("{base}/token"),
                        }))
                    }
                }
            }),
        )
        .route(
            "/token",
            post(|Form(form): Form<TokenForm>| async move {
                assert!(
                    form.grant_type == "refresh_token" || form.grant_type == "authorization_code",
                    "unexpected grant"
                );
                Json(json!({
                    "access_token": NEW_ACCESS,
                    "refresh_token": NEW_REFRESH,
                    "expires_in": 3600,
                }))
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

fn install_browser_stand_in(home: &Path) -> PathBuf {
    let path = home.join("oauth-browser-stand-in");
    let script = r#"#!/usr/bin/env python3
import sys, urllib.parse, urllib.request
url = sys.argv[1]
params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
redirect = params["redirect_uri"][0]
state = params["state"][0]
joiner = "&" if "?" in redirect else "?"
callback = redirect + joiner + urllib.parse.urlencode(
    {"code": "placeholder-auth-code", "state": state}
)
urllib.request.urlopen(callback, timeout=10).read()
"#;
    fs::write(&path, script).expect("write browser stand-in");
    let mut perms = fs::metadata(&path).expect("stat stand-in").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod stand-in");
    path
}

fn seed_cache(path: &Path, access: &str, refresh: &str, expires_at: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("seed parent");
    }
    let body = json!({
        "access_token": access,
        "refresh_token": refresh,
        "expires_at": expires_at,
    });
    fs::write(path, serde_json::to_vec(&body).expect("seed json")).expect("seed write");
    let mut perms = fs::metadata(path).expect("stat seed").permissions();
    perms.set_mode(0o644);
    fs::set_permissions(path, perms).expect("loosen seed");
}

fn scopes() -> Vec<String> {
    vec!["all-apis".to_string(), "offline_access".to_string()]
}

fn require_child_home() -> PathBuf {
    set_permissive_umask();
    let home = home_dir();
    assert!(
        mode_bits(&home) & 0o001 != 0,
        "HOME must be traversable by other accounts for this test"
    );
    home
}

async fn login_case() {
    let home = require_child_home();
    let base = spawn_oidc().await;
    let browser = install_browser_stand_in(&home);
    std::env::set_var("BROWSER", &browser);
    authenticate_databricks(&base)
        .await
        .expect("databricks login persists a token");
    assert_refresh_token_hidden(&home);
}

async fn expired_refresh_case() {
    let home = require_child_home();
    let base = spawn_oidc().await;
    let discovery = format!("{base}/.well-known/oauth-authorization-server");
    let scopes = scopes();
    let cfg = production_config(&discovery, scopes.clone());
    let path = cache_file(&discovery, &scopes);
    // Seed before construction so the engine loads the refresh token the way a
    // restarted agent does. Directory creation on first login is covered by
    // `login_case`; this case covers the refresh write.
    seed_cache(&path, STALE_ACCESS, STALE_REFRESH, 1);
    let source = PkceOAuthTokenSource::new(cfg).expect("token source");
    let bearer = source.bearer().await.expect("expired cache refreshes");
    assert_eq!(bearer, NEW_ACCESS);
    assert_refresh_token_hidden(&home);
}

async fn rejected_refresh_case() {
    let home = require_child_home();
    let base = spawn_oidc().await;
    let discovery = format!("{base}/.well-known/oauth-authorization-server");
    let scopes = scopes();
    let cfg = production_config(&discovery, scopes.clone());
    let path = cache_file(&discovery, &scopes);
    let future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        + 3600;
    seed_cache(&path, STALE_ACCESS, STALE_REFRESH, future);
    let source = PkceOAuthTokenSource::new(cfg).expect("token source");
    let bearer = source
        .refresh_now(STALE_ACCESS)
        .await
        .expect("rejected access token refreshes");
    assert_eq!(bearer, NEW_ACCESS);
    assert_refresh_token_hidden(&home);
}

async fn headless_refresh_case() {
    let home = require_child_home();
    let base = spawn_oidc().await;
    let discovery = format!("{base}/.well-known/oauth-authorization-server");
    let scopes = scopes();
    let cfg = production_config(&discovery, scopes.clone());
    let path = cache_file(&discovery, &scopes);
    seed_cache(&path, STALE_ACCESS, STALE_REFRESH, 1);
    let source = PkceOAuthTokenSource::new(cfg).expect("token source");
    let bearer = source.bearer_no_browser().await.expect("headless refresh");
    assert_eq!(bearer, NEW_ACCESS);
    assert_refresh_token_hidden(&home);
}

fn isolate_home_and_rerun(test_name: &str) {
    let home = tempfile::tempdir().expect("temp home");
    let mut perms = fs::metadata(home.path())
        .expect("stat temp home")
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(home.path(), perms).expect("home traversable");

    let exe = std::env::current_exe().expect("test executable");
    let output = Command::new("timeout")
        .args(["70", exe.to_str().expect("exe path")])
        .arg(test_name)
        .arg("--exact")
        .arg("--test-threads=1")
        .env("BUZZ_OAUTH_PERM_CHILD", "1")
        .env("HOME", home.path())
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("re-exec test in isolated home");
    if !output.status.success() {
        panic!(
            "isolated run of {test_name} failed ({:?})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn in_child() -> bool {
    std::env::var_os("BUZZ_OAUTH_PERM_CHILD").is_some()
}

#[tokio::test]
async fn login_cache_is_unreadable_by_other_local_accounts() {
    if in_child() {
        login_case().await;
    } else {
        isolate_home_and_rerun("login_cache_is_unreadable_by_other_local_accounts");
    }
}

#[tokio::test]
async fn expired_refresh_cache_is_unreadable_by_other_local_accounts() {
    if in_child() {
        expired_refresh_case().await;
    } else {
        isolate_home_and_rerun("expired_refresh_cache_is_unreadable_by_other_local_accounts");
    }
}

#[tokio::test]
async fn rejected_token_refresh_cache_is_unreadable_by_other_local_accounts() {
    if in_child() {
        rejected_refresh_case().await;
    } else {
        isolate_home_and_rerun(
            "rejected_token_refresh_cache_is_unreadable_by_other_local_accounts",
        );
    }
}

#[tokio::test]
async fn headless_refresh_cache_is_unreadable_by_other_local_accounts() {
    if in_child() {
        headless_refresh_case().await;
    } else {
        isolate_home_and_rerun("headless_refresh_cache_is_unreadable_by_other_local_accounts");
    }
}
