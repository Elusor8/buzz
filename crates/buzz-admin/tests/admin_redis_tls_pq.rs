//! Security property: `buzz-admin` Redis TLS (`rediss://`) must negotiate a
//! post-quantum hybrid key exchange with a peer that supports one.
//!
//! A recording of a classical-only handshake can be decrypted later. The admin
//! commands that publish membership (`add-member`, `remove-member`) open that
//! Redis session through the process rustls provider installed at startup.
//! This test is the peer: it accepts both classical groups and hybrid
//! ML-KEM groups, and follows the client's offered order the way rustls does
//! when choosing a group. The property fails while the admin client can only
//! offer classical groups.

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nostr::Keys;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConnection;
use rustls::{NamedGroup, ServerConfig};

/// Groups whose transcript key is not recoverable by a later classical break
/// of X25519 / NIST P-curves alone. A valid fix may offer any of these.
fn is_post_quantum_hybrid(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

fn database_url() -> String {
    if let Ok(url) = std::env::var("DATABASE_URL") {
        if !url.is_empty() {
            return url;
        }
    }
    // Local role matching the OS user. No password is embedded.
    let user = std::env::var("USER").unwrap_or_else(|_| "postgres".to_string());
    format!("postgres://{user}@127.0.0.1/buzz_admin_tls")
}

fn relay_host() -> &'static str {
    "127.0.0.1:9"
}

fn generate_cert(dir: &Path) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .args(["-days", "1", "-subj", "/CN=localhost"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl is required to mint the test peer certificate");
    assert!(
        status.success(),
        "openssl failed to mint a test certificate"
    );

    let cert_pem = std::fs::read(&cert_path).expect("read test certificate");
    let key_pem = std::fs::read(&key_path).expect("read test key");
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .expect("parse test certificate");
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("parse test key");
    (certs, key)
}

fn peer_config(dir: &Path) -> Arc<ServerConfig> {
    let (certs, key) = generate_cert(dir);
    // aws-lc-rs default groups include both X25519 and X25519MLKEM768, so this
    // peer can complete either handshake. Group choice follows the client's
    // offered order (rustls server `choose_suite_and_kx_group`).
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("test peer certificate");
    Arc::new(config)
}

fn drive_handshake(mut tcp: TcpStream, config: &Arc<ServerConfig>) -> Option<NamedGroup> {
    tcp.set_read_timeout(Some(Duration::from_secs(3))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let mut conn = ServerConnection::new(Arc::clone(config)).expect("server connection");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(group) = conn.negotiated_key_exchange_group() {
            return Some(group.name());
        }
        if conn.wants_write() {
            if conn.write_tls(&mut tcp).is_err() {
                break;
            }
        }
        if conn.wants_read() {
            match conn.read_tls(&mut tcp) {
                Ok(0) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if conn.negotiated_key_exchange_group().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        } else if !conn.wants_write() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    conn.negotiated_key_exchange_group()
        .map(|group| group.name())
}

fn accept_for(listener: &TcpListener, timeout: Duration) -> Option<TcpStream> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                return Some(stream);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
    None
}

fn run_admin(args: &[&str], redis_url: &str, secret_key: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_buzz-admin"))
        .args(args)
        .env("DATABASE_URL", database_url())
        .env("RELAY_URL", format!("ws://{relay}", relay = relay_host()))
        .env("REDIS_URL", redis_url)
        .env("BUZZ_RELAY_PRIVATE_KEY", secret_key)
        .output()
        .expect("spawn buzz-admin")
}

fn prepare_database(secret_key: &str) {
    let migrate = run_admin(&["migrate"], "redis://127.0.0.1:1", secret_key);
    assert!(
        migrate.status.success(),
        "buzz-admin migrate failed: {}",
        String::from_utf8_lossy(&migrate.stderr)
    );

    let seed = format!(
        "INSERT INTO communities (host) SELECT '{host}' WHERE NOT EXISTS \
         (SELECT 1 FROM communities WHERE lower(host) = lower('{host}'))",
        host = relay_host()
    );
    let psql = Command::new("psql")
        .arg(database_url())
        .arg("-v")
        .arg("ON_ERROR_STOP=1")
        .arg("-c")
        .arg(seed)
        .output()
        .expect("psql is required to seed the community host map");
    assert!(
        psql.status.success(),
        "community seed failed: {}",
        String::from_utf8_lossy(&psql.stderr)
    );
}

#[test]
fn admin_membership_redis_tls_negotiates_post_quantum_hybrid() {
    let keys = Keys::generate();
    let secret_key = keys.secret_key().to_secret_hex();
    let pubkey = keys.public_key().to_hex();

    prepare_database(&secret_key);

    let dir = std::env::temp_dir().join(format!("buzz-admin-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = peer_config(&dir);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind peer");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let redis_url = format!("rediss://127.0.0.1:{port}");

    let groups = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&groups);
    let peer = Arc::clone(&config);
    let acceptor = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline && recorded.lock().expect("groups").len() < 2 {
            if let Some(stream) = accept_for(&listener, Duration::from_millis(200)) {
                if let Some(group) = drive_handshake(stream, &peer) {
                    recorded.lock().expect("groups").push(group);
                }
            }
        }
    });

    let add = run_admin(
        &["add-member", "--pubkey", &pubkey, "--role", "member"],
        &redis_url,
        &secret_key,
    );
    let remove = run_admin(
        &["remove-member", "--pubkey", &pubkey],
        &redis_url,
        &secret_key,
    );
    let _ = acceptor.join();
    let _ = std::fs::remove_dir_all(&dir);

    let groups = groups.lock().expect("groups").clone();
    assert!(
        add.status.success(),
        "add-member exited {} before a Redis TLS handshake could be judged: {}",
        add.status,
        String::from_utf8_lossy(&add.stderr)
    );
    assert!(
        remove.status.success(),
        "remove-member exited {} before a Redis TLS handshake could be judged: {}",
        remove.status,
        String::from_utf8_lossy(&remove.stderr)
    );
    assert!(
        groups.len() >= 2,
        "add-member and remove-member must each open a Redis TLS session; saw {groups:?}. \
         add stderr: {} remove stderr: {}",
        String::from_utf8_lossy(&add.stderr),
        String::from_utf8_lossy(&remove.stderr)
    );
    for group in groups {
        assert!(
            is_post_quantum_hybrid(group),
            "buzz-admin Redis TLS negotiated {group:?}. That handshake is classical-only, \
             so a recording of the admin session's Redis commands and replies can be \
             decrypted later."
        );
    }
}
