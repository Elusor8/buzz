//! The relay WebSocket opened by `buzz-acp` (and by Sprig's buzz-acp
//! personality, which calls the same `buzz_acp::run`) must key the session
//! with a post-quantum group.
//!
//! A TLS 1.3 peer that supports both classical and hybrid groups selects the
//! first group in the ClientHello. Rustls sends that same group as the key
//! share. A first group that is only classical means a recording of the
//! handshake can be decrypted by a later quantum attack.
//!
//! The relay REST client built in `HarnessRelay::connect` is not opened here.
//! That `reqwest::Client` is constructed only after this websocket handshake
//! succeeds, and this listener's certificate is not in the client's root set,
//! so the handshake ends at the ClientHello.

use std::io::ErrorKind;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ServerConnection};

#[test]
fn harness_relay_websocket_negotiates_post_quantum_key_exchange() {
    let secret = nostr::Keys::generate().secret_key().to_secret_hex();
    let (cert_pem, key_pem) = test_certificate();
    let groups = Arc::new(Mutex::new(None));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let server = server_config(&cert_pem, &key_pem, Arc::clone(&groups));

    let accept = std::thread::spawn(move || {
        listener.set_nonblocking(false).expect("blocking listener");
        let (mut sock, _) = listener.accept().expect("accept");
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        sock.set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        let mut conn = ServerConnection::new(server).expect("server connection");
        drive_handshake(&mut sock, &mut conn);
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_buzz-acp"))
        .arg("--lazy-pool")
        .env("BUZZ_RELAY_URL", format!("wss://localhost:{port}"))
        .env("BUZZ_PRIVATE_KEY", &secret)
        .env("BUZZ_ACP_AGENT_COMMAND", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn buzz-acp");
    let stderr = child.stderr.take().expect("stderr");
    let secret_for_log = secret.clone();
    let stderr_handle = std::thread::spawn(move || {
        let mut raw = Vec::new();
        let mut reader = stderr;
        let _ = std::io::Read::read_to_end(&mut reader, &mut raw);
        String::from_utf8_lossy(&raw).replace(&secret_for_log, "[redacted]")
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    let offered = loop {
        if let Some(offered) = groups.lock().expect("groups lock").clone() {
            break offered;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = stderr_handle.join().expect("stderr thread");
            panic!("harness sent no ClientHello before the deadline\n{stderr}");
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let stderr = stderr_handle.join().expect("stderr thread");
                panic!("harness exited ({status}) before a ClientHello\n{stderr}");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("failed while waiting for the harness: {err}"),
        }
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = accept.join();

    assert!(
        !offered.is_empty(),
        "ClientHello carried no key-exchange groups"
    );
    let selected = offered[0];
    assert!(
        is_post_quantum(selected),
        "relay websocket ClientHello led with {selected:?}. A peer that supports both classical and hybrid groups selects that group, so a recording of the session is classical key exchange. Offered groups: {offered:?}"
    );
}

fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::X25519MLKEM768
    )
}

fn test_certificate() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("buzz-acp-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-keyout"])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .args(["-days", "1", "-nodes", "-subj", "/CN=localhost"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl");
    assert!(
        status.success(),
        "openssl could not mint a listener certificate"
    );
    let cert = std::fs::read(&cert_path).expect("read cert");
    let key = std::fs::read(&key_path).expect("read key");
    let _ = std::fs::remove_dir_all(&dir);
    (cert, key)
}

fn server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    groups: Arc<Mutex<Option<Vec<NamedGroup>>>>,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .expect("parse certificate");
    let key = PrivateKeyDer::from_pem_slice(key_pem).expect("parse private key");
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .expect("load private key");
    let certified = Arc::new(CertifiedKey::new(certs, signing_key));
    let resolver = Arc::new(RecordingResolver { certified, groups });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    Arc::new(config)
}

struct RecordingResolver {
    certified: Arc<CertifiedKey>,
    groups: Arc<Mutex<Option<Vec<NamedGroup>>>>,
}

impl std::fmt::Debug for RecordingResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecordingResolver")
    }
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(offered) = client_hello.named_groups() {
            let mut slot = self.groups.lock().expect("groups lock");
            if slot.is_none() {
                *slot = Some(offered.to_vec());
            }
        }
        Some(Arc::clone(&self.certified))
    }
}

fn drive_handshake(sock: &mut std::net::TcpStream, conn: &mut ServerConnection) {
    for _ in 0..64 {
        if conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => return,
                Ok(_) => {}
                Err(err)
                    if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::TimedOut =>
                {
                    return;
                }
                Err(_) => return,
            }
        }
        if conn.process_new_packets().is_err() {
            return;
        }
        while conn.wants_write() {
            if conn.write_tls(sock).is_err() {
                return;
            }
        }
    }
}
