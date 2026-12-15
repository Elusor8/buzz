//! The deploy path must not hand the cluster credential to a classical-only
//! TLS session.
//!
//! `buzz-backend-kubernetes` is what the desktop runs to deploy an agent. It
//! installs a process-wide rustls provider, builds one kube client, and every
//! apiserver call (namespace, pod, Secret) goes through that client's TLS
//! session. The bearer token from the kubeconfig is sent inside the session.
//!
//! kube-apiserver (Kubernetes 1.33, Go 1.24) prefers a hybrid post-quantum
//! group whenever the client offers one, and otherwise completes with a
//! classical group (`crypto/tls/handshake_server_tls13.go` group selection,
//! `crypto/tls/common.go` `isPQKeyExchange`, `crypto/tls/defaults.go`
//! `defaultCurvePreferences`). A handshake that settles on a classical group
//! can be recorded and opened later by an attack on that key exchange. The
//! token and the workload changes travel in the same session.
//!
//! This harness is that selection rule in front of rustls's aws-lc-rs
//! provider, which is what can actually run the hybrid group. The product
//! binary is the client, spawned the way the desktop spawns it.

use nostr::nips::nip19::ToBech32;
use nostr::Keys;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::Acceptor;
use rustls::{NamedGroup, ServerConfig, StreamOwned};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Obvious placeholder. The test only checks that this name's value was
/// carried inside the handshake under test.
const CLUSTER_TOKEN: &str = "placeholder-cluster-token";

#[test]
fn deploy_negotiates_a_post_quantum_key_exchange_for_the_cluster_credential() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let identity = local_identity();
    let dir = tempfile_dir();
    let ca_path = dir.join("ca.pem");
    let kubeconfig_path = dir.join("kubeconfig");
    std::fs::write(&ca_path, &identity.ca_pem).expect("write ca");
    std::fs::write(&kubeconfig_path, kubeconfig(port, &ca_path)).expect("write kubeconfig");

    let server = thread::spawn(move || accept_one(listener, &identity));

    let mut child = Command::new(env!("CARGO_BIN_EXE_buzz-backend-kubernetes"))
        .env("KUBECONFIG", &kubeconfig_path)
        .env_remove("KUBERNETES_SERVICE_HOST")
        .env_remove("KUBERNETES_SERVICE_PORT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn provider");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(deploy_request().as_bytes())
        .expect("write request");

    let outcome = server.join().expect("server thread");
    let finished = wait_for(&mut child, Duration::from_secs(20));
    let _ = child.kill();
    let output = finished.unwrap_or_else(|_| child.wait_with_output().expect("wait"));

    let observed = outcome.unwrap_or_else(|err| {
        panic!(
            "provider never completed an API-server handshake ({err}). stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    });

    assert!(
        observed.credential_in_session,
        "the cluster credential was not inside the decrypted API request"
    );
    assert!(
        post_quantum(observed.group),
        "API-server session negotiated {group:?}. A recording of this handshake can be opened later by an attack on that classical key exchange, which exposes the cluster credential and the workload changes sent in the session.",
        group = observed.group
    );
}

struct Observed {
    group: NamedGroup,
    credential_in_session: bool,
}

struct Identity {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    ca_pem: String,
}

fn local_identity() -> Identity {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let server_key = KeyPair::generate().expect("server key");
    let server_params =
        CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("server params");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("server cert");

    Identity {
        cert_der: server_cert.der().to_vec(),
        key_der: server_key.serialize_der(),
        ca_pem: ca_cert.pem(),
    }
}

fn kubeconfig(port: u16, ca: &Path) -> String {
    format!(
        "\
apiVersion: v1
kind: Config
clusters:
- name: local
  cluster:
    server: https://127.0.0.1:{port}
    certificate-authority: {ca}
users:
- name: local
  user:
    token: {CLUSTER_TOKEN}
contexts:
- name: local
  context:
    cluster: local
    user: local
current-context: local
",
        ca = ca.display(),
    )
}

fn deploy_request() -> String {
    let nsec = Keys::generate().secret_key().to_bech32().expect("nsec");
    let digest = "a".repeat(64);
    format!(
        r#"{{"op":"deploy","agent":{{"relay_url":"wss://relay.example","private_key_nsec":"{nsec}","auth_tag":"placeholder-auth-tag","launch":{{"command":"agent"}}}},"provider_config":{{"namespace":"pq-kex","image":"example.invalid/agent@sha256:{digest}"}}}}"#
    )
}

/// One connection, then the negotiated group and whether the decrypted
/// request carried the cluster credential.
///
/// Group choice follows the kube-apiserver rule: a mutually supported
/// post-quantum group wins over a classical key share the client already
/// sent. rustls itself picks the first mutually supported group in the
/// *client's* order, so once a post-quantum group is offered the server
/// config advertises only that group. That is what forces the same result
/// the Go server reaches by sorting post-quantum groups ahead of classical
/// ones, including via HelloRetryRequest when the first key share was
/// classical.
fn accept_one(listener: TcpListener, identity: &Identity) -> Result<Observed, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if std::time::Instant::now() > deadline {
            return Err("timed out waiting for the provider to connect".into());
        }
        match listener.accept() {
            Ok((sock, _)) => {
                sock.set_read_timeout(Some(Duration::from_secs(5)))
                    .map_err(|e| e.to_string())?;
                sock.set_write_timeout(Some(Duration::from_secs(5)))
                    .map_err(|e| e.to_string())?;
                return handshake(sock, identity);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn handshake(mut sock: std::net::TcpStream, identity: &Identity) -> Result<Observed, String> {
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        let read = acceptor
            .read_tls(&mut sock)
            .map_err(|e| format!("read client hello: {e}"))?;
        if read == 0 {
            return Err("connection closed before a client hello".into());
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => continue,
            Err((err, mut alert)) => {
                let _ = alert.write(&mut sock);
                return Err(format!("client hello rejected: {err}"));
            }
        }
    };

    let offered: Vec<NamedGroup> = accepted
        .client_hello()
        .named_groups()
        .unwrap_or(&[])
        .to_vec();
    let config = server_config(identity, &offered)?;
    let conn = accepted
        .into_connection(config)
        .map_err(|(err, _)| format!("handshake rejected: {err}"))?;
    let mut stream = StreamOwned::new(conn, sock);

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read request: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
            break;
        }
    }
    let request = String::from_utf8_lossy(&buf);
    let group = stream
        .conn
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        .ok_or("handshake finished without a key exchange group")?;

    let response = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(response);

    Ok(Observed {
        group,
        credential_in_session: request_carries_credential(&request),
    })
}

fn request_carries_credential(request: &str) -> bool {
    let expected = format!("Bearer {CLUSTER_TOKEN}");
    request.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.eq_ignore_ascii_case("authorization") && value.trim() == expected
    })
}

fn server_config(identity: &Identity, offered: &[NamedGroup]) -> Result<Arc<ServerConfig>, String> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = match offered.iter().copied().find(|group| post_quantum(*group)) {
        Some(group) => vec![kx_for(group)?],
        None => vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
    };
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| e.to_string())?;
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

fn kx_for(group: NamedGroup) -> Result<&'static dyn rustls::crypto::SupportedKxGroup, String> {
    Ok(match group {
        NamedGroup::X25519MLKEM768 => kx_group::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768 => kx_group::SECP256R1MLKEM768,
        NamedGroup::MLKEM768 => kx_group::MLKEM768,
        NamedGroup::MLKEM1024 => kx_group::MLKEM1024,
        other => return Err(format!("no server implementation for {other:?}")),
    })
}

/// Hybrid and pure ML-KEM groups. A classical group (X25519, P-256, P-384)
/// is not in this set: breaking that exchange later opens the session.
fn post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

fn tempfile_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "buzz-k8s-kex-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn wait_for(
    child: &mut std::process::Child,
    limit: Duration,
) -> std::io::Result<std::process::Output> {
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                out.read_to_end(&mut stdout)?;
            }
            if let Some(mut err) = child.stderr.take() {
                err.read_to_end(&mut stderr)?;
            }
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            });
        }
        if start.elapsed() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "provider still running",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}
