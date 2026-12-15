//! Recorded Buzz CLI sessions must offer a post-quantum hybrid (or pure
//! ML-KEM) key-exchange group in the TLS ClientHello.
//!
//! `run_from_args` installs the process rustls provider before any command
//! opens a relay connection. HTTPS commands (reqwest) and WebSocket commands
//! (tokio-tungstenite) both build their client from that provider, so a
//! passive recorder of either session learns which groups were offered.
//! Classical groups alone (X25519, secp256r1, secp384r1) can be stored and
//! decrypted later. These tests fail until every such ClientHello offers a
//! post-quantum group.
//!
//! Not covered here, same install pattern in other binaries:
//! `buzz-dev-mcp` (installs a provider, then delegates the `buzz` personality
//! through `process::exit`), `buzz-acp`, `buzz-relay`, `buzz-admin`, and
//! `buzz-backend-kubernetes`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nostr::ToBech32;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// IANA TLS supported groups whose exchange includes ML-KEM.
/// Values match rustls 0.23.42 `NamedGroup` plus the secp384r1 hybrid
/// codepoint from the same ML-KEM hybrid registry.
const POST_QUANTUM_GROUPS: &[u16] = &[
    0x0200, // MLKEM512
    0x0201, // MLKEM768
    0x0202, // MLKEM1024
    0x11eb, // secp256r1MLKEM768
    0x11ec, // X25519MLKEM768
    0x11ed, // secp384r1MLKEM1024
];

#[tokio::test]
async fn https_relay_query_offers_a_post_quantum_group() {
    let groups = client_hello_groups_for(&["channels", "list", "--limit", "1"]).await;
    assert_post_quantum_offer("HTTPS query", &groups);
}

#[tokio::test]
async fn wss_presence_update_offers_a_post_quantum_group() {
    let groups = client_hello_groups_for(&["users", "set-presence", "--status", "online"]).await;
    assert_post_quantum_offer("WebSocket presence update", &groups);
}

fn assert_post_quantum_offer(operation: &str, groups: &[u16]) {
    let offered = groups
        .iter()
        .any(|group| POST_QUANTUM_GROUPS.contains(group));
    assert!(
        offered,
        "{operation} ClientHello named groups {groups:04x?} do not include a \
         post-quantum or hybrid key exchange, so a recorded session can be \
         decrypted once a quantum attack on the classical group is practical"
    );
}

/// Run one CLI command against a local TLS listener and return the named
/// groups from the first ClientHello that command sends.
async fn client_hello_groups_for(command: &[&str]) -> Vec<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind localhost");
    let port = listener.local_addr().expect("listener addr").port();
    let seen: Arc<Mutex<Option<Vec<u16>>>> = Arc::new(Mutex::new(None));
    let recorded = Arc::clone(&seen);
    let accept = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            if let Some(groups) = read_named_groups(stream).await {
                let mut slot = recorded.lock().expect("group lock");
                if slot.is_none() {
                    *slot = Some(groups);
                }
            }
        }
    });

    let identity = nostr::Keys::generate();
    let secret = identity
        .secret_key()
        .to_bech32()
        .expect("generated identity encodes");
    let relay = format!("https://127.0.0.1:{port}");
    let mut args = vec![
        "buzz".to_string(),
        "--relay".into(),
        relay,
        "--private-key".into(),
        secret,
        // Override any ambient auth tag so the command reaches the network.
        "--auth-tag".into(),
        String::new(),
    ];
    args.extend(command.iter().map(|part| (*part).to_string()));

    let exit = buzz_cli::run_from_args(args).await;
    accept.abort();

    assert_ne!(
        exit, 0,
        "the placeholder peer is not a relay; a zero exit means the command \
         never attempted the TLS session under test"
    );
    let groups = seen
        .lock()
        .expect("group lock")
        .clone()
        .unwrap_or_else(|| panic!("command did not send a TLS ClientHello"));
    groups
}

async fn read_named_groups(mut stream: TcpStream) -> Option<Vec<u16>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match timeout(Duration::from_secs(3), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return parse_supported_groups(&buf),
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(groups) = parse_supported_groups(&buf) {
                    return Some(groups);
                }
                if buf.len() > 65_536 {
                    return None;
                }
            }
        }
    }
}

/// Parse `supported_groups` (extension 0x000a) from a TLS ClientHello record.
/// `None` means the buffer does not yet contain a complete ClientHello.
fn parse_supported_groups(buf: &[u8]) -> Option<Vec<u16>> {
    if buf.len() < 5 {
        return None;
    }
    if buf[0] != 22 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + record_len {
        return None;
    }
    let handshake = &buf[5..5 + record_len];
    if handshake.len() < 4 || handshake[0] != 1 {
        return None;
    }
    let hello_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | (handshake[3] as usize);
    if handshake.len() < 4 + hello_len {
        return None;
    }
    let hello = &handshake[4..4 + hello_len];
    // legacy_version (2) + random (32)
    let mut index = 34;
    if hello.len() < index + 1 {
        return None;
    }
    let session_len = hello[index] as usize;
    index += 1 + session_len;
    if hello.len() < index + 2 {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hello[index], hello[index + 1]]) as usize;
    index += 2 + cipher_len;
    if hello.len() < index + 1 {
        return None;
    }
    let compression_len = hello[index] as usize;
    index += 1 + compression_len;
    if hello.len() < index + 2 {
        return None;
    }
    let extensions_len = u16::from_be_bytes([hello[index], hello[index + 1]]) as usize;
    index += 2;
    let extensions_end = index + extensions_len;
    if hello.len() < extensions_end {
        return None;
    }
    while index + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([hello[index], hello[index + 1]]);
        let extension_len = u16::from_be_bytes([hello[index + 2], hello[index + 3]]) as usize;
        index += 4;
        if index + extension_len > extensions_end {
            return None;
        }
        if extension_type == 0x000a {
            return parse_group_list(&hello[index..index + extension_len]);
        }
        index += extension_len;
    }
    Some(Vec::new())
}

fn parse_group_list(data: &[u8]) -> Option<Vec<u16>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + list_len || list_len % 2 != 0 {
        return None;
    }
    let mut groups = Vec::with_capacity(list_len / 2);
    let mut index = 2;
    while index < 2 + list_len {
        groups.push(u16::from_be_bytes([data[index], data[index + 1]]));
        index += 2;
    }
    Some(groups)
}
