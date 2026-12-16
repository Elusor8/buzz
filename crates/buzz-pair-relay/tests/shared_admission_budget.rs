//! Shared admission budget on the device pairing relay.
//!
//! One unauthenticated client must not be able to fill a process-wide,
//! fail-closed table and then disconnect, leaving every other client unable
//! to complete a pairing handshake. Per-connection limits do not count: the
//! client may open a new socket and keep publishing. The entries have to
//! stick after that client is gone.
//!
//! The attempt budget below is how much work one reconnecting client does. It
//! is not a relay constant. It is larger than both shared tables (event-id
//! dedup and per-recipient counters) so enlarging only one of them still
//! leaves the other client blocked.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_tungstenite::{client_async, tungstenite::Message, WebSocketStream};

use buzz_pair_relay::{run_server, Relay};

/// Source address of the client that tries to exhaust shared admission state.
const ATTACKER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// The two sides of a later, unrelated pairing handshake.
const VICTIM_SUBSCRIBER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 1, 1));
const VICTIM_PUBLISHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 2, 1));

/// Distinct signed events one client will admit, reconnecting as needed,
/// before the test gives up and checks the other client. Above both the
/// event-id table and the recipient-key table.
const ONE_CLIENT_ATTEMPT_BUDGET: u32 = 8_192;

type WS = WebSocketStream<TcpStream>;

async fn connect_from(local: IpAddr, server: SocketAddr) -> WS {
    let mut last_err = String::new();
    for _ in 0..30 {
        match try_connect(local, server).await {
            Ok(ws) => return ws,
            Err(err) => {
                last_err = err;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    panic!("connect from {local} to {server} failed: {last_err}");
}

async fn try_connect(local: IpAddr, server: SocketAddr) -> Result<WS, String> {
    let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
    socket
        .bind(SocketAddr::new(local, 0))
        .map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(Duration::from_secs(2), socket.connect(server))
        .await
        .map_err(|_| "connect timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let url = format!("ws://{server}/");
    let (ws, _) = tokio::time::timeout(Duration::from_secs(2), client_async(url, stream))
        .await
        .map_err(|_| "websocket handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(ws)
}

async fn send(ws: &mut WS, msg: &Value) {
    ws.send(Message::Text(msg.to_string().into()))
        .await
        .expect("send");
}

async fn recv(ws: &mut WS) -> Option<Value> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .ok()??;
        let msg = msg.ok()?;
        match msg {
            Message::Text(text) => return serde_json::from_str(text.as_str()).ok(),
            Message::Close(_) => return None,
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
}

async fn subscribe(ws: &mut WS, recipient: &str) {
    send(ws, &json!(["REQ", "pair", {"#p": [recipient]}])).await;
    let eose = recv(ws).await.expect("subscriber closed before EOSE");
    assert_eq!(eose[0], "EOSE", "expected EOSE, got {eose}");
}

fn recipient_hex(n: u64) -> String {
    let mut bytes = [0x11u8; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn gen_keypair() -> (SecretKey, String) {
    let secp = Secp256k1::new();
    let (secret, public) = secp.generate_keypair(&mut secp256k1::rand::rng());
    let pubkey_hex = public
        .x_only_public_key()
        .0
        .serialize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (secret, pubkey_hex)
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHA[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Signed kind 24134 event. `nonce` changes the ciphertext so each call has a
/// distinct id even when `created_at` is the same second.
fn make_signed_event(sk: &SecretKey, pubkey_hex: &str, recipient: &str, nonce: u64) -> Value {
    let secp = Secp256k1::new();
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;

    let mut blob = vec![0x02u8];
    blob.extend_from_slice(&nonce.to_le_bytes());
    blob.extend_from_slice(&[0xAA; 24]);
    blob.extend_from_slice(&[0xBB; 48]);
    blob.extend_from_slice(&[0xCC; 32]);
    let content = base64_encode(&blob);
    let tags = json!([["p", recipient]]);
    let commitment = json!([0, pubkey_hex, created_at, 24134, tags, content]);
    let commitment_str = serde_json::to_string(&commitment).expect("commitment");
    let hash: [u8; 32] = Sha256::digest(commitment_str.as_bytes()).into();
    let id_hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let keypair = Keypair::from_secret_key(&secp, sk);
    let sig = secp.sign_schnorr_no_aux_rand(&hash, &keypair);
    let sig_hex: String = sig
        .to_byte_array()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    json!({
        "id": id_hex,
        "pubkey": pubkey_hex,
        "kind": 24134,
        "created_at": created_at,
        "content": content,
        "sig": sig_hex,
        "tags": [["p", recipient]]
    })
}

fn accepted_ok(msg: &Value) -> bool {
    msg.get(0).and_then(Value::as_str) == Some("OK")
        && msg.get(2).and_then(Value::as_bool) == Some(true)
}

/// Admit one signed event from `publisher` to a brand-new recipient key.
/// Returns whether the relay accepted it and delivered it to the subscriber.
async fn admit_one(
    server: SocketAddr,
    publisher: &mut WS,
    secret: &SecretKey,
    pubkey: &str,
    nonce: u64,
) -> bool {
    let recipient = recipient_hex(nonce);
    let mut subscriber = connect_from(ATTACKER, server).await;
    subscribe(&mut subscriber, &recipient).await;
    let event = make_signed_event(secret, pubkey, &recipient, nonce);
    let event_id = event["id"].clone();
    send(publisher, &json!(["EVENT", event])).await;
    let Some(ok) = recv(publisher).await else {
        return false;
    };
    if !accepted_ok(&ok) {
        return false;
    }
    let forwarded = recv(&mut subscriber)
        .await
        .expect("subscriber closed after the relay accepted the event");
    assert_eq!(
        forwarded.get(0).and_then(Value::as_str),
        Some("EVENT"),
        "accepted event was not delivered: {forwarded}"
    );
    assert_eq!(
        forwarded.get(2).and_then(|event| event.get("id")),
        Some(&event_id),
        "delivered a different event than the one just accepted"
    );
    true
}

#[tokio::test]
async fn one_client_cannot_block_another_clients_pairing_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let server = listener.local_addr().expect("local addr");
    tokio::spawn(run_server(listener, Arc::new(Relay::new())));

    let (secret, pubkey) = gen_keypair();
    let mut admitted: u32 = 0;
    let mut fresh_refusals: u32 = 0;
    let mut nonce: u64 = 1;

    while admitted < ONE_CLIENT_ATTEMPT_BUDGET && fresh_refusals < 2 {
        let mut publisher = connect_from(ATTACKER, server).await;
        let mut connection_admitted = false;
        loop {
            if admitted >= ONE_CLIENT_ATTEMPT_BUDGET {
                break;
            }
            let ok = admit_one(server, &mut publisher, &secret, &pubkey, nonce).await;
            nonce += 1;
            if ok {
                admitted += 1;
                connection_admitted = true;
                fresh_refusals = 0;
                continue;
            }
            if !connection_admitted {
                fresh_refusals += 1;
            }
            break;
        }
    }

    // The flooding client is gone. Retention, not an open socket, is what
    // would still block the next handshake.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (victim_secret, victim_pubkey) = gen_keypair();
    let recipient = recipient_hex(nonce);
    let mut victim_sub = connect_from(VICTIM_SUBSCRIBER, server).await;
    subscribe(&mut victim_sub, &recipient).await;
    let mut victim_pub = connect_from(VICTIM_PUBLISHER, server).await;
    let event = make_signed_event(&victim_secret, &victim_pubkey, &recipient, nonce);
    let event_id = event["id"].clone();
    send(&mut victim_pub, &json!(["EVENT", event])).await;
    let ok = recv(&mut victim_pub)
        .await
        .expect("victim publisher closed");
    let delivered = if accepted_ok(&ok) {
        recv(&mut victim_sub).await.is_some_and(|msg| {
            msg.get(0).and_then(Value::as_str) == Some("EVENT")
                && msg.get(2).and_then(|event| event.get("id")) == Some(&event_id)
        })
    } else {
        false
    };

    assert!(
        admitted > 0,
        "the flooding client could not admit a single pairing event, so the shared budget was never exercised"
    );
    assert!(
        accepted_ok(&ok) && delivered,
        "after one client at {ATTACKER} admitted {admitted} pairing events and disconnected \
         (consecutive fresh-connection refusals: {fresh_refusals}), a different pair of clients \
         at {VICTIM_SUBSCRIBER} and {VICTIM_PUBLISHER} must still complete a handshake. \
         publisher response: {ok}"
    );
}
