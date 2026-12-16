//! A single remote address must not be able to occupy the pairing relay's
//! connection pool.
//!
//! The relay accepts unauthenticated websocket upgrades and counts them
//! against one process-wide limit. These tests open idle upgraded sockets
//! from one loopback address, including many handshakes in flight together,
//! and require that a second address can still complete a pairing
//! subscription. They fail while one address can exhaust the shared pool.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpSocket};
use tokio_tungstenite::{client_async, tungstenite::Message, WebSocketStream};

use buzz_pair_relay::{run_server, Relay};

/// 64 lowercase hex chars — a structurally valid NIP-AB `#p` filter value.
const P_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Backstop so a missing per-address limit cannot make the test open sockets
/// without end. A shared pool one client can fill is below this, and so is a
/// per-address cap that leaves room for someone else.
const SINGLE_ADDRESS_CEILING: usize = 256;

const ATTACKER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const VICTIM: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

type WS = WebSocketStream<tokio::net::TcpStream>;

async fn start_relay() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = Arc::new(Relay::new());
    tokio::spawn(run_server(listener, relay));
    addr
}

/// Upgrade a websocket sourced from `local_ip`. No event is signed and no
/// credential is sent — only the handshake the pairing relay accepts today.
async fn connect_from(server: SocketAddr, local_ip: Ipv4Addr) -> Result<WS, String> {
    let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
    socket
        .bind(SocketAddr::new(IpAddr::V4(local_ip), 0))
        .map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(Duration::from_secs(2), socket.connect(server))
        .await
        .map_err(|_| "tcp connect timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let url = format!("ws://{server}/");
    let (ws, _response) = tokio::time::timeout(Duration::from_secs(2), client_async(&url, stream))
        .await
        .map_err(|_| "websocket handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let local = ws.get_ref().local_addr().map_err(|e| e.to_string())?;
    if local.ip() != IpAddr::V4(local_ip) {
        return Err(format!("socket source {local} is not {local_ip}"));
    }
    Ok(ws)
}

async fn connect_from_ready(server: SocketAddr, local_ip: Ipv4Addr) -> Result<WS, String> {
    let started = Instant::now();
    loop {
        match connect_from(server, local_ip).await {
            Ok(ws) => return Ok(ws),
            Err(err) if started.elapsed() < Duration::from_secs(2) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = err;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn pairing_subscription_accepted(ws: &mut WS) -> Result<(), String> {
    let req = json!(["REQ", "pair", {"#p": [P_HEX]}]);
    ws.send(Message::Text(req.to_string().into()))
        .await
        .map_err(|e| e.to_string())?;
    let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .map_err(|_| "timed out waiting for pairing subscription reply".to_string())?
        .ok_or_else(|| "connection closed before pairing subscription reply".to_string())?
        .map_err(|e| e.to_string())?;
    let Message::Text(text) = msg else {
        return Err("pairing subscription reply was not a text frame".to_string());
    };
    let value: Value = serde_json::from_str(text.as_str()).map_err(|e| e.to_string())?;
    let accepted = value.get(0).and_then(|v| v.as_str()) == Some("EOSE");
    if !accepted {
        return Err(format!("pairing subscription was not accepted: {value}"));
    }
    Ok(())
}

#[tokio::test]
async fn one_address_cannot_exhaust_pairing_connections() {
    let server = start_relay().await;

    let mut held: Vec<WS> = Vec::new();
    held.push(
        connect_from_ready(server, ATTACKER)
            .await
            .expect("unauthenticated pairing handshake from one address should be accepted"),
    );

    let mut saw_refusal = false;
    while held.len() < SINGLE_ADDRESS_CEILING {
        // Handshakes in flight together. A fix that recounts this address and
        // only then reserves a slot must not let the parallel handshakes
        // occupy the pool between the check and the reservation.
        let batch = (SINGLE_ADDRESS_CEILING - held.len()).min(32);
        let mut tasks = Vec::with_capacity(batch);
        for _ in 0..batch {
            tasks.push(tokio::spawn(connect_from(server, ATTACKER)));
        }
        let mut accepted = 0usize;
        for task in tasks {
            match task.await.expect("handshake task panicked") {
                Ok(ws) => {
                    held.push(ws);
                    accepted += 1;
                }
                Err(_) => saw_refusal = true,
            }
        }
        if accepted == 0 {
            break;
        }
    }

    assert!(
        saw_refusal && held.len() < SINGLE_ADDRESS_CEILING,
        "one unauthenticated address kept {} idle upgraded pairing connections open and the relay was still accepting it",
        held.len()
    );

    // No frames were sent on these sockets. The most recent one must still
    // be open so the other address is contending with a held pool, not with
    // connections the client already dropped.
    let probe = held.last_mut().expect("at least one attacker connection");
    match tokio::time::timeout(Duration::from_millis(200), probe.next()).await {
        Err(_) => {}
        Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
            panic!("idle attacker connection closed before a second address attempted to pair");
        }
        Ok(Some(Ok(_))) => {}
    }

    let mut victim = connect_from(server, VICTIM).await.unwrap_or_else(|err| {
        panic!(
            "a different address was refused a pairing handshake ({err}) while {} idle unauthenticated connections from one address were still open",
            held.len()
        )
    });
    pairing_subscription_accepted(&mut victim)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "a different address could not subscribe for pairing ({err}) while one address held {} idle connections",
                held.len()
            )
        });
}
