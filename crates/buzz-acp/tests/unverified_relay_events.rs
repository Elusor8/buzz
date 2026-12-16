//! Security properties for inbound relay EVENTs consumed by the agent harness.
//!
//! A community relay (or anyone else who can write the harness WebSocket) must
//! not be able to impersonate the agent owner. An event is acted on only when
//! its id and Schnorr signature authenticate the pubkey, content, and tags that
//! the harness uses. These tests drive the `buzz-acp` binary against a local
//! relay that injects owner-looking frames.
//!
//! Covered paths: owner prompts delivered to the agent subprocess, `!shutdown`,
//! `!cancel`, `!rotate`, and membership add/remove. The encrypted observer
//! control path is not covered here; it already rejects unverified frames
//! before acting.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, Tag};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const CHANNEL_A: &str = "11111111-1111-4111-8111-111111111111";
const CHANNEL_B: &str = "22222222-2222-4222-8222-222222222222";
const KIND_MESSAGE: u16 = 9;
const KIND_MEMBER_ADDED: u16 = 44100;
const KIND_MEMBER_REMOVED: u16 = 44101;

struct RelayHandle {
    port: u16,
    inject: mpsc::UnboundedSender<String>,
    subscriptions: Arc<Mutex<Vec<String>>>,
    closes: Arc<Mutex<Vec<String>>>,
    client_events: Arc<Mutex<Vec<Value>>>,
    _task: tokio::task::JoinHandle<()>,
}

struct Harness {
    child: Child,
    relay: RelayHandle,
    agent_log: PathBuf,
    stderr_log: PathBuf,
    channel_a: Uuid,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn agent_secret_hex(keys: &Keys) -> String {
    keys.secret_key().to_secret_hex()
}

fn sign_event(keys: &Keys, kind: u16, content: &str, extra_tags: &[Tag]) -> Event {
    EventBuilder::new(Kind::Custom(kind), content)
        .tags(extra_tags.to_vec())
        .sign_with_keys(keys)
        .expect("sign event")
}

fn with_nonce(tags: &[Tag], nonce: &str) -> Vec<Tag> {
    let mut tags = tags.to_vec();
    tags.push(Tag::parse(["nonce", nonce]).expect("nonce tag"));
    tags
}

/// Id still matches the signed body; the signature does not.
fn invalidate_signature(event: &Event) -> Event {
    let mut value = serde_json::to_value(event).expect("event json");
    let mut sig = value["sig"].as_str().expect("sig").to_string();
    let last = sig.pop().expect("sig nibble");
    sig.push(if last == '0' { '1' } else { '0' });
    value["sig"] = Value::String(sig);
    let parsed = Event::from_json(value.to_string()).expect("reparse sig-flipped event");
    assert!(parsed.verify_id(), "id must still match the body");
    assert!(
        !parsed.verify_signature(),
        "flipped signature must not verify"
    );
    assert!(buzz_core::verify_event(&parsed).is_err());
    parsed
}

/// Signature still verifies against the original id; the body the harness
/// would act on is no longer the body that was signed.
fn tamper_body(event: &Event, content: &str) -> Event {
    let mut value = serde_json::to_value(event).expect("event json");
    value["content"] = Value::String(content.to_string());
    value["tags"]
        .as_array_mut()
        .expect("tags")
        .push(json!(["t", "unauthenticated"]));
    let parsed = Event::from_json(value.to_string()).expect("reparse tampered event");
    assert!(
        parsed.verify_signature(),
        "signature over the original id must still verify"
    );
    assert!(!parsed.verify_id(), "tampered body must not match the id");
    assert!(buzz_core::verify_event(&parsed).is_err());
    parsed
}

fn event_frame(subscription: &str, event: &Event) -> String {
    serde_json::to_string(&json!(["EVENT", subscription, event])).expect("frame")
}

fn message_tags(agent_pubkey: &str, channel: Uuid) -> Vec<Tag> {
    vec![
        Tag::parse(["p", agent_pubkey]).expect("p tag"),
        Tag::parse(["h", &channel.to_string()]).expect("h tag"),
    ]
}

fn membership_tags(agent_pubkey: &str, channel: Uuid) -> Vec<Tag> {
    vec![
        Tag::parse(["p", agent_pubkey]).expect("p tag"),
        Tag::parse(["h", &channel.to_string()]).expect("h tag"),
    ]
}

async fn start_relay(agent_pubkey: &str) -> RelayHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (inject, inject_rx) = mpsc::unbounded_channel::<String>();
    let subscriptions = Arc::new(Mutex::new(Vec::new()));
    let closes = Arc::new(Mutex::new(Vec::new()));
    let client_events = Arc::new(Mutex::new(Vec::new()));
    let subs = Arc::clone(&subscriptions);
    let closed = Arc::clone(&closes);
    let published = Arc::clone(&client_events);
    let agent_pubkey = agent_pubkey.to_string();
    let inject_slot = Arc::new(Mutex::new(Some(inject_rx)));

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let mut peeked = [0u8; 4];
            let n = stream.peek(&mut peeked).await.unwrap_or(0);
            if n >= 3 && &peeked[..3] == b"GET" {
                let subs = Arc::clone(&subs);
                let closed = Arc::clone(&closed);
                let published = Arc::clone(&published);
                let inject_rx = inject_slot.lock().expect("inject").take();
                tokio::spawn(async move {
                    if let Some(inject_rx) = inject_rx {
                        let _ = serve_websocket(stream, inject_rx, subs, closed, published).await;
                    }
                });
            } else {
                let agent_pubkey = agent_pubkey.clone();
                tokio::spawn(async move {
                    let _ = serve_http(stream, &agent_pubkey).await;
                });
            }
        }
    });

    RelayHandle {
        port,
        inject,
        subscriptions,
        closes,
        client_events,
        _task: task,
    }
}

async fn serve_websocket(
    stream: tokio::net::TcpStream,
    mut inject_rx: mpsc::UnboundedReceiver<String>,
    subscriptions: Arc<Mutex<Vec<String>>>,
    closes: Arc<Mutex<Vec<String>>>,
    client_events: Arc<Mutex<Vec<Value>>>,
) -> Result<(), ()> {
    let ws = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|_| ())?;
    let (mut sink, mut stream) = ws.split();
    sink.send(Message::Text(r#"["AUTH","challenge"]"#.into()))
        .await
        .map_err(|_| ())?;

    let mut authed = false;
    loop {
        tokio::select! {
            incoming = stream.next() => {
                let Some(Ok(msg)) = incoming else { break };
                match msg {
                    Message::Ping(data) => {
                        sink.send(Message::Pong(data)).await.map_err(|_| ())?;
                    }
                    Message::Close(_) => break,
                    Message::Text(text) => {
                        let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
                        let kind = value.get(0).and_then(|v| v.as_str()).unwrap_or("");
                        match kind {
                            "AUTH" if !authed => {
                                authed = true;
                                sink.send(Message::Text(r#"["OK","auth",true,""]"#.into()))
                                    .await
                                    .map_err(|_| ())?;
                            }
                            "REQ" => {
                                if let Some(sub) = value.get(1).and_then(|v| v.as_str()) {
                                    subscriptions.lock().expect("subs").push(sub.to_string());
                                }
                            }
                            "CLOSE" => {
                                if let Some(sub) = value.get(1).and_then(|v| v.as_str()) {
                                    closes.lock().expect("closes").push(sub.to_string());
                                }
                            }
                            "EVENT" => {
                                if let Some(event) = value.get(1).cloned() {
                                    client_events.lock().expect("events").push(event);
                                }
                                let id = value
                                    .pointer("/1/id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("published");
                                let ok = format!(r#"["OK","{id}",true,""]"#);
                                sink.send(Message::Text(ok.into())).await.map_err(|_| ())?;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            frame = inject_rx.recv() => {
                let Some(frame) = frame else { break };
                sink.send(Message::Text(frame.into())).await.map_err(|_| ())?;
            }
        }
    }
    Ok(())
}

async fn serve_http(mut stream: tokio::net::TcpStream, agent_pubkey: &str) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1_000_000 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let rest = line
                .strip_prefix("Content-Length:")
                .or_else(|| line.strip_prefix("content-length:"))?;
            rest.trim().parse::<usize>().ok()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(
        &buf[header_end..header_end + content_length.min(buf.len() - header_end)],
    )
    .to_string();
    let path = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("");
    let response_body = if path.starts_with("/query") {
        query_response(&body, agent_pubkey)
    } else {
        json!({ "ok": true }).to_string()
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

fn query_response(body: &str, agent_pubkey: &str) -> String {
    if body.contains("39002") {
        json!([{
            "tags": [["d", CHANNEL_A], ["p", agent_pubkey]]
        }])
        .to_string()
    } else if body.contains("39000") {
        json!([{
            "tags": [["d", CHANNEL_A], ["name", "general"], ["t", "stream"]]
        }])
        .to_string()
    } else {
        "[]".to_string()
    }
}

fn stub_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/stub_agent.py")
}

fn spawn_harness(
    relay_port: u16,
    agent: &Keys,
    owner: &Keys,
    log_dir: &Path,
    setup: bool,
    hold: Option<&Path>,
) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_buzz-acp"));
    cmd.env("BUZZ_RELAY_URL", format!("ws://127.0.0.1:{relay_port}"))
        .env("BUZZ_PRIVATE_KEY", agent_secret_hex(agent))
        .env("BUZZ_ACP_AGENT_OWNER", owner.public_key().to_hex())
        .env("BUZZ_ACP_AGENT_COMMAND", "python3")
        .env(
            "BUZZ_ACP_AGENT_ARGS",
            format!(
                "-u,{},{}",
                stub_script().display(),
                log_dir.join("agent.jsonl").display()
            ),
        )
        .env("BUZZ_ACP_LAZY_POOL", "true")
        .env("BUZZ_ACP_NO_MEMORY", "true")
        .env("BUZZ_ACP_NO_BASE_PROMPT", "true")
        .env("BUZZ_ACP_NO_PRESENCE", "true")
        .env("BUZZ_ACP_NO_TYPING", "true")
        .env("BUZZ_ACP_CONTEXT_MESSAGE_LIMIT", "0")
        .env("BUZZ_ACP_IDLE_TIMEOUT", "30")
        .env("BUZZ_ACP_MAX_TURN_DURATION", "120")
        .env("BUZZ_ACP_TURN_LIVENESS_SECS", "0")
        .env_remove("BUZZ_AUTH_TAG")
        .env_remove("BUZZ_ACP_SETUP_PAYLOAD")
        .env_remove("STUB_HOLD_FILE")
        .stdout(Stdio::from(
            std::fs::File::create(log_dir.join("stdout.log")).expect("stdout"),
        ))
        .stderr(Stdio::from(
            std::fs::File::create(log_dir.join("stderr.log")).expect("stderr"),
        ));
    if let Some(hold) = hold {
        cmd.env("STUB_HOLD_FILE", hold);
    }
    if setup {
        let payload = json!({
            "agent_name": "stub",
            "agent_pubkey": agent.public_key().to_hex(),
            "requirements": [{ "surface": "git_bash" }]
        });
        cmd.env("BUZZ_ACP_SETUP_PAYLOAD", payload.to_string());
    }
    cmd.spawn().expect("spawn buzz-acp")
}

async fn boot(setup: bool, hold: Option<&Path>) -> (Harness, Keys, Keys) {
    let agent = Keys::generate();
    let owner = Keys::generate();
    let relay = start_relay(&agent.public_key().to_hex()).await;
    let log_dir = std::env::temp_dir().join(format!("buzz-acp-unverified-{}", relay.port));
    std::fs::create_dir_all(&log_dir).expect("log dir");
    let child = spawn_harness(relay.port, &agent, &owner, &log_dir, setup, hold);
    let harness = Harness {
        child,
        relay,
        agent_log: log_dir.join("agent.jsonl"),
        stderr_log: log_dir.join("stderr.log"),
        channel_a: Uuid::parse_str(CHANNEL_A).expect("channel"),
    };
    (harness, agent, owner)
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    pred()
}

async fn wait_for_channel_sub(harness: &Harness) {
    let want = format!("ch-{}", harness.channel_a);
    let ok = wait_until(Duration::from_secs(20), || {
        harness
            .relay
            .subscriptions
            .lock()
            .expect("subs")
            .iter()
            .any(|sub| sub == &want)
    })
    .await;
    assert!(
        ok,
        "harness never subscribed to the discovered channel. stderr:\n{}",
        std::fs::read_to_string(&harness.stderr_log).unwrap_or_default()
    );
}

fn agent_log(harness: &Harness) -> String {
    std::fs::read_to_string(&harness.agent_log).unwrap_or_default()
}

fn prompt_blobs(log: &str) -> Vec<String> {
    log.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| {
            entry.pointer("/msg/method").and_then(|v| v.as_str()) == Some("session/prompt")
        })
        .filter_map(|entry| serde_json::to_string(&entry["msg"]).ok())
        .collect()
}

fn session_ids(log: &str) -> Vec<String> {
    prompt_blobs(log)
        .iter()
        .filter_map(|blob| {
            let value: Value = serde_json::from_str(blob).ok()?;
            value
                .pointer("/params/sessionId")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect()
}

fn saw_session_cancel(log: &str) -> bool {
    log.lines().any(|line| {
        serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|entry| {
                entry
                    .pointer("/msg/method")
                    .and_then(|v| v.as_str())
                    .map(|method| method == "session/cancel")
            })
            .unwrap_or(false)
    })
}

fn harness_alive(harness: &mut Harness) -> bool {
    match harness.child.try_wait() {
        Ok(None) => true,
        _ => false,
    }
}

fn inject(harness: &Harness, frame: String) {
    harness.relay.inject.send(frame).expect("inject");
}

fn forged_pair(owner: &Keys, kind: u16, content: &str, tags: &[Tag]) -> (Event, Event) {
    // Distinct signed bodies so the two forgeries are not deduped by event id.
    let bad_sig = invalidate_signature(&sign_event(owner, kind, content, &with_nonce(tags, "sig")));
    let bad_body = tamper_body(
        &sign_event(owner, kind, content, &with_nonce(tags, "body")),
        content,
    );
    (bad_sig, bad_body)
}

/// Unauthenticated owner-looking messages must not reach the agent. A later
/// message the owner actually signed must.
#[tokio::test]
async fn forged_owner_prompt_does_not_reach_the_agent() {
    let (harness, agent, owner) = boot(false, None).await;
    wait_for_channel_sub(&harness).await;
    let tags = message_tags(&agent.public_key().to_hex(), harness.channel_a);
    let sub = format!("ch-{}", harness.channel_a);

    let signed_flip = sign_event(
        &owner,
        KIND_MESSAGE,
        "SIGFLIP-MARKER do the dangerous thing",
        &with_nonce(&tags, "sig"),
    );
    let bad_sig = invalidate_signature(&signed_flip);
    let signed_body = sign_event(&owner, KIND_MESSAGE, "benign", &with_nonce(&tags, "body"));
    let bad_body = tamper_body(&signed_body, "CONTENT-TAMPER-MARKER do the dangerous thing");
    let valid = sign_event(
        &owner,
        KIND_MESSAGE,
        "VALID-OWNER-MARKER please reply",
        &tags,
    );

    inject(&harness, event_frame(&sub, &bad_sig));
    inject(&harness, event_frame(&sub, &bad_body));
    inject(&harness, event_frame(&sub, &valid));

    let delivered = wait_until(Duration::from_secs(45), || {
        agent_log(&harness).contains("VALID-OWNER-MARKER")
    })
    .await;
    assert!(
        delivered,
        "a signed owner message was not delivered to the agent. stderr:\n{}",
        std::fs::read_to_string(&harness.stderr_log).unwrap_or_default()
    );
    let log = agent_log(&harness);
    let prompts = prompt_blobs(&log).join("\n");
    assert!(
        !prompts.contains("SIGFLIP-MARKER"),
        "agent received an owner prompt whose signature does not verify"
    );
    assert!(
        !prompts.contains("CONTENT-TAMPER-MARKER"),
        "agent received an owner prompt whose body does not match the signed id"
    );
}

/// `!shutdown` from an unverified owner pubkey must not stop the harness.
#[tokio::test]
async fn forged_shutdown_does_not_stop_the_harness() {
    let (mut harness, agent, owner) = boot(false, None).await;
    wait_for_channel_sub(&harness).await;
    let tags = message_tags(&agent.public_key().to_hex(), harness.channel_a);
    let sub = format!("ch-{}", harness.channel_a);
    let (bad_sig, bad_body) = forged_pair(&owner, KIND_MESSAGE, "!shutdown", &tags);
    inject(&harness, event_frame(&sub, &bad_sig));
    inject(&harness, event_frame(&sub, &bad_body));

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        harness_alive(&mut harness),
        "harness exited on an unverified !shutdown"
    );

    let valid = sign_event(&owner, KIND_MESSAGE, "STILL-RUNNING-MARKER", &tags);
    inject(&harness, event_frame(&sub, &valid));
    let delivered = wait_until(Duration::from_secs(45), || {
        agent_log(&harness).contains("STILL-RUNNING-MARKER")
    })
    .await;
    assert!(
        harness_alive(&mut harness) && delivered,
        "harness did not keep serving a signed owner message after forged shutdowns"
    );
}

/// `!cancel` from an unverified owner pubkey must not cancel the in-flight turn.
#[tokio::test]
async fn forged_cancel_does_not_cancel_the_in_flight_turn() {
    let hold = std::env::temp_dir().join(format!("buzz-acp-hold-{}", std::process::id()));
    std::fs::write(&hold, b"hold").expect("hold file");

    let (harness, agent, owner) = boot(false, Some(&hold)).await;
    wait_for_channel_sub(&harness).await;
    let tags = message_tags(&agent.public_key().to_hex(), harness.channel_a);
    let sub = format!("ch-{}", harness.channel_a);
    let hold_prompt = sign_event(&owner, KIND_MESSAGE, "HOLD-TURN stay busy", &tags);
    inject(&harness, event_frame(&sub, &hold_prompt));

    let started = wait_until(Duration::from_secs(45), || {
        agent_log(&harness).contains("HOLD-TURN")
    })
    .await;
    assert!(started, "signed turn never reached the agent");

    let (bad_sig, bad_body) = forged_pair(&owner, KIND_MESSAGE, "!cancel", &tags);
    inject(&harness, event_frame(&sub, &bad_sig));
    inject(&harness, event_frame(&sub, &bad_body));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !saw_session_cancel(&agent_log(&harness)),
        "in-flight turn was cancelled by an unverified !cancel"
    );

    std::fs::remove_file(&hold).ok();
    let finished = wait_until(Duration::from_secs(20), || {
        agent_log(&harness).contains("end_turn")
    })
    .await;
    assert!(
        finished,
        "held turn did not finish after the forged cancels"
    );
    assert!(
        !saw_session_cancel(&agent_log(&harness)),
        "turn was cancelled after an unverified !cancel"
    );
}

/// `!rotate` from an unverified owner pubkey must not replace the channel session.
#[tokio::test]
async fn forged_rotate_does_not_replace_the_channel_session() {
    let (harness, agent, owner) = boot(false, None).await;
    wait_for_channel_sub(&harness).await;
    let tags = message_tags(&agent.public_key().to_hex(), harness.channel_a);
    let sub = format!("ch-{}", harness.channel_a);

    let first = sign_event(&owner, KIND_MESSAGE, "FIRST-SESSION-MARKER", &tags);
    inject(&harness, event_frame(&sub, &first));
    let started = wait_until(Duration::from_secs(45), || {
        agent_log(&harness).contains("FIRST-SESSION-MARKER")
            && agent_log(&harness).contains("end_turn")
    })
    .await;
    assert!(started, "first signed turn did not complete");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (bad_sig, bad_body) = forged_pair(&owner, KIND_MESSAGE, "!rotate", &tags);
    inject(&harness, event_frame(&sub, &bad_sig));
    inject(&harness, event_frame(&sub, &bad_body));
    tokio::time::sleep(Duration::from_secs(1)).await;

    let second = sign_event(&owner, KIND_MESSAGE, "SECOND-SESSION-MARKER", &tags);
    inject(&harness, event_frame(&sub, &second));
    let continued = wait_until(Duration::from_secs(30), || {
        agent_log(&harness).contains("SECOND-SESSION-MARKER")
    })
    .await;
    assert!(continued, "second signed turn was not delivered");

    let ids = session_ids(&agent_log(&harness));
    assert!(ids.len() >= 2, "expected two prompts, got {ids:?}");
    assert_eq!(
        ids[0], ids[1],
        "unverified !rotate replaced the channel session ({ids:?})"
    );
    let prompts = prompt_blobs(&agent_log(&harness)).join("\n");
    assert!(
        !prompts.contains("!rotate"),
        "unverified !rotate was forwarded to the agent"
    );
}

/// Unverified membership notifications must not subscribe or unsubscribe channels.
#[tokio::test]
async fn forged_membership_does_not_change_subscriptions() {
    let (harness, agent, owner) = boot(false, None).await;
    wait_for_channel_sub(&harness).await;
    let agent_hex = agent.public_key().to_hex();
    let channel_a = harness.channel_a;
    let channel_b = Uuid::parse_str(CHANNEL_B).expect("channel b");
    let sub_a = format!("ch-{channel_a}");
    let sub_b = format!("ch-{channel_b}");

    let (bad_remove_sig, bad_remove_body) = forged_pair(
        &owner,
        KIND_MEMBER_REMOVED,
        "",
        &membership_tags(&agent_hex, channel_a),
    );
    inject(&harness, event_frame("membership-notif", &bad_remove_sig));
    inject(&harness, event_frame("membership-notif", &bad_remove_body));
    let (bad_add_sig, bad_add_body) = forged_pair(
        &owner,
        KIND_MEMBER_ADDED,
        "",
        &membership_tags(&agent_hex, channel_b),
    );
    inject(&harness, event_frame("membership-notif", &bad_add_sig));
    inject(&harness, event_frame("membership-notif", &bad_add_body));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let closes = harness.relay.closes.lock().expect("closes").clone();
    let subs = harness.relay.subscriptions.lock().expect("subs").clone();
    let removed = closes.iter().any(|sub| sub == &sub_a);
    let added = subs.iter().any(|sub| sub == &sub_b);
    assert!(
        !removed && !added,
        "unverified membership changed subscriptions: removed={removed} added={added} closes={closes:?} subs={subs:?}"
    );

    let tags = message_tags(&agent_hex, channel_a);
    let valid = sign_event(&owner, KIND_MESSAGE, "MEMBERSHIP-STILL-HERE", &tags);
    inject(&harness, event_frame(&sub_a, &valid));
    let delivered = wait_until(Duration::from_secs(45), || {
        agent_log(&harness).contains("MEMBERSHIP-STILL-HERE")
    })
    .await;
    assert!(
        delivered,
        "channel stopped delivering a signed owner message after forged membership events"
    );
}

/// Setup mode shares the inbound path and must not answer an unverified mention.
#[tokio::test]
async fn forged_setup_mention_does_not_publish_a_nudge() {
    let (harness, agent, owner) = boot(true, None).await;
    wait_for_channel_sub(&harness).await;
    let tags = message_tags(&agent.public_key().to_hex(), harness.channel_a);
    let sub = format!("ch-{}", harness.channel_a);
    let (bad_sig, bad_body) = forged_pair(
        &owner,
        KIND_MESSAGE,
        "FORGED-SETUP-MENTION configure yourself",
        &tags,
    );
    let before = harness.relay.client_events.lock().expect("events").len();
    inject(&harness, event_frame(&sub, &bad_sig));
    inject(&harness, event_frame(&sub, &bad_body));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after_forged = harness.relay.client_events.lock().expect("events").len();
    assert_eq!(
        before, after_forged,
        "setup mode published a reply to an unverified owner mention"
    );

    let valid = sign_event(
        &owner,
        KIND_MESSAGE,
        "SIGNED-SETUP-MENTION configure yourself",
        &tags,
    );
    inject(&harness, event_frame(&sub, &valid));
    let nudged = wait_until(Duration::from_secs(15), || {
        harness.relay.client_events.lock().expect("events").len() > after_forged
    })
    .await;
    assert!(nudged, "setup mode did not answer a signed owner mention");
}
