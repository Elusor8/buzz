//! Ephemeral sidecar relay for NIP-AB device pairing handshakes.
//!
//! Accepts WebSocket connections, matches incoming kind:24134 events against
//! live `#p`-filtered subscriptions, and forwards matches to the subscriber.
//! No persistence. No auth. No history.
//!
//! # Deployment
//!
//! This binary binds **loopback only** and MUST run behind a reverse proxy
//! (nginx, caddy, etc.) that:
//! - Routes only `/pair` to this sidecar
//! - Enforces HTTP read timeouts (mitigates slowloris at the TCP layer)
//! - Terminates TLS
//!
//! The relay does not enforce path restrictions or pre-upgrade connection
//! limits — those are the reverse proxy's responsibility.
//!
//! # Security Model
//!
//! - **Signature verification** — Schnorr signatures are verified against the
//!   NIP-01 event ID hash. Events with invalid signatures are rejected.
//! - **No persistence** — events exist only in-flight between matched pub/sub.
//! - **Bounded resources** — 128 max WS connections, 4 KiB max frame, 120s TTL.
//! - **Session cap** — at most 6 accepted EVENTs per connection.
//! - **Freshness** — `created_at` must be within ±120 s of relay wall-clock.
//! - **Deduplication** — duplicate event IDs are rejected; dedup entries expire after 300 s.
//! - **Per-source budgets** — each client address (IPv6 by /64) owns a bounded
//!   share of the dedup and delivery tables; full tables displace entries
//!   rather than refusing every client.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    HeaderValue, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use secp256k1::schnorr::Signature as SchnorrSig;
use secp256k1::XOnlyPublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::CancellationToken;

/// Hard per-connection lifetime. `pub(crate)` for test access.
pub(crate) const CONN_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_CONNS: u32 = 128;
const CHANNEL_CAP: usize = 4;
const KIND_PAIR: u64 = 24134;
/// Max WebSocket frame/message size. NIP-AB handshake payloads are small
/// (ephemeral pubkeys + encrypted session data), well under 4 KiB.
const MAX_FRAME: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const RATE_MSG_MAX: u32 = 20;
const RATE_EVENT_MAX: u32 = 10;
const SUB_ID_MAX: usize = 64;

/// Hard session cap: at most this many attempted EVENTs (post-sig-check) per connection.
const MAX_EVENTS_PER_CONN: u32 = 6;

/// Per-#p delivery budget: enough for one full pairing from each direction.
const MAX_DELIVERED_PER_P: u32 = 12;

/// Dedup vec size. When full after TTL eviction, an entry from the source
/// holding the most entries is displaced; new events are never refused.
const DEDUP_CAP: usize = 1024;

/// Delivered map size. When full after TTL eviction, an entry (without a live
/// subscriber) from the source holding the most entries is displaced.
const DELIVERED_MAP_CAP: usize = 4096;

/// Per-source share of `seen_ids` and `delivered`. A source at its share
/// displaces its own oldest entry, so reconnecting from one address can
/// neither fill a table nor push out entries another source created.
const PER_SOURCE_CAP: usize = 128;

/// TTL for entries in `seen_ids` and `delivered`. Entries older than this are
/// evicted on the next access, keeping both structures bounded over time.
const ENTRY_TTL: Duration = Duration::from_secs(300);

/// Freshness window in seconds (±).
const FRESHNESS_SECS: i64 = 120;

enum OutMsg {
    Text(String),
    Pong(Vec<u8>),
    Close,
}

struct Sub {
    conn_id: u64,
    sub_id: String,
    p_value: [u8; 32],
    writer_tx: mpsc::Sender<OutMsg>,
}

struct SeenId {
    id: [u8; 32],
    at: tokio::time::Instant,
    source: IpAddr,
}

struct Delivered {
    count: u32,
    at: tokio::time::Instant,
    source: IpAddr,
}

/// Budget key for a client address: IPv4 as-is, IPv6 by /64 (one host
/// typically controls a whole /64).
fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Choose which entry to displace before `source` adds one: its own oldest
/// entry once it holds `PER_SOURCE_CAP`, otherwise (only when the table is
/// full) the oldest entry of the source holding the most. `None` means insert
/// without displacing.
fn pick_eviction<K: Copy>(
    candidates: &[(K, IpAddr, tokio::time::Instant)],
    source: IpAddr,
    table_full: bool,
) -> Option<K> {
    let mut per_source: HashMap<IpAddr, usize> = HashMap::new();
    for (_, s, _) in candidates {
        *per_source.entry(*s).or_default() += 1;
    }
    let target = if per_source.get(&source).copied().unwrap_or(0) >= PER_SOURCE_CAP {
        source
    } else if table_full {
        per_source
            .iter()
            .max_by_key(|(_, n)| **n)
            .map(|(s, _)| *s)?
    } else {
        return None;
    };
    candidates
        .iter()
        .filter(|(_, s, _)| *s == target)
        .min_by_key(|(_, _, at)| *at)
        .map(|(k, _, _)| *k)
}

pub struct Relay {
    subs: Mutex<Vec<Sub>>,
    conn_count: AtomicU32,
    next_conn_id: AtomicU64,
    /// Global dedup vec — entries expire after ENTRY_TTL; bounded by DEDUP_CAP
    /// and PER_SOURCE_CAP via displacement.
    seen_ids: Mutex<Vec<SeenId>>,
    /// Per-#p delivery counter — entries expire after ENTRY_TTL; bounded by
    /// DELIVERED_MAP_CAP and PER_SOURCE_CAP via displacement (plus at most one
    /// entry per live subscriber, which are never displaced).
    delivered: Mutex<HashMap<[u8; 32], Delivered>>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    pub fn new() -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
            conn_count: AtomicU32::new(0),
            next_conn_id: AtomicU64::new(0),
            seen_ids: Mutex::new(Vec::new()),
            delivered: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically check-and-reserve an event ID on behalf of `source`. Evicts
    /// expired entries first. Returns `true` if duplicate (already seen from
    /// any source), `false` if new (reserved — caller MUST call
    /// `unreserve_id` if delivery fails). Never refuses a new ID for capacity:
    /// it displaces per `pick_eviction` instead.
    fn reserve_id(&self, id: &[u8; 32], source: IpAddr) -> bool {
        let mut vec = self.seen_ids.lock();
        vec.retain(|e| e.at.elapsed() < ENTRY_TTL);
        if vec.iter().any(|e| &e.id == id) {
            return true; // duplicate
        }
        let candidates: Vec<(usize, IpAddr, tokio::time::Instant)> = vec
            .iter()
            .enumerate()
            .map(|(i, e)| (i, e.source, e.at))
            .collect();
        if let Some(pos) = pick_eviction(&candidates, source, vec.len() >= DEDUP_CAP) {
            vec.swap_remove(pos);
        }
        vec.push(SeenId {
            id: *id,
            at: tokio::time::Instant::now(),
            source,
        });
        false
    }

    /// Remove a previously reserved ID (called when delivery fails).
    fn unreserve_id(&self, id: &[u8; 32]) {
        let mut vec = self.seen_ids.lock();
        if let Some(pos) = vec.iter().position(|e| &e.id == id) {
            vec.swap_remove(pos);
        }
    }

    /// Atomically check for exactly one subscriber and deliver.
    /// Returns `Ok(true)` if delivered, `Ok(false)` if `try_send` failed,
    /// `Err(reason)` if wrong subscriber count or budget exceeded.
    fn deliver_single(
        &self,
        p_value: &[u8; 32],
        event: &Value,
        source: IpAddr,
    ) -> Result<bool, &'static str> {
        // Acquire subs lock once for the entire operation.
        let subs = self.subs.lock();

        let matching: Vec<&Sub> = subs.iter().filter(|s| &s.p_value == p_value).collect();

        match matching.len() {
            0 => return Err("no live subscriber"),
            1 => {} // exactly one — proceed
            _ => return Err("ambiguous recipient"),
        }

        let sub = matching[0];

        // Hold delivered lock for the entire check+increment (atomic budget).
        let mut delivered = self.delivered.lock();

        // Evict entries older than ENTRY_TTL before checking capacity.
        delivered.retain(|_, e| e.at.elapsed() < ENTRY_TTL);

        let count = delivered.get(p_value).map(|e| e.count).unwrap_or(0);
        if count >= MAX_DELIVERED_PER_P {
            return Err("recipient session budget exhausted");
        }

        // Build the EVENT message.
        let msg = Value::Array(vec![
            Value::String("EVENT".into()),
            Value::String(sub.sub_id.clone()),
            event.clone(),
        ]);
        let text = match serde_json::to_string(&msg) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };

        // Attempt delivery.
        if sub.writer_tx.try_send(OutMsg::Text(text)).is_ok() {
            if !delivered.contains_key(p_value) {
                // Counters of live subscriptions are never displaced, so a
                // flood cannot reset an in-progress session's budget.
                let live: HashSet<[u8; 32]> = subs.iter().map(|s| s.p_value).collect();
                let candidates: Vec<([u8; 32], IpAddr, tokio::time::Instant)> = delivered
                    .iter()
                    .filter(|(p, _)| !live.contains(*p))
                    .map(|(p, e)| (*p, e.source, e.at))
                    .collect();
                let full = delivered.len() >= DELIVERED_MAP_CAP;
                if let Some(victim) = pick_eviction(&candidates, source, full) {
                    delivered.remove(&victim);
                }
            }
            // Increment counter atomically (lock already held), refreshing the timestamp.
            let entry = delivered.entry(*p_value).or_insert(Delivered {
                count: 0,
                at: tokio::time::Instant::now(),
                source,
            });
            entry.count += 1;
            entry.at = tokio::time::Instant::now();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remove_sub(&self, conn_id: u64) {
        self.subs.lock().retain(|s| s.conn_id != conn_id);
    }
}

struct ConnGuard {
    relay: Arc<Relay>,
    conn_id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.relay.remove_sub(self.conn_id);
        self.relay.conn_count.fetch_sub(1, Ordering::Relaxed);
        eprintln!(
            "conn closed conn_id={} active={}",
            self.conn_id,
            self.relay.conn_count.load(Ordering::Relaxed)
        );
    }
}

struct RateWindow {
    count: u32,
    window_start: tokio::time::Instant,
}

impl RateWindow {
    fn new() -> Self {
        Self {
            count: 0,
            window_start: tokio::time::Instant::now(),
        }
    }

    fn tick(&mut self) -> u32 {
        if self.window_start.elapsed() >= RATE_WINDOW {
            self.count = 0;
            self.window_start = tokio::time::Instant::now();
        }
        self.count += 1;
        self.count
    }
}

fn jarr(v: Vec<Value>) -> String {
    Value::Array(v).to_string()
}

fn make_ok(id: &str, ok: bool, msg: &str) -> String {
    jarr(vec![
        Value::String("OK".into()),
        Value::String(id.into()),
        Value::Bool(ok),
        Value::String(msg.into()),
    ])
}

fn make_closed(sub_id: &str, msg: &str) -> String {
    jarr(vec![
        Value::String("CLOSED".into()),
        Value::String(sub_id.into()),
        Value::String(msg.into()),
    ])
}

fn make_eose(sub_id: &str) -> String {
    jarr(vec![
        Value::String("EOSE".into()),
        Value::String(sub_id.into()),
    ])
}

fn make_notice(msg: &str) -> String {
    jarr(vec![
        Value::String("NOTICE".into()),
        Value::String(msg.into()),
    ])
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if !is_lower_hex(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Validate a REQ filter. Returns `Ok(p_value)` or `Err(reason)`.
fn validate_filter(filter: &Value) -> Result<[u8; 32], &'static str> {
    let obj = filter.as_object().ok_or("filter must be an object")?;
    for key in obj.keys() {
        match key.as_str() {
            "kinds" | "#p" => {}
            _ => return Err("unsupported filter field"),
        }
    }
    if let Some(kinds) = obj.get("kinds") {
        let arr = kinds.as_array().ok_or("kinds must be an array")?;
        if arr.len() != 1 || arr[0].as_u64() != Some(KIND_PAIR) {
            return Err("kinds must be [24134]");
        }
    }
    let p_arr = obj
        .get("#p")
        .and_then(|v| v.as_array())
        .ok_or("#p filter required")?;
    if p_arr.len() != 1 {
        return Err("#p must have exactly one value");
    }
    let p_str = p_arr[0].as_str().ok_or("#p value must be a string")?;
    decode_hex32(p_str).ok_or("#p value must be 64 lowercase hex chars")
}

/// Validate NIP-44 content structure (no external crate — manual base64 check).
///
/// Checks:
/// - Standard base64 alphabet only (A-Z, a-z, 0-9, +, /, =)
/// - Decoded length ≥ 99 bytes (1 version + 32 nonce + 32 min ciphertext + 32 MAC + 2 padding)
/// - First decoded byte is 0x02 (NIP-44 version 2)
fn validate_nip44_content(content: &str) -> Result<(), &'static str> {
    if content.is_empty() {
        return Err("content must not be empty");
    }

    // Validate base64 alphabet and compute decoded length.
    let bytes = content.as_bytes();
    let len = bytes.len();

    // base64 strings must have length that is a multiple of 4 (with padding).
    if !len.is_multiple_of(4) {
        return Err("content is not valid base64");
    }

    // Check alphabet and count padding.
    let mut pad_count = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {
                if pad_count > 0 {
                    // Non-pad after pad is invalid.
                    return Err("content is not valid base64");
                }
            }
            b'=' => {
                // Padding only allowed in last two positions.
                if i < len - 2 {
                    return Err("content is not valid base64");
                }
                pad_count += 1;
                if pad_count > 2 {
                    return Err("content is not valid base64");
                }
            }
            _ => return Err("content is not valid base64"),
        }
    }

    // Decoded byte length = (len / 4) * 3 - pad_count.
    let decoded_len = (len / 4) * 3 - pad_count;
    if decoded_len < 99 {
        return Err("content too short for NIP-44 v2");
    }

    // Decode only the first byte to check the version prefix.
    // First base64 char encodes bits 7-2 of byte 0; second encodes bits 1-0 of
    // byte 0 (high) and bits 5-2 of byte 1 (low). We only need byte 0.
    let b64_val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let v0 = b64_val(bytes[0]).ok_or("content is not valid base64")?;
    let v1 = b64_val(bytes[1]).ok_or("content is not valid base64")?;
    let first_byte = (v0 << 2) | (v1 >> 4);

    if first_byte != 0x02 {
        return Err("content is not NIP-44 v2 (expected 0x02 prefix)");
    }

    Ok(())
}

/// Validate an EVENT object. Returns `Ok((event_id_str, event_id_bytes, p_value))` or `Err(reason)`.
///
/// Tightenings applied here:
/// - Exactly 7 top-level keys (tightening #4)
/// - Strict tag shape: exactly `[["p", "<64-hex>"]]` (tightening #3)
/// - NIP-44 content validation (tightening #5)
/// - Freshness window on `created_at` (tightening #6)
fn validate_event(ev: &Value) -> Result<(String, [u8; 32], [u8; 32]), &'static str> {
    let obj = ev.as_object().ok_or("event must be an object")?;

    // Tightening #4: reject extra top-level fields.
    const ALLOWED_KEYS: &[&str] = &[
        "id",
        "pubkey",
        "created_at",
        "kind",
        "tags",
        "content",
        "sig",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err("unknown top-level field");
        }
    }

    let id = obj.get("id").and_then(|v| v.as_str()).ok_or("missing id")?;
    if !is_lower_hex(id, 64) {
        return Err("id must be 64 lowercase hex chars");
    }
    let id_bytes = decode_hex32(id).ok_or("id must be 64 lowercase hex chars")?;

    let pubkey = obj
        .get("pubkey")
        .and_then(|v| v.as_str())
        .ok_or("missing pubkey")?;
    if !is_lower_hex(pubkey, 64) {
        return Err("pubkey must be 64 lowercase hex chars");
    }
    if obj.get("kind").and_then(|v| v.as_u64()) != Some(KIND_PAIR) {
        return Err("kind must be 24134");
    }

    // Tightening #6: freshness window.
    let created_at = obj
        .get("created_at")
        .and_then(|v| v.as_i64())
        .ok_or("missing created_at")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if (created_at as i128 - now as i128).unsigned_abs() > FRESHNESS_SECS as u128 {
        return Err("created_at outside freshness window");
    }

    let content = obj
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or("missing content")?;

    // Tightening #5: NIP-44 content validation.
    validate_nip44_content(content)?;

    let sig = obj
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or("missing sig")?;
    if !is_lower_hex(sig, 128) {
        return Err("sig must be 128 lowercase hex chars");
    }

    let tags = obj
        .get("tags")
        .and_then(|v| v.as_array())
        .ok_or("missing tags")?;

    // Tightening #3: exactly one tag, exactly ["p", "<64-hex>"].
    if tags.len() != 1 {
        return Err("event must have exactly one p tag");
    }
    let tag = tags[0].as_array().ok_or("tag must be an array")?;
    if tag.len() != 2 {
        return Err("p tag must have exactly 2 elements");
    }
    if tag[0].as_str() != Some("p") {
        return Err("event must have exactly one p tag");
    }
    let p_str = tag[1].as_str().ok_or("p tag value must be a string")?;
    let p_bytes = decode_hex32(p_str).ok_or("p tag value must be 64 lowercase hex chars")?;

    Ok((id.to_string(), id_bytes, p_bytes))
}

fn safe_event_id(ev: &Value) -> String {
    ev.get("id")
        .and_then(|v| v.as_str())
        .filter(|s| is_lower_hex(s, 64))
        .unwrap_or("")
        .to_string()
}

/// Verify the Schnorr signature and event ID for a NIP-01 event.
///
/// Steps:
/// 1. Serialize the commitment array `[0, pubkey, created_at, kind, tags, content]`
///    as compact JSON (no spaces).
/// 2. SHA-256 hash the serialization.
/// 3. Verify the hash matches the claimed `id` field.
/// 4. Verify the Schnorr signature over the hash using the `pubkey` field.
fn verify_event_sig(ev: &Value) -> Result<(), &'static str> {
    let obj = ev.as_object().ok_or("event must be an object")?;

    let pubkey_str = obj
        .get("pubkey")
        .and_then(|v| v.as_str())
        .ok_or("missing pubkey")?;
    let created_at = obj
        .get("created_at")
        .and_then(|v| v.as_i64())
        .ok_or("missing created_at")?;
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_u64())
        .ok_or("missing kind")?;
    let tags = obj.get("tags").ok_or("missing tags")?;
    let content = obj
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or("missing content")?;
    let id_str = obj.get("id").and_then(|v| v.as_str()).ok_or("missing id")?;
    let sig_str = obj
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or("missing sig")?;

    // Step 1: build the NIP-01 commitment and hash it.
    let commitment = Value::Array(vec![
        Value::Number(0.into()),
        Value::String(pubkey_str.to_string()),
        Value::Number(created_at.into()),
        Value::Number(kind.into()),
        tags.clone(),
        Value::String(content.to_string()),
    ]);
    let commitment_json =
        serde_json::to_string(&commitment).map_err(|_| "failed to serialize commitment")?;
    let hash: [u8; 32] = Sha256::digest(commitment_json.as_bytes()).into();

    // Step 2: verify hash matches claimed id.
    let id_bytes = decode_hex32(id_str).ok_or("id must be 64 lowercase hex chars")?;
    if hash != id_bytes {
        return Err("invalid: event id mismatch");
    }

    // Step 3: parse pubkey as x-only.
    let pubkey_bytes = decode_hex32(pubkey_str).ok_or("pubkey must be 64 lowercase hex chars")?;
    let xonly_pk =
        XOnlyPublicKey::from_byte_array(pubkey_bytes).map_err(|_| "invalid: bad pubkey")?;

    // Step 4: parse sig.
    let sig_bytes = decode_hex64(sig_str).ok_or("sig must be 128 lowercase hex chars")?;
    let schnorr_sig = SchnorrSig::from_byte_array(sig_bytes);

    // Step 5: verify.
    let secp = secp256k1::Secp256k1::verification_only();
    secp.verify_schnorr(&schnorr_sig, &hash, &xonly_pk)
        .map_err(|_| "invalid: signature verification failed")
}

/// Decode a 128-char lowercase hex string into 64 bytes.
fn decode_hex64(s: &str) -> Option<[u8; 64]> {
    if !is_lower_hex(s, 128) {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

type WsSink = futures_util::stream::SplitSink<WebSocketStream<TokioIo<Upgraded>>, Message>;

async fn writer_task(mut sink: WsSink, mut rx: mpsc::Receiver<OutMsg>, cancel: CancellationToken) {
    loop {
        let msg = tokio::select! {
            _ = cancel.cancelled() => break,
            m = rx.recv() => match m { Some(m) => m, None => break },
        };
        let ws_msg = match msg {
            OutMsg::Text(s) => Message::Text(s.into()),
            OutMsg::Pong(d) => Message::Pong(d.into()),
            OutMsg::Close => Message::Close(None),
        };
        let result = tokio::select! {
            _ = cancel.cancelled() => break,
            r = timeout(Duration::from_secs(5), sink.send(ws_msg)) => r,
        };
        match result {
            Err(_) => break,     // timeout
            Ok(Err(_)) => break, // send error
            Ok(Ok(())) => {}     // success
        }
    }
}

async fn handle_conn(
    relay: Arc<Relay>,
    conn_id: u64,
    client: IpAddr,
    stream: WebSocketStream<TokioIo<Upgraded>>,
) {
    let _guard = ConnGuard {
        relay: Arc::clone(&relay),
        conn_id,
    };
    let (sink, mut source) = stream.split();
    let (tx, rx) = mpsc::channel::<OutMsg>(CHANNEL_CAP);
    let cancel = CancellationToken::new();
    let writer_handle = tokio::spawn(writer_task(sink, rx, cancel.clone()));
    tokio::pin!(writer_handle);

    let mut msg_rate = RateWindow::new();
    let mut event_rate = RateWindow::new();
    let mut sub_id: Option<String> = None;
    // Tightening #1: hard session cap — counts all valid+sig-verified EVENT attempts.
    let mut events_attempted: u32 = 0;
    let deadline = tokio::time::sleep(CONN_TIMEOUT);
    tokio::pin!(deadline);

    'conn: loop {
        let frame = tokio::select! {
            _ = &mut deadline => break 'conn,
            _ = &mut writer_handle => break 'conn,  // writer died → close
            f = source.next() => match f { Some(f) => f, None => break 'conn },
        };

        // All inbound frames count toward the message rate limit.
        if msg_rate.tick() > RATE_MSG_MAX {
            eprintln!("conn_id={} rate-limited (msg)", conn_id);
            break 'conn;
        }

        let frame = match frame {
            Ok(f) => f,
            Err(_) => break 'conn,
        };

        match frame {
            Message::Binary(_) | Message::Frame(_) => break 'conn,

            Message::Ping(data) => {
                if tx.try_send(OutMsg::Pong(data.to_vec())).is_err() {
                    break 'conn;
                }
            }

            Message::Pong(_) => {}

            Message::Close(_) => {
                let _ = tx.try_send(OutMsg::Close);
                break 'conn;
            }

            Message::Text(text) => {
                let arr: Vec<Value> = match serde_json::from_str::<Value>(text.as_str()).ok() {
                    Some(Value::Array(a)) if !a.is_empty() => a,
                    _ => {
                        let _ = tx.try_send(OutMsg::Text(make_notice("error: invalid message")));
                        continue;
                    }
                };

                let verb = match arr[0].as_str() {
                    Some(v) => v.to_string(),
                    None => {
                        let _ = tx.try_send(OutMsg::Text(make_notice("error: invalid message")));
                        continue;
                    }
                };

                match verb.as_str() {
                    "REQ" => {
                        // Structural validation first (before we have a valid sub_id).
                        if arr.len() < 3 || !arr[1].is_string() {
                            let _ = tx.try_send(OutMsg::Text(make_notice("error: invalid REQ")));
                            continue;
                        }
                        // Now we know arr[1] is a string.
                        let client_sub_id = match arr[1].as_str() {
                            Some(s) if s.len() <= SUB_ID_MAX => s.to_string(),
                            Some(_) => {
                                let _ = tx.try_send(OutMsg::Text(make_closed(
                                    "",
                                    "error: sub_id too long",
                                )));
                                continue;
                            }
                            None => {
                                continue;
                            } // arr[1].is_string() checked above
                        };
                        if arr.len() > 3 {
                            let _ = tx.try_send(OutMsg::Text(make_closed(
                                &client_sub_id,
                                "error: multiple filters not supported",
                            )));
                            continue;
                        }
                        if !arr[2].is_object() {
                            let _ = tx.try_send(OutMsg::Text(make_closed(
                                &client_sub_id,
                                "error: invalid filter",
                            )));
                            continue;
                        }
                        if sub_id.is_some() {
                            let _ = tx.try_send(OutMsg::Text(make_closed(
                                &client_sub_id,
                                "error: already subscribed, send CLOSE first",
                            )));
                            continue;
                        }
                        let p_value = match validate_filter(&arr[2]) {
                            Ok(p) => p,
                            Err(reason) => {
                                let _ = tx.try_send(OutMsg::Text(make_closed(
                                    &client_sub_id,
                                    &format!("error: {reason}"),
                                )));
                                continue;
                            }
                        };
                        // Atomically check #p uniqueness + register under one lock.
                        // EOSE try_send happens inside the lock to prevent a
                        // concurrent REQ from racing between check and push.
                        {
                            let mut subs = relay.subs.lock();
                            if subs.iter().any(|s| s.p_value == p_value) {
                                let _ = tx.try_send(OutMsg::Text(make_closed(
                                    &client_sub_id,
                                    "error: #p already has a live subscriber",
                                )));
                                continue;
                            }
                            // Send EOSE before registering (still under lock).
                            if tx
                                .try_send(OutMsg::Text(make_eose(&client_sub_id)))
                                .is_err()
                            {
                                break 'conn;
                            }
                            subs.push(Sub {
                                conn_id,
                                sub_id: client_sub_id.clone(),
                                p_value,
                                writer_tx: tx.clone(),
                            });
                        }
                        sub_id = Some(client_sub_id);
                    }

                    "EVENT" => {
                        if arr.len() != 2 {
                            let _ = tx.try_send(OutMsg::Text(make_notice("error: invalid EVENT")));
                            continue;
                        }
                        // Rate check before validation (rate check takes priority).
                        if event_rate.tick() > RATE_EVENT_MAX {
                            let safe_id = safe_event_id(&arr[1]);
                            let _ =
                                tx.try_send(OutMsg::Text(make_ok(&safe_id, false, "rate-limited")));
                            continue;
                        }
                        // Tightening #1: hard session cap check.
                        if events_attempted >= MAX_EVENTS_PER_CONN {
                            let safe_id = safe_event_id(&arr[1]);
                            let _ = tx.try_send(OutMsg::Text(make_ok(
                                &safe_id,
                                false,
                                "error: session event limit reached",
                            )));
                            continue;
                        }
                        if !arr[1].is_object() {
                            let _ = tx.try_send(OutMsg::Text(make_ok(
                                "",
                                false,
                                "invalid: malformed event",
                            )));
                            continue;
                        }
                        match validate_event(&arr[1]) {
                            Ok((event_id, id_bytes, p_value)) => {
                                // Tightening #8: Schnorr signature verification BEFORE dedup.
                                if let Err(reason) = verify_event_sig(&arr[1]) {
                                    let _ = tx
                                        .try_send(OutMsg::Text(make_ok(&event_id, false, reason)));
                                    continue;
                                }
                                // Count all valid+sig-verified attempts toward the session cap.
                                events_attempted += 1;
                                // Tightening #7: atomic dedup reservation AFTER sig check.
                                if relay.reserve_id(&id_bytes, client) {
                                    let _ = tx.try_send(OutMsg::Text(make_ok(
                                        &event_id,
                                        false,
                                        "duplicate: already seen",
                                    )));
                                    continue;
                                }
                                // Tightening #2: atomically check subscriber and deliver.
                                match relay.deliver_single(&p_value, &arr[1], client) {
                                    Ok(true) => {
                                        // ID stays reserved (already in dedup vec).
                                        let _ =
                                            tx.try_send(OutMsg::Text(make_ok(&event_id, true, "")));
                                    }
                                    Ok(false) => {
                                        // Delivery failed — unreserve so ID can be retried.
                                        relay.unreserve_id(&id_bytes);
                                        let _ = tx.try_send(OutMsg::Text(make_ok(
                                            &event_id,
                                            false,
                                            "delivery failed",
                                        )));
                                    }
                                    Err(reason) => {
                                        // Delivery rejected — unreserve so ID can be retried.
                                        relay.unreserve_id(&id_bytes);
                                        let _ = tx.try_send(OutMsg::Text(make_ok(
                                            &event_id, false, reason,
                                        )));
                                    }
                                }
                            }
                            Err(reason) => {
                                let safe_id = safe_event_id(&arr[1]);
                                let _ = tx.try_send(OutMsg::Text(make_ok(
                                    &safe_id,
                                    false,
                                    &format!("invalid: {reason}"),
                                )));
                            }
                        }
                    }

                    "CLOSE" => {
                        if arr.len() != 2 {
                            let _ = tx.try_send(OutMsg::Text(make_notice("error: invalid CLOSE")));
                            continue;
                        }
                        match arr[1].as_str() {
                            Some(sid) => {
                                if sub_id.as_deref() == Some(sid) {
                                    relay.remove_sub(conn_id);
                                    sub_id = None;
                                }
                                // Silently ignore unknown sub_id per NIP-01.
                            }
                            None => {
                                let _ =
                                    tx.try_send(OutMsg::Text(make_notice("error: invalid CLOSE")));
                            }
                        }
                    }

                    _ => {
                        let _ =
                            tx.try_send(OutMsg::Text(make_notice("error: unsupported message")));
                    }
                }
            }
        }
    }

    // Remove the subscription first so its cloned writer_tx is dropped.
    // This allows the channel to close when we drop our local tx.
    relay.remove_sub(conn_id);

    let _ = tx.try_send(OutMsg::Close);

    // Drop the sender so the writer can drain any queued messages (including
    // Close frames), then cancel after a brief grace period.
    drop(tx);

    // Only await the writer if it hasn't already completed (avoid double-poll panic).
    if !writer_handle.is_finished() {
        let _ = tokio::time::timeout(Duration::from_millis(100), &mut writer_handle).await;
    }
    cancel.cancel();
}

async fn http_service(
    relay: Arc<Relay>,
    source: IpAddr,
    mut req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let headers = req.headers();
    let key = headers.get(SEC_WEBSOCKET_KEY).cloned();
    let is_ws = req.method() == Method::GET
        && req.version() >= Version::HTTP_11
        && headers
            .get(CONNECTION)
            .and_then(|h| h.to_str().ok())
            .map(|h| {
                h.split([' ', ','])
                    .any(|p| p.eq_ignore_ascii_case("upgrade"))
            })
            .unwrap_or(false)
        && headers
            .get(UPGRADE)
            .and_then(|h| h.to_str().ok())
            .map(|h| h.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
        && headers
            .get(SEC_WEBSOCKET_VERSION)
            .map(|h| h == "13")
            .unwrap_or(false)
        && key
            .as_ref()
            .map(|k| k.len() == 24 && k.as_bytes().iter().all(|&b| b.is_ascii()))
            .unwrap_or(false);

    if !is_ws {
        let mut r = Response::new(Full::default());
        *r.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(r);
    }

    // Reserve slot before upgrading.
    if relay.conn_count.fetch_add(1, Ordering::Relaxed) >= MAX_CONNS {
        relay.conn_count.fetch_sub(1, Ordering::Relaxed);
        let mut r = Response::new(Full::default());
        *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return Ok(r);
    }

    let conn_id = relay.next_conn_id.fetch_add(1, Ordering::Relaxed);
    eprintln!(
        "conn opened conn_id={} active={}",
        conn_id,
        relay.conn_count.load(Ordering::Relaxed)
    );

    let accept = derive_accept_key(key.as_ref().map(|k| k.as_bytes()).unwrap_or(b""));
    let relay_clone = Arc::clone(&relay);

    tokio::spawn(async move {
        match hyper::upgrade::on(&mut req).await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                let mut ws_config = WebSocketConfig::default();
                ws_config.max_frame_size = Some(MAX_FRAME);
                ws_config.max_message_size = Some(MAX_FRAME);
                let stream =
                    WebSocketStream::from_raw_socket(io, Role::Server, Some(ws_config)).await;
                handle_conn(relay_clone, conn_id, source, stream).await;
            }
            Err(e) => {
                eprintln!("upgrade error: {e}");
                relay_clone.conn_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    });

    let mut resp = Response::new(Full::default());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    resp.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(val) = HeaderValue::from_str(&accept) {
        resp.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, val);
    }
    Ok(resp)
}

/// Run the relay accept loop on the given listener.
/// Public for integration tests that bind to `:0`.
pub async fn run_server(listener: TcpListener, relay: Arc<Relay>) {
    let addr = listener.local_addr().ok();
    if let Some(a) = addr {
        eprintln!("buzz-pair-relay listening on {a}");
    }
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };
        let relay = Arc::clone(&relay);
        let source = source_key(peer.ip());
        tokio::spawn(async move {
            let io = TokioIo::new(tcp);
            let svc = service_fn(move |req| http_service(Arc::clone(&relay), source, req));
            if let Err(e) = http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await
            {
                eprintln!("http error: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn id(n: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b
    }

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    #[test]
    fn source_accounting_keeps_independent_entries() {
        let relay = Relay::new();
        assert!(!relay.reserve_id(&id(1), ip(1)));
        assert!(!relay.reserve_id(&id(2), ip(1)));
        assert!(!relay.reserve_id(&id(3), ip(2)));

        let seen = relay.seen_ids.lock();
        assert_eq!(seen.iter().filter(|e| e.source == ip(1)).count(), 2);
        assert_eq!(seen.iter().filter(|e| e.source == ip(2)).count(), 1);
    }

    #[test]
    fn source_accounting_does_not_charge_a_duplicate_to_another_source() {
        let relay = Relay::new();
        assert!(!relay.reserve_id(&id(1), ip(1)));
        assert!(relay.reserve_id(&id(1), ip(2)));
        assert!(!relay.reserve_id(&id(2), ip(2)));
        relay.unreserve_id(&id(2));

        let seen = relay.seen_ids.lock();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, id(1));
        assert_eq!(seen[0].source, ip(1));
    }

    #[test]
    fn one_source_flood_neither_refuses_nor_displaces_others() {
        let relay = Relay::new();
        let victim = ip(1);
        assert!(!relay.reserve_id(&id(0), victim));
        for n in 1..=(DEDUP_CAP as u64 * 4) {
            assert!(!relay.reserve_id(&id(n), ip(2)));
        }
        let seen = relay.seen_ids.lock();
        assert_eq!(
            seen.iter().filter(|e| e.source == ip(2)).count(),
            PER_SOURCE_CAP
        );
        drop(seen);
        assert!(!relay.reserve_id(&id(u64::MAX), ip(3)));
        assert!(
            relay.reserve_id(&id(0), ip(2)),
            "victim id must stay deduped"
        );
    }

    #[test]
    fn many_source_flood_stays_bounded_and_admits_newcomers() {
        let relay = Relay::new();
        let mut n = 0u64;
        for src in 0..(DEDUP_CAP as u32 * 2) {
            for _ in 0..3 {
                n += 1;
                assert!(!relay.reserve_id(&id(n), ip(100 + src)));
            }
        }
        assert!(relay.seen_ids.lock().len() <= DEDUP_CAP);
        assert!(!relay.reserve_id(&id(u64::MAX), ip(1)));
    }

    #[test]
    fn delivered_map_flood_never_reports_capacity() {
        let relay = Relay::new();
        let event = serde_json::json!({});
        for n in 0..(DELIVERED_MAP_CAP as u64 + 512) {
            let (tx, mut rx) = mpsc::channel(1);
            let p = id(n);
            relay.subs.lock().push(Sub {
                conn_id: n,
                sub_id: "s".into(),
                p_value: p,
                writer_tx: tx,
            });
            let src = ip((n % 64) as u32);
            assert_eq!(relay.deliver_single(&p, &event, src), Ok(true));
            assert!(rx.try_recv().is_ok());
            relay.remove_sub(n);
        }
        let delivered = relay.delivered.lock();
        assert!(delivered.len() <= DELIVERED_MAP_CAP);
        assert!(delivered.values().all(|e| e.count == 1));
    }

    #[test]
    fn ipv6_sources_share_a_slash_64_budget() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("valid address");
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().expect("valid address");
        assert_eq!(source_key(a), source_key(b));
        let mapped: IpAddr = "::ffff:10.0.0.7".parse().expect("valid address");
        assert_eq!(source_key(mapped), ip(7));
    }
}
