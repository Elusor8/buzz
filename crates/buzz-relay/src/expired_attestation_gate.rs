//! Security spec: an owner attestation's `created_at` bounds are part of
//! relay admission.
//!
//! NIP-AA requires every `created_at<` and `created_at>` clause to be
//! evaluated against the authentication event's own `created_at` before an
//! agent is admitted on a closed relay. These tests exercise that admission
//! and the read/post that follows it. They fail while admission ignores the
//! bounds.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU8;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use buzz_core::channel::{ChannelType, ChannelVisibility, MemberRole};
use buzz_core::tenant::TenantContext;
use buzz_sdk::nip_oa::compute_auth_tag;
use futures_util::{SinkExt, StreamExt};
use nostr::{
    Alphabet, Event, EventBuilder, Filter, JsonUtil, Keys, Kind, SingleLetterTag, Tag, Timestamp,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::http::Request as WsRequest;
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

use crate::api::bridge::query_events;
use crate::api::git::transport::GitAuth;
use crate::api::media::{get_blob, AuthenticatedUpload};
use crate::audio::handler::ws_audio_handler;
use crate::connection::{AuthState, ConnectionState};
use crate::handlers::auth::handle_auth;
use crate::handlers::event::handle_event;
use crate::handlers::req::handle_req;
use crate::state::{AppState, AuditShutdownHandle};
use axum::extract::ws::Message as WsMessage;

const SHA256_HEX: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

struct Fixture {
    state: Arc<AppState>,
    _audit: AuditShutdownHandle,
    host: String,
    tenant: TenantContext,
    owner: Keys,
    agent: Keys,
    open_channel: Uuid,
    member_channel: Uuid,
    stranger_channel: Uuid,
}

struct ChannelAccess {
    posted: bool,
    read: bool,
}

struct WsAccess {
    open: ChannelAccess,
    member: ChannelAccess,
    stranger: ChannelAccess,
}

async fn fixture() -> Fixture {
    let mut config = crate::config::Config::from_env().expect("config");
    config.require_relay_membership = true;
    config.allow_nip_oa_auth = true;
    config.pubkey_allowlist_enabled = false;
    config.huddle_audio_available = true;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&config.database_url)
        .await
        .expect("connect postgres");
    buzz_db::migration::run_migrations(&pool)
        .await
        .expect("migrate");
    let db = buzz_db::Db::from_pool(pool.clone());

    let host = format!("oa-{}.example", Uuid::new_v4().simple());
    let community = db
        .ensure_configured_community(&host)
        .await
        .expect("community")
        .id;

    let owner = Keys::generate();
    let agent = Keys::generate();
    let owner_pk = owner.public_key().to_bytes();
    let agent_pk = agent.public_key().to_bytes();
    db.ensure_user(community, &owner_pk)
        .await
        .expect("owner user");
    db.ensure_user(community, &agent_pk)
        .await
        .expect("agent user");
    db.add_relay_member(community, &owner.public_key().to_hex(), "owner", None)
        .await
        .expect("owner membership");

    let open_channel = Uuid::new_v4();
    let member_channel = Uuid::new_v4();
    let stranger_channel = Uuid::new_v4();
    for (id, name, visibility) in [
        (open_channel, "open-room", ChannelVisibility::Open),
        (member_channel, "member-room", ChannelVisibility::Private),
        (stranger_channel, "secret-room", ChannelVisibility::Private),
    ] {
        db.create_channel_with_id(
            community,
            id,
            name,
            ChannelType::Stream,
            visibility,
            None,
            &owner_pk,
            None,
        )
        .await
        .expect("channel");
    }
    db.add_member(
        community,
        member_channel,
        &agent_pk,
        MemberRole::Member,
        Some(&owner_pk),
    )
    .await
    .expect("agent channel membership");

    let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
        .create_pool(Some(deadpool_redis::Runtime::Tokio1))
        .expect("redis pool");
    let pubsub = Arc::new(
        buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
            .await
            .expect("pubsub"),
    );
    let audit = buzz_audit::AuditService::new(pool.clone());
    let auth = buzz_auth::AuthService::new(config.auth.clone());
    let search = buzz_search::SearchService::new(pool);
    let workflow_engine = Arc::new(buzz_workflow::WorkflowEngine::new(
        db.clone(),
        buzz_workflow::WorkflowConfig::default(),
    ));
    let media_storage = buzz_media::MediaStorage::new(&config.media).expect("media");
    let (state, audit_shutdown) = AppState::new(
        config,
        db,
        redis_pool,
        audit,
        pubsub,
        auth,
        search,
        workflow_engine,
        Keys::generate(),
        media_storage,
    );
    let tenant = TenantContext::resolved(community, host.clone());
    Fixture {
        state: Arc::new(state),
        _audit: audit_shutdown,
        host,
        tenant,
        owner,
        agent,
        open_channel,
        member_channel,
        stranger_channel,
    }
}

fn auth_tag_json(owner: &Keys, agent: &Keys, conditions: &str) -> String {
    compute_auth_tag(owner, &agent.public_key(), conditions).expect("attestation")
}

fn auth_tag(owner: &Keys, agent: &Keys, conditions: &str) -> Tag {
    let json = auth_tag_json(owner, agent, conditions);
    let parts: Vec<String> = serde_json::from_str(&json).expect("tag json");
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    Tag::parse(refs).expect("auth tag")
}

fn signed_auth_event(
    agent: &Keys,
    challenge: &str,
    relay_url: &str,
    attestation: Tag,
    created_at: u64,
) -> Event {
    EventBuilder::new(Kind::Authentication, "")
        .tags([
            Tag::parse(["relay", relay_url]).expect("relay tag"),
            Tag::parse(["challenge", challenge]).expect("challenge tag"),
            attestation,
        ])
        .custom_created_at(Timestamp::from(created_at))
        .sign_with_keys(agent)
        .expect("sign auth")
}

fn connection(
    tenant: TenantContext,
    challenge: &str,
) -> (Arc<ConnectionState>, mpsc::Receiver<WsMessage>) {
    let (tx, rx) = mpsc::channel(32);
    let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);
    let conn = Arc::new(ConnectionState {
        conn_id: Uuid::new_v4(),
        tenant,
        remote_addr: "127.0.0.1:9".parse().expect("addr"),
        auth_state: RwLock::new(AuthState::Pending {
            challenge: challenge.to_string(),
        }),
        subscriptions: Arc::new(Mutex::new(std::collections::HashMap::new())),
        send_tx: tx,
        ctrl_tx,
        cancel: CancellationToken::new(),
        backpressure_count: Arc::new(AtomicU8::new(0)),
        grace_limit: 8,
    });
    (conn, rx)
}

fn drain(rx: &mut mpsc::Receiver<WsMessage>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let WsMessage::Text(text) = msg {
            out.push(text.to_string());
        }
    }
    out
}

fn accepted_ok(messages: &[String]) -> bool {
    messages.iter().any(|raw| {
        serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .is_some_and(|value| {
                value.get(0).and_then(|v| v.as_str()) == Some("OK")
                    && value.get(2).and_then(|v| v.as_bool()) == Some(true)
            })
    })
}

fn saw_eose(messages: &[String]) -> bool {
    messages.iter().any(|raw| {
        serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .is_some_and(|value| value.get(0).and_then(|v| v.as_str()) == Some("EOSE"))
    })
}

fn channel_filter(channel: Uuid) -> Filter {
    Filter::new()
        .kind(Kind::TextNote)
        .custom_tag(SingleLetterTag::lowercase(Alphabet::H), channel.to_string())
}

fn ephemeral_post(agent: &Keys, channel: Uuid) -> Event {
    EventBuilder::new(Kind::Custom(20_000), "still here")
        .tags([Tag::parse(["h", &channel.to_string()]).expect("h tag")])
        .sign_with_keys(agent)
        .expect("sign post")
}

async fn use_channel(
    fix: &Fixture,
    conn: &Arc<ConnectionState>,
    rx: &mut mpsc::Receiver<WsMessage>,
    channel: Uuid,
) -> ChannelAccess {
    let _ = drain(rx);
    handle_event(
        ephemeral_post(&fix.agent, channel),
        Arc::clone(conn),
        Arc::clone(&fix.state),
    )
    .await;
    let posted = accepted_ok(&drain(rx));

    handle_req(
        format!("sub-{channel}"),
        vec![channel_filter(channel)],
        Arc::clone(conn),
        Arc::clone(&fix.state),
    )
    .await;
    let read = saw_eose(&drain(rx));
    ChannelAccess { posted, read }
}

async fn ws_access(fix: &Fixture, conditions: &str, created_at: u64) -> WsAccess {
    let challenge = "login-challenge";
    let relay_url = format!("ws://{}", fix.host);
    let event = signed_auth_event(
        &fix.agent,
        challenge,
        &relay_url,
        auth_tag(&fix.owner, &fix.agent, conditions),
        created_at,
    );
    let (conn, mut rx) = connection(fix.tenant.clone(), challenge);
    handle_auth(event, Arc::clone(&conn), Arc::clone(&fix.state)).await;
    let _ = drain(&mut rx);

    WsAccess {
        open: use_channel(fix, &conn, &mut rx, fix.open_channel).await,
        member: use_channel(fix, &conn, &mut rx, fix.member_channel).await,
        stranger: use_channel(fix, &conn, &mut rx, fix.stranger_channel).await,
    }
}

fn assert_locked_out(access: &WsAccess) {
    assert!(
        !access.open.posted && !access.open.read,
        "expired agent posted or read the open channel"
    );
    assert!(
        !access.member.posted && !access.member.read,
        "expired agent posted or read a channel it had already joined"
    );
}

fn assert_admitted(access: &WsAccess) {
    assert!(
        access.open.posted && access.open.read,
        "in-window agent could not post and read the open channel"
    );
    assert!(
        access.member.posted && access.member.read,
        "in-window agent could not post and read its existing channel"
    );
    assert!(
        !access.stranger.posted && !access.stranger.read,
        "attestation granted a private channel the agent was never added to"
    );
}

fn nip98_event(agent: &Keys, url: &str, method: &str, extra: Vec<Tag>, created_at: u64) -> Event {
    let mut tags = vec![
        Tag::parse(["u", url]).expect("u"),
        Tag::parse(["method", method]).expect("method"),
    ];
    tags.extend(extra);
    EventBuilder::new(Kind::HttpAuth, "")
        .tags(tags)
        .custom_created_at(Timestamp::from(created_at))
        .sign_with_keys(agent)
        .expect("sign nip98")
}

fn nostr_auth_header(event: &Event) -> String {
    format!(
        "Nostr {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            event.as_json().as_bytes()
        )
    )
}

async fn git_admits(fix: &Fixture, conditions: &str, created_at: u64) -> Option<nostr::PublicKey> {
    let path = format!(
        "/git/{}/notes/info/refs?service=git-upload-pack",
        fix.owner.public_key().to_hex()
    );
    let expected = format!(
        "http://{}/git/{}/notes",
        fix.host,
        fix.owner.public_key().to_hex()
    );
    let event = nip98_event(
        &fix.agent,
        &expected,
        "GET",
        vec![auth_tag(&fix.owner, &fix.agent, conditions)],
        created_at,
    );
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", &fix.host)
        .header("authorization", nostr_auth_header(&event))
        .body(())
        .expect("request");
    let (mut parts, _) = request.into_parts();
    match GitAuth::from_request_parts(&mut parts, &fix.state).await {
        Ok(auth) => Some(auth.pubkey),
        Err(response) => {
            assert!(
                response.status().is_client_error(),
                "git admission failure must reject the client, got {}",
                response.status()
            );
            None
        }
    }
}

fn blossom_event(agent: &Keys, host: &str, verb: &str, created_at: u64) -> Event {
    let expiration = (Timestamp::now().as_secs() + 600).to_string();
    EventBuilder::new(Kind::Custom(24242), format!("{verb} media"))
        .tags([
            Tag::parse(["t", verb]).expect("t"),
            Tag::parse(["expiration", &expiration]).expect("expiration"),
            Tag::parse(["server", host]).expect("server"),
            Tag::parse(["x", SHA256_HEX]).expect("x"),
        ])
        .custom_created_at(Timestamp::from(created_at))
        .sign_with_keys(agent)
        .expect("sign blossom")
}

async fn upload_admitted(fix: &Fixture, conditions: &str, created_at: u64) -> bool {
    let event = blossom_event(&fix.agent, &fix.host, "upload", created_at);
    let request = Request::builder()
        .method("PUT")
        .uri("/upload")
        .header("host", &fix.host)
        .header("authorization", nostr_auth_header(&event))
        .header("x-sha-256", SHA256_HEX)
        .header(
            "x-auth-tag",
            auth_tag_json(&fix.owner, &fix.agent, conditions),
        )
        .body(())
        .expect("upload request");
    let (mut parts, _) = request.into_parts();
    AuthenticatedUpload::from_request_parts(&mut parts, &fix.state)
        .await
        .is_ok()
}

async fn media_read_status(fix: &Fixture, conditions: &str, created_at: u64) -> StatusCode {
    let event = blossom_event(&fix.agent, &fix.host, "get", created_at);
    let request = Request::builder()
        .method("GET")
        .uri(format!("/media/{SHA256_HEX}.jpg"))
        .header("host", &fix.host)
        .header(
            "authorization",
            format!(
                "Nostr {}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    event.as_json().as_bytes()
                )
            ),
        )
        .header(
            "x-auth-tag",
            auth_tag_json(&fix.owner, &fix.agent, conditions),
        )
        .body(axum::body::Body::empty())
        .expect("get request");
    let app = Router::new()
        .route("/media/{sha256_ext}", get(get_blob))
        .with_state(Arc::clone(&fix.state));
    app.oneshot(request).await.expect("media response").status()
}

async fn http_query_admitted(fix: &Fixture, conditions: &str, created_at: u64) -> bool {
    let url = format!("http://{}/query", fix.host);
    let event = nip98_event(&fix.agent, &url, "POST", Vec::new(), created_at);
    let mut headers = HeaderMap::new();
    headers.insert("host", fix.host.parse().expect("host"));
    headers.insert(
        "authorization",
        nostr_auth_header(&event).parse().expect("authorization"),
    );
    headers.insert(
        "x-auth-tag",
        auth_tag_json(&fix.owner, &fix.agent, conditions)
            .parse()
            .expect("auth tag header"),
    );
    let body = Bytes::from(
        serde_json::json!([{
            "kinds": [1],
            "#h": [fix.open_channel.to_string()],
        }])
        .to_string(),
    );
    query_events(axum::extract::State(Arc::clone(&fix.state)), headers, body)
        .await
        .is_ok()
}

async fn audio_joined(fix: &Fixture, conditions: &str, created_at: u64) -> bool {
    // Each attempt gets its own open channel. Leaving a huddle archives that
    // channel, which would make a later attempt on the same id fail for a
    // reason other than the attestation.
    let channel_id = Uuid::new_v4();
    fix.state
        .db
        .create_channel_with_id(
            fix.tenant.community(),
            channel_id,
            &format!("huddle-{}", channel_id.simple()),
            ChannelType::Stream,
            ChannelVisibility::Open,
            None,
            &fix.owner.public_key().to_bytes(),
            None,
        )
        .await
        .expect("huddle channel");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind audio");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let app = Router::new()
        .route("/huddle/{channel_id}/audio", get(ws_audio_handler))
        .with_state(Arc::clone(&fix.state));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let uri = format!("ws://{addr}/huddle/{channel_id}/audio");
    let request = WsRequest::builder()
        .uri(&uri)
        .header("Host", &fix.host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .expect("ws request");
    let (mut socket, _) = connect_async(request).await.expect("audio websocket");

    let challenge = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .expect("challenge timeout")
        .expect("challenge frame")
        .expect("challenge read");
    let TungsteniteMessage::Text(text) = challenge else {
        panic!("audio challenge was not text");
    };
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!("audio challenge was not JSON ({e}): {text}");
    });
    let challenge = parsed
        .get("challenge")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("audio challenge frame: {parsed}"))
        .to_string();
    let relay_url = format!("ws://{}", fix.host);
    let event = signed_auth_event(
        &fix.agent,
        &challenge,
        &relay_url,
        auth_tag(&fix.owner, &fix.agent, conditions),
        created_at,
    );
    let auth_msg = serde_json::json!({
        "type": "auth",
        "event": serde_json::from_str::<serde_json::Value>(&event.as_json()).expect("event json"),
    });
    socket
        .send(TungsteniteMessage::Text(auth_msg.to_string().into()))
        .await
        .expect("send audio auth");

    let mut joined = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, socket.next()).await {
            Ok(Some(Ok(TungsteniteMessage::Text(text)))) => {
                let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                if value.get("type").and_then(|v| v.as_str()) == Some("joined") {
                    joined = true;
                    break;
                }
                if value.get("type").and_then(|v| v.as_str()) == Some("error") {
                    break;
                }
            }
            _ => break,
        }
    }
    server.abort();
    joined
}

#[tokio::test]
async fn expired_upper_bound_blocks_websocket_channel_use() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let access = ws_access(
        &fix,
        &format!("kind=1&created_at<{}", now.saturating_sub(120)),
        now,
    )
    .await;
    assert_locked_out(&access);
}

#[tokio::test]
async fn unsatisfied_lower_bound_blocks_websocket_channel_use() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let access = ws_access(
        &fix,
        &format!("created_at>{}", now.saturating_add(120)),
        now,
    )
    .await;
    assert_locked_out(&access);
}

#[tokio::test]
async fn created_at_equal_to_either_bound_blocks_websocket_channel_use() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let upper = ws_access(&fix, &format!("created_at<{now}"), now).await;
    assert_locked_out(&upper);
    let lower = ws_access(&fix, &format!("created_at>{now}"), now).await;
    assert_locked_out(&lower);
}

#[tokio::test]
async fn attestation_whose_event_time_meets_the_bounds_can_use_existing_channels() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    // The AUTH event is still inside the relay freshness window, and its
    // created_at satisfies the clauses, even though the wall clock is already
    // past the upper bound. Admission is defined on the event time.
    let event_ts = now.saturating_sub(40);
    let upper = now.saturating_sub(20);
    let lower = event_ts.saturating_sub(10);
    let access = ws_access(
        &fix,
        &format!("kind=9&created_at>{lower}&created_at<{upper}"),
        event_ts,
    )
    .await;
    assert_admitted(&access);
}

#[tokio::test]
async fn kind_clause_without_a_time_clause_still_admits_relay_login() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let access = ws_access(&fix, "kind=1", now).await;
    assert_admitted(&access);
}

#[tokio::test]
async fn expired_attestation_is_rejected_on_git_http_and_a_matching_one_is_not() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let expired = git_admits(
        &fix,
        &format!("kind=1&created_at<{}", now.saturating_sub(120)),
        now,
    )
    .await;
    let event_ts = now.saturating_sub(40);
    let admitted = git_admits(
        &fix,
        &format!(
            "created_at>{}&created_at<{}",
            event_ts.saturating_sub(10),
            now.saturating_sub(20)
        ),
        event_ts,
    )
    .await;
    assert!(
        expired.is_none(),
        "git HTTP admitted the agent pubkey from an expired attestation"
    );
    assert_eq!(
        admitted,
        Some(fix.agent.public_key()),
        "git HTTP must admit the same agent key whose event time meets the bounds"
    );
}

#[tokio::test]
async fn expired_attestation_cannot_upload_or_read_media() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let expired = format!("created_at<{}", now.saturating_sub(120));
    let expired_upload = upload_admitted(&fix, &expired, now).await;
    let expired_read = media_read_status(&fix, &expired, now).await;
    let event_ts = now.saturating_sub(40);
    let live = format!("created_at<{}", now.saturating_sub(20));
    let live_upload = upload_admitted(&fix, &live, event_ts).await;
    let live_read = media_read_status(&fix, &live, event_ts).await;
    assert!(
        !expired_upload,
        "media upload authorized an expired attestation"
    );
    assert_ne!(
        expired_read,
        StatusCode::NOT_FOUND,
        "media read reached blob lookup with an expired attestation"
    );
    assert!(
        live_upload,
        "media upload rejected an attestation the auth event still satisfies"
    );
    // Missing blob: lookup is the proof the read was authorized.
    assert_eq!(live_read, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn expired_attestation_cannot_query_over_http_and_a_matching_one_can() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let expired = http_query_admitted(
        &fix,
        &format!("created_at<{}", now.saturating_sub(120)),
        now,
    )
    .await;
    let event_ts = now.saturating_sub(40);
    let live = http_query_admitted(
        &fix,
        &format!("created_at<{}", now.saturating_sub(20)),
        event_ts,
    )
    .await;
    assert!(!expired, "HTTP query admitted an expired attestation");
    assert!(
        live,
        "HTTP query rejected an attestation the auth event still satisfies"
    );
}

#[tokio::test]
async fn expired_attestation_cannot_join_huddle_audio() {
    let fix = fixture().await;
    let now = Timestamp::now().as_secs();
    let expired = audio_joined(
        &fix,
        &format!("created_at<{}", now.saturating_sub(120)),
        now,
    )
    .await;
    let event_ts = now.saturating_sub(40);
    let live = audio_joined(
        &fix,
        &format!("created_at<{}", now.saturating_sub(20)),
        event_ts,
    )
    .await;
    assert!(
        live,
        "huddle audio refused an attestation the auth event still satisfies"
    );
    assert!(
        !expired,
        "huddle audio joined the agent on an expired attestation"
    );
}
