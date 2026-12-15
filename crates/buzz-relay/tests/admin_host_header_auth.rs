//! Unauthenticated clients must not read deployment-admin data by setting Host.
//!
//! The admin API is mounted on the same relay listener as the public routes
//! when an admin hostname is configured. These tests open a real HTTP/1.1
//! connection to that router and send the admin hostname as the Host header,
//! with no operator credential. The protected report notes, reported message
//! bodies, and feedback text must not be returned.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const ADMIN_HOST: &str = "admin.example";
/// Obvious non-credential. Not a configured operator secret.
const PLACEHOLDER_AUTHORIZATION: &str = "Bearer placeholder-not-an-operator-credential";

fn test_database_url() -> String {
    std::env::var("BUZZ_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| "postgres://buzz:buzz_dev@localhost:5432/buzz".to_string())
}

struct Relay {
    addr: SocketAddr,
    pool: sqlx::PgPool,
    server: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start() -> Self {
        let database_url = test_database_url();
        let pool = sqlx::PgPool::connect(&database_url)
            .await
            .expect("connect to test database");
        let db = buzz_db::Db::from_pool(pool.clone());
        db.migrate().await.expect("apply migrations");

        let mut config = buzz_relay::Config::from_env().expect("default config loads");
        config.database_url = database_url;
        config.redis_url = "redis://127.0.0.1:1".to_string();
        config.require_relay_membership = false;
        config.admin = Some(buzz_relay::config::AdminConfig {
            host: ADMIN_HOST.to_string(),
            web_dir: None,
        });

        let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
            .create_pool(Some(deadpool_redis::Runtime::Tokio1))
            .expect("redis pool");
        let pubsub = Arc::new(
            buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
                .await
                .expect("pubsub manager"),
        );
        let audit = buzz_audit::AuditService::new(pool.clone());
        let auth = buzz_auth::AuthService::new(config.auth.clone());
        let search = buzz_search::SearchService::new(pool.clone());
        let workflow_engine = Arc::new(buzz_workflow::WorkflowEngine::new(
            db.clone(),
            buzz_workflow::WorkflowConfig::default(),
        ));
        let media_storage = buzz_media::MediaStorage::new(&config.media).expect("media storage");
        let (state, _audit_shutdown) = buzz_relay::AppState::new(
            config,
            db,
            redis_pool,
            audit,
            pubsub,
            auth,
            search,
            workflow_engine,
            nostr::Keys::generate(),
            media_storage,
        );
        let router = buzz_relay::router::build_router(Arc::new(state));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .ok();
        });
        Self { addr, pool, server }
    }

    async fn insert_community(&self, label: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO communities (id, host) VALUES ($1, $2)")
            .bind(id)
            .bind(format!("admin-auth-{label}-{}.example", id.simple()))
            .execute(&self.pool)
            .await
            .expect("insert community");
        id
    }

    async fn insert_reported_message(&self, community_id: Uuid, content: &str, note: &str) -> Uuid {
        let event_id = Uuid::new_v4().as_bytes().to_vec();
        let event_id = event_id.repeat(2);
        sqlx::query(
            r#"
            INSERT INTO events (
                community_id, id, pubkey, created_at, kind, tags, content, sig, deleted_at
            ) VALUES ($1, $2, $3, NOW(), 9, '[]'::jsonb, $4, $5, NOW())
            "#,
        )
        .bind(community_id)
        .bind(&event_id)
        .bind(vec![5_u8; 32])
        .bind(content)
        .bind(vec![3_u8; 64])
        .execute(&self.pool)
        .await
        .expect("insert reported message");

        let report_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO moderation_reports (
                community_id, id, report_event_id, reporter_pubkey,
                target_kind, target_event_id, report_type, note, status
            ) VALUES ($1, $2, $3, $4, 'event', $5, 'spam', $6, 'open')
            "#,
        )
        .bind(community_id)
        .bind(report_id)
        .bind(Uuid::new_v4().as_bytes().repeat(2))
        .bind(vec![4_u8; 32])
        .bind(&event_id)
        .bind(note)
        .execute(&self.pool)
        .await
        .expect("insert report");
        report_id
    }

    async fn insert_feedback(&self, community_id: Uuid, body: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO product_feedback (
                id, community_id, event_id, submitter_pubkey, category, body, tags, event_created_at
            ) VALUES ($1, $2, $3, $4, 'bug', $5, '[]'::jsonb, NOW())
            "#,
        )
        .bind(id)
        .bind(community_id)
        .bind(Uuid::new_v4().as_bytes().repeat(2))
        .bind(vec![8_u8; 32])
        .bind(body)
        .execute(&self.pool)
        .await
        .expect("insert feedback");
        id
    }

    async fn cleanup(&self, communities: &[Uuid]) {
        for community in communities {
            sqlx::query("DELETE FROM product_feedback WHERE community_id = $1")
                .bind(community)
                .execute(&self.pool)
                .await
                .expect("delete feedback");
            sqlx::query("DELETE FROM moderation_reports WHERE community_id = $1")
                .bind(community)
                .execute(&self.pool)
                .await
                .expect("delete reports");
            sqlx::query("DELETE FROM events WHERE community_id = $1")
                .bind(community)
                .execute(&self.pool)
                .await
                .expect("delete events");
            sqlx::query("DELETE FROM communities WHERE id = $1")
                .bind(community)
                .execute(&self.pool)
                .await
                .expect("delete community");
        }
        self.server.abort();
    }
}

async fn request(addr: SocketAddr, path: &str, extra_headers: &str) -> (u16, String) {
    let mut stream = None;
    for _ in 0..20 {
        match TcpStream::connect(addr).await {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    let mut stream = stream.expect("connect to relay");
    let raw = format!(
        "GET {path} HTTP/1.1\r\nHost: {ADMIN_HOST}\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("write request");

    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .expect("response timed out")
            .expect("read response");
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..read]);
        if let Some(header_end) = find_header_end(&buf) {
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            if let Some(length) = content_length(&headers) {
                if buf.len() >= header_end + 4 + length {
                    break;
                }
            }
        }
    }
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (status, body) = split_response(&raw);
    (status, body)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &str) -> Option<usize> {
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

fn split_response(raw: &str) -> (u16, String) {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .expect("HTTP status line");
    (status, body.to_string())
}

fn assert_unauthorized(status: u16, body: &str, markers: &[&str]) {
    assert!(
        status == 401 || status == 403,
        "unauthenticated admin read was accepted with status {status}; body: {body}"
    );
    for marker in markers {
        assert!(
            !body.contains(marker),
            "protected admin data was returned: {marker}"
        );
    }
}

#[tokio::test]
async fn unauthenticated_client_cannot_list_open_reports_by_spoofing_admin_host() {
    let relay = Relay::start().await;
    let first = relay.insert_community("reports-a").await;
    let second = relay.insert_community("reports-b").await;
    let first_note = format!("private-report-note-{first}");
    let second_note = format!("private-report-note-{second}");
    let first_message = format!("reported-message-body-{first}");
    let second_message = format!("reported-message-body-{second}");
    relay
        .insert_reported_message(first, &first_message, &first_note)
        .await;
    relay
        .insert_reported_message(second, &second_message, &second_note)
        .await;

    let (status, body) = request(relay.addr, "/api/admin/v1/reports?status=open", "").await;
    assert_unauthorized(
        status,
        &body,
        &[&first_note, &second_note, &first_message, &second_message],
    );

    relay.cleanup(&[first, second]).await;
}

#[tokio::test]
async fn unauthenticated_client_cannot_read_reported_message_by_spoofing_admin_host() {
    let relay = Relay::start().await;
    let community = relay.insert_community("report-detail").await;
    let note = format!("private-report-note-{community}");
    let message = format!("reported-message-body-{community}");
    let report_id = relay
        .insert_reported_message(community, &message, &note)
        .await;

    let stored: Option<String> =
        sqlx::query_scalar("SELECT note FROM moderation_reports WHERE id = $1")
            .bind(report_id)
            .fetch_one(&relay.pool)
            .await
            .expect("report row exists");
    assert_eq!(stored.as_deref(), Some(note.as_str()));

    let (status, body) = request(
        relay.addr,
        &format!("/api/admin/v1/reports/{report_id}"),
        "",
    )
    .await;
    assert_unauthorized(status, &body, &[&note, &message]);

    relay.cleanup(&[community]).await;
}

#[tokio::test]
async fn unauthenticated_client_cannot_list_feedback_by_spoofing_admin_host() {
    let relay = Relay::start().await;
    let first = relay.insert_community("feedback-a").await;
    let second = relay.insert_community("feedback-b").await;
    let first_body = format!("product-feedback-body-{first}");
    let second_body = format!("product-feedback-body-{second}");
    relay.insert_feedback(first, &first_body).await;
    relay.insert_feedback(second, &second_body).await;

    let (status, body) = request(relay.addr, "/api/admin/v1/feedback", "").await;
    assert_unauthorized(status, &body, &[&first_body, &second_body]);

    relay.cleanup(&[first, second]).await;
}

#[tokio::test]
async fn unauthenticated_client_cannot_read_feedback_body_by_spoofing_admin_host() {
    let relay = Relay::start().await;
    let community = relay.insert_community("feedback-detail").await;
    let feedback_body = format!("product-feedback-body-{community}");
    let feedback_id = relay.insert_feedback(community, &feedback_body).await;

    let (status, body) = request(
        relay.addr,
        &format!("/api/admin/v1/feedback/{feedback_id}"),
        "",
    )
    .await;
    assert_unauthorized(status, &body, &[&feedback_body]);

    relay.cleanup(&[community]).await;
}

#[tokio::test]
async fn unauthenticated_client_cannot_read_feedback_attachment_by_spoofing_admin_host() {
    let relay = Relay::start().await;
    let community = relay.insert_community("feedback-attachment").await;
    let feedback_body = format!("product-feedback-body-{community}");
    let feedback_id = relay.insert_feedback(community, &feedback_body).await;
    let sha256 = "ab".repeat(32);

    let (status, body) = request(
        relay.addr,
        &format!("/api/admin/v1/feedback/{feedback_id}/attachments/{sha256}"),
        "",
    )
    .await;
    assert_unauthorized(status, &body, &[&feedback_body]);

    relay.cleanup(&[community]).await;
}

#[tokio::test]
async fn matching_origin_without_operator_credential_cannot_read_reports() {
    let relay = Relay::start().await;
    let community = relay.insert_community("origin").await;
    let note = format!("private-report-note-{community}");
    let message = format!("reported-message-body-{community}");
    relay
        .insert_reported_message(community, &message, &note)
        .await;

    let (status, body) = request(
        relay.addr,
        "/api/admin/v1/reports?status=open",
        &format!("Origin: https://{ADMIN_HOST}\r\n"),
    )
    .await;
    assert_unauthorized(status, &body, &[&note, &message]);

    relay.cleanup(&[community]).await;
}

#[tokio::test]
async fn placeholder_authorization_without_operator_credential_cannot_read_reports() {
    let relay = Relay::start().await;
    let community = relay.insert_community("placeholder-auth").await;
    let note = format!("private-report-note-{community}");
    let message = format!("reported-message-body-{community}");
    relay
        .insert_reported_message(community, &message, &note)
        .await;

    let (status, body) = request(
        relay.addr,
        "/api/admin/v1/reports?status=open",
        &format!("Authorization: {PLACEHOLDER_AUTHORIZATION}\r\n"),
    )
    .await;
    assert_unauthorized(status, &body, &[&note, &message]);

    relay.cleanup(&[community]).await;
}
