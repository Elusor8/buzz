//! Channel membership must hold before a push spends shared git capacity.
//!
//! `POST /git/{owner}/{repo}/git-receive-pack` authenticates the caller, then
//! takes a process-wide git worker and hydrates the named repository from
//! object storage. The pre-receive hook rejects a pusher who is not a member
//! of that repository's channel only after that work. These tests drive the
//! real router, the real NIP-98 extractor, and the real hydrate client against
//! a local object store.
//!
//! Clone and fetch already refuse before that work (`authorize_git_read` on
//! `info/refs` and `git-upload-pack`). This file covers receive-pack, including
//! the `.git` URL alias, a caller who is a member of a different repository,
//! a member removed before the request, an unbound announcement, and a
//! membership revoke that lands after the pointer read has started and before
//! pack bytes are returned. The read routes are asserted only to show they
//! already refuse without a store read.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::Engine;
use buzz_core::CommunityId;
use buzz_db::channel::{ChannelType, ChannelVisibility, MemberRole};
use buzz_relay::api::git::git_router;
use buzz_relay::api::git::manifest::{pointer_key, Manifest, MANIFEST_VERSION};
use buzz_relay::config::Config;
use buzz_relay::state::AppState;
use nostr::{EventBuilder, Keys, Kind, Tag};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;

struct Gate {
    entered: AtomicBool,
    entered_notify: Notify,
    release: Notify,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            entered_notify: Notify::new(),
            release: Notify::new(),
        })
    }

    async fn wait_entered(&self) {
        loop {
            let notified = self.entered_notify.notified();
            if self.entered.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Clone)]
struct Hit {
    method: String,
    key: String,
    bytes: u64,
}

struct Catalog {
    objects: HashMap<String, Vec<u8>>,
    hits: Vec<Hit>,
    blocks: HashMap<String, Arc<Gate>>,
}

impl Catalog {
    fn bytes_for(&self, key: &str) -> u64 {
        self.hits
            .iter()
            .filter(|hit| hit.key == key)
            .map(|hit| hit.bytes)
            .sum()
    }

    fn touched(&self, key: &str) -> bool {
        self.hits.iter().any(|hit| hit.key == key)
    }
}

struct ObjectStore {
    catalog: Arc<Mutex<Catalog>>,
    bucket: String,
    endpoint: String,
}

async fn serve_objects(bucket: &str) -> ObjectStore {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind object store");
    let port = listener.local_addr().expect("object store addr").port();
    let catalog = Arc::new(Mutex::new(Catalog {
        objects: HashMap::new(),
        hits: Vec::new(),
        blocks: HashMap::new(),
    }));
    let serve_catalog = Arc::clone(&catalog);
    let serve_bucket = bucket.to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let catalog = Arc::clone(&serve_catalog);
            let bucket = serve_bucket.clone();
            tokio::spawn(async move {
                let _ = handle_connection(&mut socket, &catalog, &bucket).await;
            });
        }
    });
    ObjectStore {
        catalog,
        bucket: bucket.to_string(),
        endpoint: format!("http://127.0.0.1:{port}"),
    }
}

async fn handle_connection(
    socket: &mut tokio::net::TcpStream,
    catalog: &Arc<Mutex<Catalog>>,
    bucket: &str,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = head.split("\r\n");
        let Some(request_line) = lines.next() else {
            return Ok(());
        };
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let raw_path = parts.next().unwrap_or("/").to_string();
        let mut content_length = 0usize;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        let already = buf.len().saturating_sub(header_end);
        if already < content_length {
            let mut rest = vec![0u8; content_length - already];
            socket.read_exact(&mut rest).await?;
        }
        let consumed = header_end + content_length;
        if buf.len() > consumed {
            buf.drain(..consumed);
        } else {
            buf.clear();
        }

        let key = object_key(&raw_path, bucket);
        let (object, block) = {
            let cat = catalog.lock().expect("catalog");
            (
                cat.objects.get(&key).cloned(),
                cat.blocks.get(&key).cloned(),
            )
        };
        if method == "GET" {
            if let Some(block) = block {
                let wait = block.release.notified();
                block.entered.store(true, Ordering::SeqCst);
                block.entered_notify.notify_waiters();
                wait.await;
            }
        }
        let status = if object.is_some() { 200 } else { 404 };
        let body = if method == "GET" {
            object.clone().unwrap_or_default()
        } else {
            Vec::new()
        };
        {
            let mut cat = catalog.lock().expect("catalog");
            cat.hits.push(Hit {
                method: method.clone(),
                key,
                bytes: if method == "GET" && status == 200 {
                    body.len() as u64
                } else {
                    0
                },
            });
        }
        let length = object.as_ref().map(|b| b.len()).unwrap_or(0);
        let response = format!(
            "HTTP/1.1 {status} {}\r\nContent-Length: {length}\r\nETag: \"obj\"\r\nAccept-Ranges: bytes\r\nConnection: keep-alive\r\n\r\n",
            if status == 200 { "OK" } else { "Not Found" }
        );
        socket.write_all(response.as_bytes()).await?;
        if method != "HEAD" && status == 200 {
            socket.write_all(&body).await?;
        }
        let _ = response;
        if method == "PUT" || method == "POST" {
            // Recorded above; nothing else to persist. Pushes that publish
            // would show up as a non-zero hit on a write method.
        }
    }
}

fn object_key(raw_path: &str, bucket: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let path = percent_decode(path);
    let prefix = format!("/{bucket}/");
    path.strip_prefix(&prefix)
        .unwrap_or(path.trim_start_matches('/'))
        .to_string()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct PublishedRepo {
    pointer: String,
    pack: String,
    pack_len: u64,
}

fn publish(store: &ObjectStore, community: CommunityId, owner: &str, repo: &str) -> PublishedRepo {
    let pack_bytes = format!("pack-bytes-{owner}-{repo}").into_bytes();
    let pack_digest = hex::encode(Sha256::digest(&pack_bytes));
    let pack = format!("packs/{pack_digest}");
    let mut refs = std::collections::BTreeMap::new();
    refs.insert(
        "refs/heads/main".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        head: "refs/heads/main".to_string(),
        refs,
        packs: vec![pack.clone()],
        parent: None,
    };
    manifest.validate().expect("manifest");
    let manifest_bytes = manifest.canonical_bytes().expect("manifest bytes");
    let manifest_digest = hex::encode(Sha256::digest(&manifest_bytes));
    let pointer = pointer_key(community, owner, repo);
    let mut cat = store.catalog.lock().expect("catalog");
    cat.objects
        .insert(pointer.clone(), manifest_digest.clone().into_bytes());
    cat.objects
        .insert(format!("manifests/{manifest_digest}"), manifest_bytes);
    cat.objects.insert(pack.clone(), pack_bytes);
    let pack_len = cat.objects.get(&pack).expect("pack").len() as u64;
    PublishedRepo {
        pointer,
        pack,
        pack_len,
    }
}

struct Fixture {
    state: Arc<AppState>,
    store: ObjectStore,
    community: CommunityId,
    host: String,
    channel: uuid::Uuid,
    owner: Keys,
    owner_hex: String,
    repo: String,
}

async fn migrated_db() -> buzz_db::Db {
    static ONCE: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.expect("postgres");
    let db = buzz_db::Db::from_pool(pool);
    ONCE.get_or_init(|| async {
        db.migrate().await.expect("migrate");
    })
    .await;
    db
}

async fn fixture(require_relay_membership: bool, workers: usize) -> Fixture {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let db = migrated_db().await;
    let host = format!("{}.example", uuid::Uuid::new_v4().simple());
    let community = db
        .ensure_configured_community(&host)
        .await
        .expect("community")
        .id;
    let store = serve_objects("gitbucket").await;
    let scratch = tempfile::tempdir().expect("scratch");
    std::fs::create_dir_all(scratch.path().join("cache")).expect("cache dir");

    let mut config = Config::from_env().expect("config");
    config.database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    config.redis_url = "redis://127.0.0.1:6379".to_string();
    config.relay_url = "http://relay.example".to_string();
    config.require_relay_membership = require_relay_membership;
    config.git_max_concurrent_ops = workers;
    config.git_repo_path = scratch.path().to_path_buf();
    config.git_pack_cache_path = scratch.path().join("cache");
    config.media.s3_endpoint = store.endpoint.clone();
    config.media.s3_bucket = store.bucket.clone();
    config.media.s3_addressing_style = buzz_media::config::S3AddressingStyle::Path;
    // Keep the scratch directory alive for the process. The path is copied
    // into config; the tempdir must not drop at the end of this function.
    std::mem::forget(scratch);

    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .expect("state pool");
    let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
        .create_pool(Some(deadpool_redis::Runtime::Tokio1))
        .expect("redis pool");
    let pubsub = Arc::new(
        buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
            .await
            .expect("pubsub"),
    );
    let auth = buzz_auth::AuthService::new(config.auth.clone());
    let media = buzz_media::MediaStorage::new(&config.media).expect("media");
    let (state, _audit) = AppState::new(
        config,
        db.clone(),
        redis_pool,
        buzz_audit::AuditService::new(pool.clone()),
        pubsub,
        auth,
        buzz_search::SearchService::new(pool),
        Arc::new(buzz_workflow::WorkflowEngine::new(
            db.clone(),
            buzz_workflow::WorkflowConfig::default(),
        )),
        Keys::generate(),
        media,
    );

    let owner = Keys::generate();
    let owner_hex = owner.public_key().to_hex();
    let creator = Keys::generate();
    db.ensure_user(community, &creator.public_key().to_bytes())
        .await
        .expect("creator");
    db.ensure_user(community, &owner.public_key().to_bytes())
        .await
        .expect("owner user");
    let channel = uuid::Uuid::new_v4();
    db.create_channel_with_id(
        community,
        channel,
        &format!("ch-{}", channel.simple()),
        ChannelType::Stream,
        ChannelVisibility::Open,
        None,
        &creator.public_key().to_bytes(),
        None,
    )
    .await
    .expect("channel");
    let repo = format!("repo{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    announce(&db, community, &owner, &repo, Some(channel)).await;

    // Rebuild media client inside the state that was constructed above.
    // `AppState::new` already consumed `config` after the endpoint assignment.
    let state = Arc::new(state);
    Fixture {
        state,
        store,
        community,
        host,
        channel,
        owner,
        owner_hex,
        repo,
    }
}

async fn announce(
    db: &buzz_db::Db,
    community: CommunityId,
    owner: &Keys,
    repo: &str,
    channel: Option<uuid::Uuid>,
) {
    let mut tags = vec![Tag::parse(["d", repo]).expect("d tag")];
    if let Some(channel) = channel {
        tags.push(Tag::parse(["buzz-channel", &channel.to_string()]).expect("channel tag"));
    }
    let event = EventBuilder::new(Kind::Custom(30617), "")
        .tags(tags)
        .sign_with_keys(owner)
        .expect("sign announcement");
    db.insert_event(community, &event, None)
        .await
        .expect("insert announcement");
}

async fn admit_relay_member(fix: &Fixture, keys: &Keys) {
    fix.state
        .db
        .add_relay_member(fix.community, &keys.public_key().to_hex(), "member", None)
        .await
        .expect("relay member");
}

async fn join_channel(fix: &Fixture, keys: &Keys) {
    fix.state
        .db
        .ensure_user(fix.community, &keys.public_key().to_bytes())
        .await
        .expect("user");
    fix.state
        .db
        .add_member(
            fix.community,
            fix.channel,
            &keys.public_key().to_bytes(),
            MemberRole::Member,
            None,
        )
        .await
        .expect("channel member");
}

fn nip98(keys: &Keys, host: &str, owner: &str, repo: &str) -> String {
    let url = format!("http://{host}/git/{owner}/{repo}");
    let event = EventBuilder::new(Kind::HttpAuth, "")
        .tags(vec![
            Tag::parse(["u", &url]).expect("u"),
            Tag::parse(["method", "POST"]).expect("method"),
        ])
        .sign_with_keys(keys)
        .expect("sign nip98");
    let json = serde_json::to_string(&event).expect("json");
    base64::engine::general_purpose::STANDARD.encode(json)
}

async fn post_receive_pack(
    fix: &Fixture,
    keys: &Keys,
    repo_url_name: &str,
) -> axum::response::Response {
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/git/{}/{repo_url_name}/git-receive-pack",
            fix.owner_hex
        ))
        .header(header::HOST, &fix.host)
        .header(
            header::AUTHORIZATION,
            format!(
                "Nostr {}",
                nip98(keys, &fix.host, &fix.owner_hex, repo_url_name)
            ),
        )
        .body(Body::empty())
        .expect("request");
    git_router(Arc::clone(&fix.state))
        .oneshot(request)
        .await
        .expect("router")
}

async fn body_string(response: axum::response::Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn assert_no_repository_io(fix: &Fixture, published: &PublishedRepo, status: StatusCode) {
    let cat = fix.store.catalog.lock().expect("catalog");
    let hits: Vec<String> = cat
        .hits
        .iter()
        .map(|hit| format!("{} {} ({} bytes)", hit.method, hit.key, hit.bytes))
        .collect();
    assert!(
        !cat.touched(&published.pointer),
        "refused push read the repository pointer before denial, status {status}, store calls {hits:?}"
    );
    assert_eq!(
        cat.bytes_for(&published.pack),
        0,
        "refused push downloaded pack bytes before denial, status {status}, store calls {hits:?}"
    );
    assert!(
        cat.hits
            .iter()
            .all(|hit| hit.method != "PUT" && hit.method != "POST"),
        "refused push wrote repository state, status {status}, store calls {hits:?}"
    );
    assert!(
        status.is_client_error(),
        "a caller who cannot push must be refused before git runs, status {status}, store calls {hits:?}"
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn channel_member_push_reaches_the_named_repository_only() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let other = format!("other{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    announce(
        &fix.state.db,
        fix.community,
        &fix.owner,
        &other,
        Some(fix.channel),
    )
    .await;
    let other_pub = publish(&fix.store, fix.community, &fix.owner_hex, &other);

    let member = Keys::generate();
    admit_relay_member(&fix, &member).await;
    join_channel(&fix, &member).await;

    let response = post_receive_pack(&fix, &member, &fix.repo).await;
    let (status, _) = body_string(response).await;
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(
        cat.bytes_for(&published.pointer) > 0,
        "a channel member's push must hydrate the repository named in the request, status {status}"
    );
    assert!(
        !cat.touched(&other_pub.pointer),
        "authorizing one repository must not read a different repository"
    );
    assert!(
        cat.bytes_for(&published.pack) >= published.pack_len,
        "hydration of an authorized repository includes its pack"
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn relay_member_outside_the_channel_does_not_spend_push_work() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let stranger = Keys::generate();
    admit_relay_member(&fix, &stranger).await;

    let response = post_receive_pack(&fix, &stranger, &fix.repo).await;
    let (status, _) = body_string(response).await;
    assert_no_repository_io(&fix, &published, status);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn open_relay_stranger_does_not_spend_push_work() {
    // Shipped default: relay membership is not required. Any key that can
    // sign a repository URL is past GitAuth.
    let fix = fixture(false, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let stranger = Keys::generate();

    let response = post_receive_pack(&fix, &stranger, &fix.repo).await;
    let (status, _) = body_string(response).await;
    assert_no_repository_io(&fix, &published, status);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn member_of_another_channel_does_not_hydrate_the_target() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);

    let elsewhere = uuid::Uuid::new_v4();
    let attacker = Keys::generate();
    admit_relay_member(&fix, &attacker).await;
    fix.state
        .db
        .ensure_user(fix.community, &attacker.public_key().to_bytes())
        .await
        .expect("user");
    let creator = Keys::generate();
    fix.state
        .db
        .ensure_user(fix.community, &creator.public_key().to_bytes())
        .await
        .expect("creator");
    fix.state
        .db
        .create_channel_with_id(
            fix.community,
            elsewhere,
            &format!("else-{}", elsewhere.simple()),
            ChannelType::Stream,
            ChannelVisibility::Open,
            None,
            &creator.public_key().to_bytes(),
            None,
        )
        .await
        .expect("other channel");
    fix.state
        .db
        .add_member(
            fix.community,
            elsewhere,
            &attacker.public_key().to_bytes(),
            MemberRole::Member,
            None,
        )
        .await
        .expect("other membership");
    let other_repo = format!("mine{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    announce(
        &fix.state.db,
        fix.community,
        &fix.owner,
        &other_repo,
        Some(elsewhere),
    )
    .await;
    let _mine = publish(&fix.store, fix.community, &fix.owner_hex, &other_repo);

    let response = post_receive_pack(&fix, &attacker, &fix.repo).await;
    let (status, _) = body_string(response).await;
    assert_no_repository_io(&fix, &published, status);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn removed_member_does_not_spend_push_work() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let member = Keys::generate();
    admit_relay_member(&fix, &member).await;
    join_channel(&fix, &member).await;
    let pk = member.public_key().to_bytes();
    fix.state
        .db
        .remove_member(fix.community, fix.channel, &pk, &pk)
        .await
        .expect("remove");

    let response = post_receive_pack(&fix, &member, &fix.repo).await;
    let (status, _) = body_string(response).await;
    assert_no_repository_io(&fix, &published, status);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn dot_git_alias_authorizes_the_repository_that_is_hydrated() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let member = Keys::generate();
    admit_relay_member(&fix, &member).await;
    join_channel(&fix, &member).await;
    let alias = format!("{}.git", fix.repo);

    let allowed = post_receive_pack(&fix, &member, &alias).await;
    let (status, _) = body_string(allowed).await;
    {
        let cat = fix.store.catalog.lock().expect("catalog");
        assert!(
            cat.bytes_for(&published.pointer) > 0,
            "membership in the canonical repository must cover its .git URL, status {status}"
        );
    }
    // Drop recorded hits so the non-member assertion is about this request.
    fix.store.catalog.lock().expect("catalog").hits.clear();

    let stranger = Keys::generate();
    admit_relay_member(&fix, &stranger).await;
    let denied = post_receive_pack(&fix, &stranger, &alias).await;
    let (status, _) = body_string(denied).await;
    assert_no_repository_io(&fix, &published, status);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn unbound_author_is_told_apart_from_everyone_else_without_hydration() {
    let fix = fixture(true, 4).await;
    let repo = format!("free{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    announce(&fix.state.db, fix.community, &fix.owner, &repo, None).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &repo);
    admit_relay_member(&fix, &fix.owner).await;
    let stranger = Keys::generate();
    admit_relay_member(&fix, &stranger).await;

    let author = post_receive_pack(&fix, &fix.owner, &repo).await;
    let (author_status, author_body) = body_string(author).await;
    let stranger_resp = post_receive_pack(&fix, &stranger, &repo).await;
    let (stranger_status, stranger_body) = body_string(stranger_resp).await;

    assert_no_repository_io(&fix, &published, author_status);
    assert!(
        stranger_status.is_client_error(),
        "non-author of an unbound repository must be refused, status {stranger_status}"
    );
    assert_ne!(
        author_body, stranger_body,
        "the announcement author is the only caller who can be told how to bind an unbound repository"
    );
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(!cat.touched(&published.pointer));
    assert_eq!(cat.bytes_for(&published.pack), 0);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn unauthorized_push_does_not_hold_the_only_git_worker() {
    let fix = fixture(true, 1).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let stranger = Keys::generate();
    admit_relay_member(&fix, &stranger).await;
    let gate = Gate::new();
    fix.store
        .catalog
        .lock()
        .expect("catalog")
        .blocks
        .insert(published.pointer.clone(), Arc::clone(&gate));

    let state = Arc::clone(&fix.state);
    let caller = stranger.clone();
    let host_fix = FixtureRef {
        state: Arc::clone(&fix.state),
        host: fix.host.clone(),
        owner_hex: fix.owner_hex.clone(),
        repo: fix.repo.clone(),
    };
    let mut request =
        tokio::spawn(
            async move { post_receive_pack_parts(&host_fix, &caller, &host_fix.repo).await },
        );

    let finished = tokio::select! {
        _ = gate.wait_entered() => None,
        result = &mut request => Some(result),
    };
    let (status, _) = if let Some(result) = finished {
        result.expect("push task")
    } else {
        let worker_free = state.git_semaphore.available_permits() > 0;
        gate.release.notify_waiters();
        let _ = request.await;
        assert!(
            worker_free,
            "an unauthorized push held the only git worker while object storage was read"
        );
        panic!("unauthorized push reached object storage");
    };
    assert!(
        status.is_client_error(),
        "unauthorized push must be refused without waiting for a worker, status {status}"
    );
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(!cat.touched(&published.pointer));
    assert_eq!(cat.bytes_for(&published.pack), 0);
    assert!(
        state.git_semaphore.available_permits() >= 1,
        "refusing the push must leave the git worker free for other members"
    );
}

struct FixtureRef {
    state: Arc<AppState>,
    host: String,
    owner_hex: String,
    repo: String,
}

async fn post_receive_pack_parts(
    fix: &FixtureRef,
    keys: &Keys,
    repo_url_name: &str,
) -> (StatusCode, String) {
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/git/{}/{repo_url_name}/git-receive-pack",
            fix.owner_hex
        ))
        .header(header::HOST, &fix.host)
        .header(
            header::AUTHORIZATION,
            format!(
                "Nostr {}",
                nip98(keys, &fix.host, &fix.owner_hex, repo_url_name)
            ),
        )
        .body(Body::empty())
        .expect("request");
    let response = git_router(Arc::clone(&fix.state))
        .oneshot(request)
        .await
        .expect("router");
    body_string(response).await
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn membership_revoked_during_pointer_read_downloads_no_pack() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let member = Keys::generate();
    admit_relay_member(&fix, &member).await;
    join_channel(&fix, &member).await;
    let gate = Gate::new();
    fix.store
        .catalog
        .lock()
        .expect("catalog")
        .blocks
        .insert(published.pointer.clone(), Arc::clone(&gate));

    let db = fix.state.db.clone();
    let community = fix.community;
    let channel = fix.channel;
    let pubkey = member.public_key().to_bytes();
    let revoke_gate = Arc::clone(&gate);
    let revoker = tokio::spawn(async move {
        revoke_gate.wait_entered().await;
        db.remove_member(community, channel, &pubkey, &pubkey)
            .await
            .expect("revoke during read");
        let role = db
            .get_member_role(community, channel, &pubkey)
            .await
            .expect("role");
        assert!(
            role.is_none(),
            "membership must be gone before the read continues"
        );
        revoke_gate.release.notify_waiters();
    });

    let response = tokio::time::timeout(
        Duration::from_secs(20),
        post_receive_pack(&fix, &member, &fix.repo),
    )
    .await
    .expect("push did not finish after the pointer read was released");
    revoker.await.expect("revoker");
    let (status, _) = body_string(response).await;
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(
        gate.entered.load(Ordering::SeqCst),
        "a member's push must reach the repository that was authorized at the start"
    );
    assert_eq!(
        cat.bytes_for(&published.pack),
        0,
        "pack bytes were downloaded after channel membership was revoked, status {status}"
    );
    assert!(
        cat.hits
            .iter()
            .all(|hit| hit.method != "PUT" && hit.method != "POST"),
        "a push whose caller lost membership must not publish, status {status}"
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn closed_relay_non_member_never_reaches_the_repository() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let outsider = Keys::generate();
    let response = post_receive_pack(&fix, &outsider, &fix.repo).await;
    let (status, _) = body_string(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(!cat.touched(&published.pointer));
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn upload_and_advertisement_already_refuse_before_hydration() {
    let fix = fixture(true, 4).await;
    let published = publish(&fix.store, fix.community, &fix.owner_hex, &fix.repo);
    let stranger = Keys::generate();
    admit_relay_member(&fix, &stranger).await;

    let upload = Request::builder()
        .method("POST")
        .uri(format!(
            "/git/{}/{}/git-upload-pack",
            fix.owner_hex, fix.repo
        ))
        .header(header::HOST, &fix.host)
        .header(
            header::AUTHORIZATION,
            format!(
                "Nostr {}",
                nip98(&stranger, &fix.host, &fix.owner_hex, &fix.repo)
            ),
        )
        .body(Body::empty())
        .expect("upload");
    let upload_status = git_router(Arc::clone(&fix.state))
        .oneshot(upload)
        .await
        .expect("upload router")
        .status();

    let advert = Request::builder()
        .method("GET")
        .uri(format!(
            "/git/{}/{}/info/refs?service=git-receive-pack",
            fix.owner_hex, fix.repo
        ))
        .header(header::HOST, &fix.host)
        .header(
            header::AUTHORIZATION,
            format!(
                "Nostr {}",
                nip98(&stranger, &fix.host, &fix.owner_hex, &fix.repo)
            ),
        )
        .body(Body::empty())
        .expect("advert");
    let advert_status = git_router(Arc::clone(&fix.state))
        .oneshot(advert)
        .await
        .expect("advert router")
        .status();

    assert!(upload_status.is_client_error(), "{upload_status}");
    assert!(advert_status.is_client_error(), "{advert_status}");
    let cat = fix.store.catalog.lock().expect("catalog");
    assert!(!cat.touched(&published.pointer));
    assert_eq!(cat.bytes_for(&published.pack), 0);
}
