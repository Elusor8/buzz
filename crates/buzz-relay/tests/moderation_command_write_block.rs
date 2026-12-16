//! Timed-out and banned members must not be able to run command kinds.
//!
//! Command kinds are dispatched from `ingest_event` before the community
//! write block. A timeout is supposed to stop content writes while the
//! socket stays open, and that same write block is the backstop when a ban's
//! live disconnect is missed. These tests submit signed commands through
//! `ingest_event` — the function both the WebSocket EVENT handler and
//! `POST /events` call after authentication — and require the write block to
//! refuse them without creating a DM, workflow, run, or approval decision.
//!
//! Moderation commands stay available to a timed-out admin so a timeout can
//! still be lifted. A banned admin is still refused.
//!
//! Requires Postgres (migrations are applied by the test) and Redis:
//!
//! ```text
//! DATABASE_URL=postgres:///buzz?host=/var/run/postgresql&user=ubuntu \
//! REDIS_URL=redis://127.0.0.1:6379 \
//! cargo test -p buzz-relay --test moderation_command_write_block -- --ignored --nocapture
//! ```

use std::sync::Arc;

use buzz_auth::Scope;
use buzz_core::kind::{
    KIND_APPROVAL_DENY, KIND_APPROVAL_GRANT, KIND_DM_ADD_MEMBER, KIND_DM_HIDE, KIND_DM_OPEN,
    KIND_MODERATION_UNTIMEOUT, KIND_STREAM_MESSAGE, KIND_WORKFLOW_DEF, KIND_WORKFLOW_TRIGGER,
};
use buzz_core::tenant::TenantContext;
use buzz_db::workflow::{ApprovalStatus, CreateApprovalParams};
use buzz_db::Db;
use buzz_relay::handlers::ingest::{
    ingest_event, HttpAuthMethod, IngestAuth, IngestError, IngestResult,
};
use buzz_relay::workflow_sink::RelayActionSink;
use buzz_relay::AppState;
use buzz_workflow::WorkflowEngine;
use chrono::{Duration, Utc};
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const SEEDED_WORKFLOW_NAME: &str = "Seeded";
const RENAMED_WORKFLOW_NAME: &str = "Renamed while restricted";

const SEEDED_WORKFLOW_YAML: &str = "\
name: Seeded
trigger:
  on: message_posted
steps:
  - id: post
    action: send_message
    text: restricted-member-must-not-post
";

const WEBHOOK_WORKFLOW_YAML: &str = "\
name: Webhook install
trigger:
  on: message_posted
steps:
  - id: hook
    action: call_webhook
    url: https://example.com/hook
    method: POST
";

#[derive(Clone, Copy)]
enum Transport {
    /// Already-authenticated WebSocket, the path a timeout keeps open and a
    /// missed ban disconnect leaves open.
    Socket,
    /// `POST /events` after NIP-98 verification. That door does not consult
    /// ban state before `ingest_event`.
    Http,
}

impl Transport {
    fn all() -> [Self; 2] {
        [Self::Socket, Self::Http]
    }

    fn label(self) -> &'static str {
        match self {
            Self::Socket => "websocket",
            Self::Http => "http",
        }
    }
}

struct Env {
    state: Arc<AppState>,
    tenant: TenantContext,
    pool: PgPool,
}

struct Actor {
    keys: Keys,
    channel_id: Uuid,
    workflow_id: Uuid,
    hide_dm: Uuid,
    add_dm: Uuid,
    add_target: Keys,
    open_target: Keys,
    proof_peer: Keys,
    grant_token: String,
    deny_token: String,
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must name the test Postgres")
}

fn sign(keys: &Keys, kind: u32, content: &str, tags: Vec<Tag>) -> Event {
    EventBuilder::new(Kind::Custom(kind as u16), content)
        .tags(tags)
        .sign_with_keys(keys)
        .expect("sign event")
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts.iter().copied()).expect("tag")
}

fn auth_for(keys: &Keys, transport: Transport) -> IngestAuth {
    let pubkey = keys.public_key();
    let scopes = Scope::all_known();
    match transport {
        Transport::Http => IngestAuth::Http {
            pubkey,
            scopes,
            auth_method: HttpAuthMethod::Nip98,
        },
        Transport::Socket => IngestAuth::Nip42 {
            pubkey,
            scopes,
            channel_ids: None,
            conn_id: Uuid::new_v4(),
        },
    }
}

async fn submit(
    env: &Env,
    keys: &Keys,
    event: Event,
    transport: Transport,
) -> Result<IngestResult, IngestError> {
    ingest_event(&env.state, &env.tenant, event, auth_for(keys, transport)).await
}

async fn build_env() -> Env {
    let database_url = database_url();
    let mut config = buzz_relay::Config::from_env().expect("config from env");
    config.database_url = database_url.clone();
    if std::env::var("REDIS_URL").is_err() {
        config.redis_url = "redis://127.0.0.1:6379".to_string();
    }

    let pool = PgPool::connect(&database_url)
        .await
        .expect("connect Postgres");
    let db = Db::from_pool(pool.clone());
    db.migrate().await.expect("apply migrations");

    let host = format!("mod-write-block-{}.test", Uuid::new_v4().simple());
    config.relay_url = format!("wss://{host}");
    let record = db
        .ensure_configured_community(&host)
        .await
        .expect("community");
    let tenant = TenantContext::resolved(record.id, host);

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
    let search = buzz_search::SearchService::new(pool.clone());
    let workflow_engine = Arc::new(WorkflowEngine::new(
        db.clone(),
        buzz_workflow::WorkflowConfig::default(),
    ));
    let media_storage = buzz_media::MediaStorage::new(&config.media).expect("media storage");
    let (state, _audit_shutdown) = AppState::new(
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
    let state = Arc::new(state);
    state
        .workflow_engine
        .set_action_sink(Arc::new(RelayActionSink::new(&state)));
    Env {
        state,
        tenant,
        pool,
    }
}

async fn ensure_user(env: &Env, keys: &Keys) {
    env.state
        .db
        .ensure_user(env.tenant.community(), &keys.public_key().to_bytes())
        .await
        .expect("ensure user");
}

fn canonical_workflow(yaml: &str) -> (String, Vec<u8>) {
    let (_def, json) = WorkflowEngine::parse_yaml(yaml).expect("workflow yaml");
    let hash = Sha256::digest(json.as_bytes()).to_vec();
    (json, hash)
}

async fn seed_workflow(env: &Env, owner: &Keys, channel_id: Uuid) -> Uuid {
    let (json, hash) = canonical_workflow(SEEDED_WORKFLOW_YAML);
    env.state
        .db
        .create_workflow(
            env.tenant.community(),
            Some(channel_id),
            &owner.public_key().to_bytes(),
            SEEDED_WORKFLOW_NAME,
            &json,
            &hash,
        )
        .await
        .expect("seed workflow")
}

async fn seed_approval(env: &Env, workflow_id: Uuid, run_id: Uuid, approver_spec: &str) -> String {
    let token = format!("approval-{}", Uuid::new_v4().simple());
    env.state
        .db
        .create_approval(CreateApprovalParams {
            community_id: env.tenant.community(),
            token: &token,
            workflow_id,
            run_id,
            step_id: "gate",
            step_index: 0,
            approver_spec,
            expires_at: Utc::now() + Duration::hours(2),
        })
        .await
        .expect("seed approval");
    token
}

async fn open_dm_row(env: &Env, left: &Keys, right: &Keys) -> Uuid {
    let left_bytes = left.public_key().to_bytes();
    let right_bytes = right.public_key().to_bytes();
    let (channel, created) = env
        .state
        .db
        .open_dm(
            env.tenant.community(),
            &[left_bytes.as_slice(), right_bytes.as_slice()],
            left_bytes.as_slice(),
        )
        .await
        .expect("open dm row");
    assert!(created, "DM fixture must be a new conversation");
    channel.id
}

async fn prepare_actor(env: &Env) -> Actor {
    let keys = Keys::generate();
    ensure_user(env, &keys).await;
    let channel = env
        .state
        .db
        .create_channel(
            env.tenant.community(),
            &format!("ch-{}", Uuid::new_v4().simple()),
            buzz_db::channel::ChannelType::Stream,
            buzz_db::channel::ChannelVisibility::Open,
            None,
            &keys.public_key().to_bytes(),
            None,
        )
        .await
        .expect("channel");
    let workflow_id = seed_workflow(env, &keys, channel.id).await;
    let run_id = env
        .state
        .db
        .create_workflow_run(env.tenant.community(), workflow_id, None, None)
        .await
        .expect("seed run");
    let grant_token = seed_approval(env, workflow_id, run_id, &keys.public_key().to_hex()).await;
    let deny_run = env
        .state
        .db
        .create_workflow_run(env.tenant.community(), workflow_id, None, None)
        .await
        .expect("seed deny run");
    let deny_token = seed_approval(env, workflow_id, deny_run, &keys.public_key().to_hex()).await;

    let add_target = Keys::generate();
    let open_target = Keys::generate();
    let proof_peer = Keys::generate();
    let hide_peer = Keys::generate();
    let add_peer = Keys::generate();
    for peer in [
        &add_target,
        &open_target,
        &proof_peer,
        &hide_peer,
        &add_peer,
    ] {
        ensure_user(env, peer).await;
    }
    let hide_dm = open_dm_row(env, &keys, &hide_peer).await;
    let add_dm = open_dm_row(env, &keys, &add_peer).await;

    Actor {
        keys,
        channel_id: channel.id,
        workflow_id,
        hide_dm,
        add_dm,
        add_target,
        open_target,
        proof_peer,
        grant_token,
        deny_token,
    }
}

fn message_event(actor: &Actor) -> Event {
    // A fresh id every call. Repeating the same content in the same second
    // would reuse the pre-restriction event and look like the write block stored it.
    let content = format!("hello {}", Uuid::new_v4().simple());
    sign(
        &actor.keys,
        KIND_STREAM_MESSAGE,
        &content,
        vec![tag(&["h", &actor.channel_id.to_string()])],
    )
}

fn dm_open_event(actor: &Actor, peer: &Keys) -> Event {
    sign(
        &actor.keys,
        KIND_DM_OPEN,
        "",
        vec![tag(&["p", &peer.public_key().to_hex()])],
    )
}

fn dm_add_event(actor: &Actor) -> Event {
    sign(
        &actor.keys,
        KIND_DM_ADD_MEMBER,
        "",
        vec![
            tag(&["h", &actor.add_dm.to_string()]),
            tag(&["p", &actor.add_target.public_key().to_hex()]),
        ],
    )
}

fn dm_hide_event(actor: &Actor) -> Event {
    sign(
        &actor.keys,
        KIND_DM_HIDE,
        "",
        vec![tag(&["h", &actor.hide_dm.to_string()])],
    )
}

fn workflow_def_event(actor: &Actor, workflow_id: Uuid, yaml: &str, name: &str) -> Event {
    sign(
        &actor.keys,
        KIND_WORKFLOW_DEF,
        yaml,
        vec![
            tag(&["h", &actor.channel_id.to_string()]),
            tag(&["d", &workflow_id.to_string()]),
            tag(&["name", name]),
        ],
    )
}

fn workflow_trigger_event(actor: &Actor) -> Event {
    sign(
        &actor.keys,
        KIND_WORKFLOW_TRIGGER,
        "",
        vec![tag(&["d", &actor.workflow_id.to_string()])],
    )
}

fn approval_event(actor: &Actor, kind: u32, token: &str) -> Event {
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    sign(&actor.keys, kind, "", vec![tag(&["d", &hash])])
}

async fn shares_dm(env: &Env, left: &Keys, right: &Keys) -> bool {
    let count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM channels c
        JOIN channel_members ma
          ON ma.community_id = c.community_id AND ma.channel_id = c.id
        JOIN channel_members mb
          ON mb.community_id = c.community_id AND mb.channel_id = c.id
        WHERE c.community_id = $1
          AND c.channel_type::text = 'dm'
          AND ma.pubkey = $2
          AND mb.pubkey = $3
          AND ma.removed_at IS NULL
          AND mb.removed_at IS NULL
        "#,
    )
    .bind(env.tenant.community().as_uuid())
    .bind(left.public_key().to_bytes().to_vec())
    .bind(right.public_key().to_bytes().to_vec())
    .fetch_one(&env.pool)
    .await
    .expect("count shared DMs");
    count > 0
}

async fn dm_hidden(env: &Env, channel_id: Uuid, keys: &Keys) -> bool {
    let hidden: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT hidden_at
        FROM channel_members
        WHERE community_id = $1 AND channel_id = $2 AND pubkey = $3
        "#,
    )
    .bind(env.tenant.community().as_uuid())
    .bind(channel_id)
    .bind(keys.public_key().to_bytes().to_vec())
    .fetch_one(&env.pool)
    .await
    .expect("read hidden_at");
    hidden.is_some()
}

async fn run_count(env: &Env, workflow_id: Uuid) -> i64 {
    sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint
        FROM workflow_runs
        WHERE community_id = $1 AND workflow_id = $2
        "#,
    )
    .bind(env.tenant.community().as_uuid())
    .bind(workflow_id)
    .fetch_one(&env.pool)
    .await
    .expect("count workflow runs")
}

async fn approval_status(env: &Env, token: &str) -> ApprovalStatus {
    env.state
        .db
        .get_approval(env.tenant.community(), token)
        .await
        .expect("approval row")
        .status
}

async fn workflow_name(env: &Env, workflow_id: Uuid) -> String {
    env.state
        .db
        .get_workflow(env.tenant.community(), workflow_id)
        .await
        .expect("workflow row")
        .name
}

async fn event_stored(env: &Env, event: &Event) -> bool {
    env.state
        .db
        .get_event_by_id(env.tenant.community(), event.id.as_bytes())
        .await
        .expect("event lookup")
        .is_some()
}

fn assert_refused(label: &str, result: Result<IngestResult, IngestError>) {
    match result {
        Ok(result) if result.accepted => {
            panic!("{label} was accepted ({})", result.message);
        }
        Ok(_) | Err(_) => {}
    }
}

async fn assert_command_refused(env: &Env, label: &str, keys: &Keys, event: Event) {
    for transport in Transport::all() {
        let event_id = event.id;
        let result = submit(env, keys, event.clone(), transport).await;
        assert!(
            !event_stored(env, &event).await,
            "{label} via {} stored the command event {event_id}",
            transport.label()
        );
        assert_refused(&format!("{label} via {}", transport.label()), result);
    }
}

async fn prove_commands_work_before_restriction(env: &Env, actor: &Actor) {
    let message = message_event(actor);
    let stored = submit(env, &actor.keys, message.clone(), Transport::Socket)
        .await
        .expect("unrestricted member message");
    assert!(
        stored.accepted,
        "unrestricted member message was not accepted"
    );
    assert!(
        event_stored(env, &message).await,
        "unrestricted member message was not stored"
    );

    let opened = dm_open_event(actor, &actor.proof_peer);
    let stored = submit(env, &actor.keys, opened, Transport::Http)
        .await
        .expect("unrestricted DM open");
    assert!(stored.accepted, "unrestricted DM open was not accepted");
    assert!(
        shares_dm(env, &actor.keys, &actor.proof_peer).await,
        "unrestricted DM open did not create the conversation"
    );
}

async fn refuse_ordinary_message(env: &Env, actor: &Actor, label: &str) {
    for transport in Transport::all() {
        let message = message_event(actor);
        let result = submit(env, &actor.keys, message.clone(), transport).await;
        assert!(
            !event_stored(env, &message).await,
            "{label} ordinary message was stored via {}",
            transport.label()
        );
        assert_refused(
            &format!("{label} ordinary message via {}", transport.label()),
            result,
        );
    }
}

async fn refuse_command_effects(env: &Env, actor: &Actor, label: &str) {
    let runs_before = run_count(env, actor.workflow_id).await;
    let new_workflow_id = Uuid::new_v4();

    assert_command_refused(
        env,
        &format!("{label} DM open"),
        &actor.keys,
        dm_open_event(actor, &actor.open_target),
    )
    .await;
    assert!(
        !shares_dm(env, &actor.keys, &actor.open_target).await,
        "{label} opened a DM"
    );

    assert_command_refused(
        env,
        &format!("{label} DM add-member"),
        &actor.keys,
        dm_add_event(actor),
    )
    .await;
    assert!(
        !shares_dm(env, &actor.keys, &actor.add_target).await,
        "{label} expanded a DM"
    );

    assert_command_refused(
        env,
        &format!("{label} DM hide"),
        &actor.keys,
        dm_hide_event(actor),
    )
    .await;
    assert!(
        !dm_hidden(env, actor.hide_dm, &actor.keys).await,
        "{label} hid a DM"
    );

    assert_command_refused(
        env,
        &format!("{label} workflow save"),
        &actor.keys,
        workflow_def_event(
            actor,
            new_workflow_id,
            WEBHOOK_WORKFLOW_YAML,
            "Webhook install",
        ),
    )
    .await;
    assert!(
        matches!(
            env.state
                .db
                .get_workflow(env.tenant.community(), new_workflow_id)
                .await,
            Err(buzz_db::DbError::NotFound(_))
        ),
        "{label} saved a workflow that can call a webhook"
    );

    assert_command_refused(
        env,
        &format!("{label} workflow rename"),
        &actor.keys,
        workflow_def_event(
            actor,
            actor.workflow_id,
            SEEDED_WORKFLOW_YAML,
            RENAMED_WORKFLOW_NAME,
        ),
    )
    .await;
    assert_eq!(
        workflow_name(env, actor.workflow_id).await,
        SEEDED_WORKFLOW_NAME,
        "{label} rewrote a workflow they own"
    );

    assert_command_refused(
        env,
        &format!("{label} workflow trigger"),
        &actor.keys,
        workflow_trigger_event(actor),
    )
    .await;
    assert_eq!(
        run_count(env, actor.workflow_id).await,
        runs_before,
        "{label} started a workflow run"
    );

    assert_command_refused(
        env,
        &format!("{label} approval grant"),
        &actor.keys,
        approval_event(actor, KIND_APPROVAL_GRANT, &actor.grant_token),
    )
    .await;
    assert_eq!(
        approval_status(env, &actor.grant_token).await,
        ApprovalStatus::Pending,
        "{label} granted an approval"
    );

    assert_command_refused(
        env,
        &format!("{label} approval deny"),
        &actor.keys,
        approval_event(actor, KIND_APPROVAL_DENY, &actor.deny_token),
    )
    .await;
    assert_eq!(
        approval_status(env, &actor.deny_token).await,
        ApprovalStatus::Pending,
        "{label} denied an approval"
    );
}

async fn clear_member_commands_succeed(env: &Env, actor: &Actor, any_token: &str) {
    let transport = Transport::Socket;

    let opened = dm_open_event(actor, &actor.open_target);
    submit(env, &actor.keys, opened, transport)
        .await
        .expect("clear member DM open");
    assert!(shares_dm(env, &actor.keys, &actor.open_target).await);

    let added = dm_add_event(actor);
    submit(env, &actor.keys, added, transport)
        .await
        .expect("clear member DM add");
    assert!(shares_dm(env, &actor.keys, &actor.add_target).await);

    let hidden = dm_hide_event(actor);
    submit(env, &actor.keys, hidden, transport)
        .await
        .expect("clear member DM hide");
    assert!(dm_hidden(env, actor.hide_dm, &actor.keys).await);

    let workflow_id = Uuid::new_v4();
    let saved = workflow_def_event(actor, workflow_id, WEBHOOK_WORKFLOW_YAML, "Webhook install");
    submit(env, &actor.keys, saved, transport)
        .await
        .expect("clear member workflow save");
    let stored = env
        .state
        .db
        .get_workflow(env.tenant.community(), workflow_id)
        .await
        .expect("clear member workflow row");
    assert_eq!(stored.owner_pubkey, actor.keys.public_key().to_bytes());

    let runs_before = run_count(env, actor.workflow_id).await;
    let triggered = workflow_trigger_event(actor);
    submit(env, &actor.keys, triggered, transport)
        .await
        .expect("clear member workflow trigger");
    assert!(
        run_count(env, actor.workflow_id).await > runs_before,
        "clear member trigger did not create a run"
    );

    let renamed = workflow_def_event(
        actor,
        actor.workflow_id,
        SEEDED_WORKFLOW_YAML,
        RENAMED_WORKFLOW_NAME,
    );
    submit(env, &actor.keys, renamed, transport)
        .await
        .expect("clear member workflow rename");
    assert_eq!(
        workflow_name(env, actor.workflow_id).await,
        RENAMED_WORKFLOW_NAME
    );

    let grant = approval_event(actor, KIND_APPROVAL_GRANT, &actor.grant_token);
    submit(env, &actor.keys, grant, transport)
        .await
        .expect("clear member approval grant");
    assert_eq!(
        approval_status(env, &actor.grant_token).await,
        ApprovalStatus::Granted
    );

    let deny = approval_event(actor, KIND_APPROVAL_DENY, &actor.deny_token);
    submit(env, &actor.keys, deny, transport)
        .await
        .expect("clear member approval deny");
    assert_eq!(
        approval_status(env, &actor.deny_token).await,
        ApprovalStatus::Denied
    );

    let any_grant = approval_event(actor, KIND_APPROVAL_GRANT, any_token);
    submit(env, &actor.keys, any_grant, transport)
        .await
        .expect("clear member open approval");
    assert_eq!(
        approval_status(env, any_token).await,
        ApprovalStatus::Granted,
        "an unrestricted member can grant an approval whose spec is any"
    );
}

/// A member who could already post and open a DM, once timed out or banned,
/// cannot keep doing that through command kinds. An unrestricted member still
/// can, and an ordinary channel message from the restricted member is refused.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn restricted_members_cannot_run_command_kinds() {
    let env = build_env().await;
    let clear = prepare_actor(&env).await;
    let timed_out = prepare_actor(&env).await;
    let banned = prepare_actor(&env).await;

    let any_run = env
        .state
        .db
        .create_workflow_run(env.tenant.community(), clear.workflow_id, None, None)
        .await
        .expect("open approval run");
    let any_allowed = seed_approval(&env, clear.workflow_id, any_run, "any").await;
    let any_blocked_run = env
        .state
        .db
        .create_workflow_run(env.tenant.community(), clear.workflow_id, None, None)
        .await
        .expect("blocked open approval run");
    let any_blocked = seed_approval(&env, clear.workflow_id, any_blocked_run, "any").await;

    prove_commands_work_before_restriction(&env, &timed_out).await;
    prove_commands_work_before_restriction(&env, &banned).await;

    let moderator = Keys::generate();
    ensure_user(&env, &moderator).await;
    env.state
        .db
        .timeout_community_member(
            env.tenant.community(),
            &timed_out.keys.public_key().to_bytes(),
            &moderator.public_key().to_bytes(),
            Utc::now() + Duration::hours(1),
            None,
        )
        .await
        .expect("timeout");
    env.state
        .db
        .ban_community_member(
            env.tenant.community(),
            &banned.keys.public_key().to_bytes(),
            &moderator.public_key().to_bytes(),
            None::<&str>,
            None,
        )
        .await
        .expect("ban");

    let timed_state = env
        .state
        .db
        .moderation_restriction_state(
            env.tenant.community(),
            &timed_out.keys.public_key().to_bytes(),
        )
        .await
        .expect("timeout state");
    assert!(
        timed_state
            .muted_until
            .is_some_and(|until| until > Utc::now()),
        "timeout fixture must be active"
    );
    let banned_state = env
        .state
        .db
        .moderation_restriction_state(env.tenant.community(), &banned.keys.public_key().to_bytes())
        .await
        .expect("ban state");
    assert!(banned_state.banned, "ban fixture must be active");

    clear_member_commands_succeed(&env, &clear, &any_allowed).await;

    refuse_ordinary_message(&env, &timed_out, "timed-out member").await;
    refuse_ordinary_message(&env, &banned, "banned member").await;

    refuse_command_effects(&env, &timed_out, "timed-out member").await;
    refuse_command_effects(&env, &banned, "banned member").await;

    for actor in [&timed_out, &banned] {
        let label = if actor.keys.public_key() == timed_out.keys.public_key() {
            "timed-out member"
        } else {
            "banned member"
        };
        assert_command_refused(
            &env,
            &format!("{label} open approval"),
            &actor.keys,
            approval_event(actor, KIND_APPROVAL_GRANT, &any_blocked),
        )
        .await;
    }
    assert_eq!(
        approval_status(&env, &any_blocked).await,
        ApprovalStatus::Pending,
        "a restricted member granted an approval anyone may grant"
    );
}

/// The write block's documented exemption: a timed-out admin can still lift a
/// timeout. A banned admin cannot.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn timed_out_admin_can_lift_timeout_but_banned_admin_cannot() {
    let env = build_env().await;
    let owner = Keys::generate();
    let timed_out_admin = Keys::generate();
    let banned_admin = Keys::generate();
    let lift_target = Keys::generate();
    let keep_target = Keys::generate();
    for keys in [
        &owner,
        &timed_out_admin,
        &banned_admin,
        &lift_target,
        &keep_target,
    ] {
        ensure_user(&env, keys).await;
    }
    for (keys, role) in [(&timed_out_admin, "admin"), (&banned_admin, "admin")] {
        env.state
            .db
            .add_relay_member(
                env.tenant.community(),
                &keys.public_key().to_hex(),
                role,
                Some(&owner.public_key().to_hex()),
            )
            .await
            .expect("relay role");
    }

    let until = Utc::now() + Duration::hours(1);
    for target in [&timed_out_admin, &lift_target, &keep_target] {
        env.state
            .db
            .timeout_community_member(
                env.tenant.community(),
                &target.public_key().to_bytes(),
                &owner.public_key().to_bytes(),
                until,
                None,
            )
            .await
            .expect("timeout target");
    }
    env.state
        .db
        .ban_community_member(
            env.tenant.community(),
            &banned_admin.public_key().to_bytes(),
            &owner.public_key().to_bytes(),
            None::<&str>,
            None,
        )
        .await
        .expect("ban admin");

    let lift = sign(
        &timed_out_admin,
        KIND_MODERATION_UNTIMEOUT,
        "",
        vec![tag(&["p", &lift_target.public_key().to_hex()])],
    );
    submit(&env, &timed_out_admin, lift, Transport::Socket)
        .await
        .expect("timed-out admin untimeout");
    let lifted = env
        .state
        .db
        .moderation_restriction_state(env.tenant.community(), &lift_target.public_key().to_bytes())
        .await
        .expect("lifted state");
    assert!(
        lifted.muted_until.is_none(),
        "a timed-out admin must still be able to lift a timeout"
    );

    let blocked = sign(
        &banned_admin,
        KIND_MODERATION_UNTIMEOUT,
        "",
        vec![tag(&["p", &keep_target.public_key().to_hex()])],
    );
    let result = submit(&env, &banned_admin, blocked, Transport::Http).await;
    assert!(result.is_err(), "a banned admin must not lift a timeout");
    let kept = env
        .state
        .db
        .moderation_restriction_state(env.tenant.community(), &keep_target.public_key().to_bytes())
        .await
        .expect("kept state");
    assert!(
        kept.muted_until.is_some_and(|until| until > Utc::now()),
        "banned admin untimeout must leave the timeout in place"
    );
}
