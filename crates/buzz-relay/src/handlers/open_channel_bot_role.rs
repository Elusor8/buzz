//! Kind 9000 on an open channel must not leave a `bot` role unless the actor
//! is an active owner or admin.
//!
//! Desktop and mobile treat that role as an automated agent
//! (`formatTimelineMessages`, `mergeChannelKnownAgentPubkeys`,
//! `membersFromEvent` / `channelBotPubkeysProvider`). The stored role and the
//! relay-signed kind 39002 members event are what those clients read.
//!
//! Run (Postgres, schema already migrated):
//! `cargo test -p buzz-relay --lib bot_role_grant_ingest -- --ignored`

use std::sync::Arc;

use buzz_auth::Scope;
use buzz_core::channel::{ChannelType, ChannelVisibility};
use buzz_core::kind::KIND_NIP29_GROUP_MEMBERS;
use buzz_core::tenant::TenantContext;
use buzz_core::CommunityId;
use buzz_db::EventQuery;
use nostr::{EventBuilder, Keys, Kind, Tag};
use uuid::Uuid;

use crate::config::Config;
use crate::handlers::ingest::{ingest_event, HttpAuthMethod, IngestAuth};
use crate::state::AppState;

async fn test_state() -> Arc<AppState> {
    let mut config = Config::from_env().expect("default config loads");
    config.require_relay_membership = false;
    config.redis_url = "redis://127.0.0.1:1".to_string();
    let pool = sqlx::PgPool::connect_lazy(&config.database_url).expect("lazy pg pool");
    let db = buzz_db::Db::from_pool(pool.clone());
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
    Arc::new(state)
}

struct OpenChannel {
    state: Arc<AppState>,
    tenant: TenantContext,
    community: CommunityId,
    channel_id: Uuid,
    owner: Keys,
}

async fn open_channel(label: &str) -> OpenChannel {
    let state = test_state().await;
    let owner = Keys::generate();
    let host = format!("bot-role-{}-{}.example", label, Uuid::new_v4().simple());
    let community = state
        .db
        .ensure_configured_community(&host)
        .await
        .expect("community")
        .id;
    let channel = state
        .db
        .create_channel(
            community,
            &format!("open-{label}"),
            ChannelType::Stream,
            ChannelVisibility::Open,
            None,
            &owner.public_key().to_bytes(),
            None,
        )
        .await
        .expect("create open channel");
    OpenChannel {
        tenant: TenantContext::resolved(community, host),
        community,
        channel_id: channel.id,
        owner,
        state,
    }
}

fn auth_for(keys: &Keys) -> IngestAuth {
    // Same scope set NIP-42 (`AuthService::verify_auth_event`) and
    // `POST /events` (`api::bridge`) grant every authenticated caller.
    IngestAuth::Http {
        pubkey: keys.public_key(),
        scopes: Scope::all_known(),
        auth_method: HttpAuthMethod::Nip98,
    }
}

fn put_user(channel_id: Uuid, target: &Keys, role: &str, signer: &Keys) -> nostr::Event {
    EventBuilder::new(Kind::Custom(9000), "")
        .allow_self_tagging()
        .tags([
            Tag::parse(["h", &channel_id.to_string()]).expect("h tag"),
            Tag::parse(["p", &target.public_key().to_hex()]).expect("p tag"),
            Tag::parse(["role", role]).expect("role tag"),
        ])
        .sign_with_keys(signer)
        .expect("sign kind 9000")
}

async fn active_role(env: &OpenChannel, pubkey: &[u8]) -> Option<String> {
    env.state
        .db
        .get_members(env.community, env.channel_id)
        .await
        .expect("members")
        .into_iter()
        .find(|member| member.pubkey == pubkey)
        .map(|member| member.role)
}

async fn discovery_roles(env: &OpenChannel, pubkey_hex: &str) -> Vec<String> {
    let events = env
        .state
        .db
        .query_events(&EventQuery {
            kinds: Some(vec![KIND_NIP29_GROUP_MEMBERS as i32]),
            channel_id: Some(env.channel_id),
            limit: Some(20),
            ..EventQuery::for_community(env.community)
        })
        .await
        .expect("query kind 39002");
    let Some(newest) = events.iter().max_by_key(|event| event.event.created_at) else {
        return Vec::new();
    };
    newest
        .event
        .tags
        .iter()
        .filter_map(|tag| {
            let parts = tag.as_slice();
            if parts.len() >= 4 && parts[0] == "p" && parts[1].eq_ignore_ascii_case(pubkey_hex) {
                Some(parts[3].to_string())
            } else {
                None
            }
        })
        .collect()
}

fn assert_not_presented_as_bot(role: Option<&str>, discovery: &[String], what: &str) {
    let discovery_says_bot = discovery.iter().any(|role| role == "bot");
    assert!(
        role != Some("bot") && !discovery_says_bot,
        "{what}: clients would treat this key as an agent (membership={role:?}, kind 39002 roles={discovery:?})"
    );
}

async fn publish(env: &OpenChannel, event: nostr::Event, signer: &Keys) -> Result<(), String> {
    match ingest_event(&env.state, &env.tenant, event, auth_for(signer)).await {
        Ok(_) => Ok(()),
        Err(err) => Err(format!("{err:?}")),
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_self_bot_not_stored() {
    let env = open_channel("self").await;
    let attacker = Keys::generate();
    let published = publish(
        &env,
        put_user(env.channel_id, &attacker, "bot", &attacker),
        &attacker,
    )
    .await;
    let role = active_role(&env, &attacker.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &attacker.public_key().to_hex()).await;
    assert_not_presented_as_bot(
        role.as_deref(),
        &discovery,
        &format!("open-channel self kind 9000 (ingest: {published:?})"),
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_third_party_bot_not_stored() {
    let env = open_channel("third").await;
    let attacker = Keys::generate();
    let target = Keys::generate();
    let published = publish(
        &env,
        put_user(env.channel_id, &target, "bot", &attacker),
        &attacker,
    )
    .await;
    let role = active_role(&env, &target.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &target.public_key().to_hex()).await;
    assert_not_presented_as_bot(
        role.as_deref(),
        &discovery,
        &format!("open-channel third-party kind 9000 (ingest: {published:?})"),
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_member_cannot_appoint_bot() {
    let env = open_channel("member").await;
    let member = Keys::generate();
    let target = Keys::generate();
    publish(
        &env,
        put_user(env.channel_id, &member, "member", &env.owner),
        &env.owner,
    )
    .await
    .expect("owner adds a plain member");

    let published = publish(
        &env,
        put_user(env.channel_id, &target, "bot", &member),
        &member,
    )
    .await;
    let role = active_role(&env, &target.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &target.public_key().to_hex()).await;
    assert_not_presented_as_bot(
        role.as_deref(),
        &discovery,
        &format!("plain member kind 9000 appointing bot (ingest: {published:?})"),
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_reactivation_bot_not_stored() {
    let env = open_channel("rejoin").await;
    let attacker = Keys::generate();
    publish(
        &env,
        put_user(env.channel_id, &attacker, "member", &env.owner),
        &env.owner,
    )
    .await
    .expect("owner adds attacker");
    env.state
        .db
        .remove_member(
            env.community,
            env.channel_id,
            &attacker.public_key().to_bytes(),
            &env.owner.public_key().to_bytes(),
        )
        .await
        .expect("owner removes attacker");

    let published = publish(
        &env,
        put_user(env.channel_id, &attacker, "bot", &attacker),
        &attacker,
    )
    .await;
    let role = active_role(&env, &attacker.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &attacker.public_key().to_hex()).await;
    assert_not_presented_as_bot(
        role.as_deref(),
        &discovery,
        &format!("reactivation kind 9000 (ingest: {published:?})"),
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_owner_bot_still_stored() {
    let env = open_channel("owner").await;
    let bot = Keys::generate();
    publish(
        &env,
        put_user(env.channel_id, &bot, "bot", &env.owner),
        &env.owner,
    )
    .await
    .expect("owner kind 9000 bot grant is accepted");
    let role = active_role(&env, &bot.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &bot.public_key().to_hex()).await;
    assert_eq!(role.as_deref(), Some("bot"));
    assert!(
        discovery.iter().any(|role| role == "bot"),
        "owner grant must be visible on kind 39002, got {discovery:?}"
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn bot_role_grant_ingest_active_member_cannot_self_promote() {
    let env = open_channel("promote").await;
    let member = Keys::generate();
    publish(
        &env,
        put_user(env.channel_id, &member, "member", &env.owner),
        &env.owner,
    )
    .await
    .expect("owner adds member");

    let published = publish(
        &env,
        put_user(env.channel_id, &member, "bot", &member),
        &member,
    )
    .await;
    let role = active_role(&env, &member.public_key().to_bytes()).await;
    let discovery = discovery_roles(&env, &member.public_key().to_hex()).await;
    assert_not_presented_as_bot(
        role.as_deref(),
        &discovery,
        &format!("active member self kind 9000 (ingest: {published:?})"),
    );
}
