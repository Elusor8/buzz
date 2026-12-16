//! Repository-name collision must not leave another member's announcement stored.
//!
//! Kind 30617 is written by [`super::ingest_event`], the shared path behind
//! WebSocket `EVENT` and `POST /events`. Both doors grant every authenticated
//! caller [`buzz_auth::Scope::all_known`], which includes `repos:write`.
//! The name registry is what stops a second member from publishing that name.
//! These tests drive that registry collision through `ingest_event` and then
//! read the announcement back the way `POST /query` does.

use std::sync::Arc;

use buzz_auth::Scope;
use buzz_core::event::StoredEvent;
use buzz_core::kind::KIND_GIT_REPO_ANNOUNCEMENT;
use buzz_core::tenant::{CommunityId, TenantContext};
use buzz_db::git_repo::ReserveOutcome;
use nostr::{Event, EventBuilder, Filter, Keys, Kind, Tag};
use uuid::Uuid;

use crate::state::AppState;

use super::{HttpAuthMethod, IngestAuth, IngestError, IngestResult};

fn test_database_url() -> String {
    std::env::var("BUZZ_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("BUZZ_TEST_DATABASE_URL or DATABASE_URL must name the relay test database")
}

async fn test_state() -> Arc<AppState> {
    let mut config = crate::config::Config::from_env().expect("default config loads");
    config.require_relay_membership = false;
    config.database_url = test_database_url();
    config.redis_url =
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .expect("connect test database");
    let db = buzz_db::Db::from_pool(pool.clone());
    db.migrate().await.expect("apply migrations");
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

async fn fresh_community(state: &AppState) -> (TenantContext, CommunityId) {
    let host = format!("repo-spoof-{}.example", Uuid::new_v4().simple());
    let community = state
        .db
        .ensure_configured_community(&host)
        .await
        .expect("community")
        .id;
    let tenant = TenantContext::resolved(community, host);
    (tenant, community)
}

/// Auth shape used by the production doors: HTTP bridge (`all_known` scopes)
/// and NIP-42 (`verify_auth_event` also grants `all_known`).
fn member_auth(keys: &Keys, http: bool) -> IngestAuth {
    if http {
        IngestAuth::Http {
            pubkey: keys.public_key(),
            scopes: Scope::all_known(),
            auth_method: HttpAuthMethod::Nip98,
        }
    } else {
        IngestAuth::Nip42 {
            pubkey: keys.public_key(),
            scopes: Scope::all_known(),
            channel_ids: None,
            conn_id: Uuid::new_v4(),
        }
    }
}

fn announce(keys: &Keys, repo_id: &str, description: &str, clone_url: &str) -> Event {
    EventBuilder::new(Kind::Custom(KIND_GIT_REPO_ANNOUNCEMENT as u16), "")
        .tags([
            Tag::parse(["d", repo_id]).expect("d tag"),
            Tag::parse(["name", repo_id]).expect("name tag"),
            Tag::parse(["description", description]).expect("description tag"),
            Tag::parse(["clone", clone_url]).expect("clone tag"),
        ])
        .sign_with_keys(keys)
        .expect("sign announcement")
}

fn pubkey_hex(keys: &Keys) -> String {
    hex::encode(keys.public_key().to_bytes())
}

fn assert_refused(result: Result<IngestResult, IngestError>, what: &str) {
    let accepted = matches!(result, Ok(result) if result.accepted);
    assert!(!accepted, "{what} must not be accepted");
}

fn filter_json(value: serde_json::Value) -> Filter {
    serde_json::from_value(value).expect("filter")
}

/// Same read the HTTP bridge uses for an ordinary repository query:
/// filter → `query_events_routed("bridge_query")` → channel scope →
/// per-event visibility → NIP-01 match.
async fn query_announcements(
    state: &Arc<AppState>,
    community: CommunityId,
    reader: &[u8],
    filter: &Filter,
) -> Vec<StoredEvent> {
    let mut query =
        crate::handlers::req::build_event_query_from_filter(filter, reader, state, community).await;
    crate::handlers::req::apply_access_scope_to_query(&mut query, None, &[]);
    let stored = state
        .db
        .query_events_routed("bridge_query", &query)
        .await
        .expect("repository query");
    stored
        .into_iter()
        .filter(|event| {
            crate::handlers::req::event_visible_to_reader(&event.event, reader)
                && buzz_core::filter::filters_match(std::slice::from_ref(filter), event)
        })
        .collect()
}

fn event_text(events: &[StoredEvent]) -> String {
    events
        .iter()
        .map(|event| serde_json::to_string(&event.event).expect("serialize event"))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn assert_not_stored(state: &AppState, community: CommunityId, event: &Event) {
    let row = state
        .db
        .get_event_by_id_including_deleted(community, event.id.as_bytes())
        .await
        .expect("lookup stored announcement");
    assert!(
        row.is_none(),
        "rejected repository announcement {} was stored",
        event.id.to_hex()
    );
}

/// A member publishes kind 30617 for a name the registry already assigned to
/// someone else. The publication must be refused, the attacker's description
/// and clone URL must not come back from a repository query, and the name
/// must stay with the original owner.
#[tokio::test]
async fn taken_repository_name_is_not_announced_by_another_member() {
    let state = test_state().await;
    let (tenant, community) = fresh_community(&state).await;
    let repo_id = format!("taken-{}", Uuid::new_v4().simple());

    let owner = Keys::generate();
    let owner_hex = pubkey_hex(&owner);
    let owner_description = format!("owner-description-{}", Uuid::new_v4().simple());
    let owner_clone = format!("https://owner.example/{}/real.git", Uuid::new_v4().simple());
    let reserved = state
        .db
        .reserve_repo_name(community, &repo_id, &owner_hex)
        .await
        .expect("reserve name");
    assert_eq!(reserved, ReserveOutcome::Reserved);

    let owner_event = announce(&owner, &repo_id, &owner_description, &owner_clone);
    state
        .db
        .replace_parameterized_event(community, &owner_event, &repo_id, None)
        .await
        .expect("store the owner's announcement");

    let attacker = Keys::generate();
    let reader = attacker.public_key().to_bytes();
    let first_description = format!("spoofed-description-{}", Uuid::new_v4().simple());
    let first_clone = format!(
        "https://attacker.example/{}/first.git",
        Uuid::new_v4().simple()
    );
    let first = announce(&attacker, &repo_id, &first_description, &first_clone);
    let first_result =
        super::ingest_event(&state, &tenant, first.clone(), member_auth(&attacker, true)).await;

    // A later replaceable write from the same attacker is the same collision.
    let second_description = format!("spoofed-description-{}", Uuid::new_v4().simple());
    let second_clone = format!(
        "https://attacker.example/{}/second.git",
        Uuid::new_v4().simple()
    );
    let second = announce(&attacker, &repo_id, &second_description, &second_clone);
    let second_result = super::ingest_event(
        &state,
        &tenant,
        second.clone(),
        member_auth(&attacker, false),
    )
    .await;

    let by_name = query_announcements(
        &state,
        community,
        &reader,
        &filter_json(serde_json::json!({
            "kinds": [KIND_GIT_REPO_ANNOUNCEMENT],
            "#d": [repo_id],
        })),
    )
    .await;
    let listed = query_announcements(
        &state,
        community,
        &reader,
        &filter_json(serde_json::json!({
            "kinds": [KIND_GIT_REPO_ANNOUNCEMENT],
        })),
    )
    .await;
    let by_id = query_announcements(
        &state,
        community,
        &reader,
        &filter_json(serde_json::json!({
            "ids": [first.id.to_hex(), second.id.to_hex()],
        })),
    )
    .await;

    let visible = event_text(&by_name) + &event_text(&listed) + &event_text(&by_id);
    assert!(
        !visible.contains(&first_clone) && !visible.contains(&second_clone),
        "repository queries returned an attacker clone URL"
    );
    assert!(
        !visible.contains(&first_description) && !visible.contains(&second_description),
        "repository queries returned an attacker description"
    );
    assert!(
        by_name
            .iter()
            .all(|event| event.event.pubkey != attacker.public_key()),
        "query by repository name returned the attacker's announcement"
    );
    assert!(
        by_id.is_empty(),
        "query by event id returned a rejected announcement"
    );
    assert!(
        visible.contains(&owner_clone) && visible.contains(&owner_description),
        "the owner's announcement must remain queryable"
    );
    assert_eq!(
        state
            .db
            .repo_name_owner(community, &repo_id)
            .await
            .expect("name owner"),
        Some(owner_hex),
        "the name registry must stay with the original owner"
    );
    assert_not_stored(&state, community, &first).await;
    assert_not_stored(&state, community, &second).await;
    assert_refused(first_result, "a taken repository name");
    assert_refused(second_result, "a repeated announcement of a taken name");
}

/// Two members announcing a free name at the same time share the collision
/// path (`TakenByOther` after the losing insert). At most one of those
/// announcements may be stored.
#[tokio::test]
async fn concurrent_claims_of_one_repository_name_keep_at_most_one_announcement() {
    let state = test_state().await;
    let (tenant, community) = fresh_community(&state).await;
    let repo_id = format!("race-{}", Uuid::new_v4().simple());

    let mut tasks = Vec::new();
    for i in 0..4 {
        let state = Arc::clone(&state);
        let tenant = tenant.clone();
        let repo_id = repo_id.clone();
        tasks.push(tokio::spawn(async move {
            let keys = Keys::generate();
            let description = format!("racer-{i}-{}", Uuid::new_v4().simple());
            let clone_url = format!("https://racer-{i}.example/{}.git", Uuid::new_v4().simple());
            let event = announce(&keys, &repo_id, &description, &clone_url);
            let id = event.id.to_bytes();
            let _ =
                super::ingest_event(&state, &tenant, event, member_auth(&keys, i % 2 == 0)).await;
            id
        }));
    }

    let mut stored = 0usize;
    for task in tasks {
        let id = task.await.expect("racer task");
        if state
            .db
            .get_event_by_id_including_deleted(community, &id)
            .await
            .expect("lookup racer announcement")
            .is_some()
        {
            stored += 1;
        }
    }

    assert!(
        stored <= 1,
        "concurrent announcements of {repo_id} stored {stored} events; only the name holder may be stored"
    );
}
