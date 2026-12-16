//! Kind 0 `nip05` is a self-signed claim. Profile lookups must not present it
//! as this user's handle unless the community directory binds that handle to
//! the event pubkey. These tests fail while the lookups copy the claim through.

use nostr::{Event, EventBuilder, Keys, Kind, Timestamp};

use crate::nostr_convert::{
    list_user_search_results, profile_info_from_event, rank_user_search_results,
    search_users_from_events, user_search_result_from_event, users_batch_from_events,
};

const VICTIM_HANDLE: &str = "alice@community.example";
const OFF_DOMAIN_HANDLE: &str = "ceo@company.test";

fn signed_kind0(keys: &Keys, created_at: u64, content: &str) -> Event {
    EventBuilder::new(Kind::Metadata, content)
        .custom_created_at(Timestamp::from(created_at))
        .sign_with_keys(keys)
        .expect("sign kind 0")
}

fn presents_unbound_handle(actual: Option<&str>, claimed: &str) -> bool {
    let Some(actual) = actual.map(str::trim).filter(|value| !value.is_empty()) else {
        return false;
    };
    let claimed = claimed.trim();
    if actual.eq_ignore_ascii_case(claimed) {
        return true;
    }
    let actual_local = actual
        .split_once('@')
        .map(|(local, _)| local)
        .unwrap_or(actual);
    let claimed_local = claimed
        .split_once('@')
        .map(|(local, _)| local)
        .unwrap_or(claimed);
    !claimed_local.is_empty() && actual_local.eq_ignore_ascii_case(claimed_local)
}

fn assert_handle_not_presented(actual: Option<&str>, claimed: &str) {
    assert!(
        !presents_unbound_handle(actual, claimed),
        "unbound nip05 claim {claimed:?} was presented as {actual:?}"
    );
}

#[test]
fn profile_lookup_does_not_present_another_members_handle() {
    let attacker = Keys::generate();
    let event = signed_kind0(
        &attacker,
        2_000,
        &format!(r#"{{"display_name":"Mallory","nip05":"{VICTIM_HANDLE}"}}"#),
    );

    let profile = profile_info_from_event(&event).expect("kind 0 still parses");
    assert_eq!(profile.pubkey, attacker.public_key().to_hex());
    assert_eq!(profile.display_name.as_deref(), Some("Mallory"));
    assert_handle_not_presented(profile.nip05_handle.as_deref(), VICTIM_HANDLE);
}

#[test]
fn profile_lookup_does_not_present_an_off_domain_handle() {
    let attacker = Keys::generate();
    let event = signed_kind0(
        &attacker,
        2_000,
        &format!(r#"{{"display_name":"Mallory","nip05":"{OFF_DOMAIN_HANDLE}"}}"#),
    );

    let profile = profile_info_from_event(&event).expect("kind 0 still parses");
    assert_handle_not_presented(profile.nip05_handle.as_deref(), OFF_DOMAIN_HANDLE);
}

#[test]
fn profile_lookup_does_not_present_case_or_whitespace_variants_of_an_unbound_handle() {
    let attacker = Keys::generate();
    let event = signed_kind0(
        &attacker,
        2_000,
        r#"{"display_name":"Mallory","nip05":"  Alice@Community.Example  "}"#,
    );

    let profile = profile_info_from_event(&event).expect("kind 0 still parses");
    assert_handle_not_presented(profile.nip05_handle.as_deref(), VICTIM_HANDLE);
}

#[test]
fn batch_lookup_keeps_the_latest_claim_from_being_presented() {
    let attacker = Keys::generate();
    let pubkey = attacker.public_key().to_hex();
    let older = signed_kind0(&attacker, 1_000, r#"{"display_name":"Mallory"}"#);
    let newer = signed_kind0(
        &attacker,
        2_000,
        &format!(r#"{{"display_name":"Mallory","nip05":"{VICTIM_HANDLE}"}}"#),
    );

    let batch = users_batch_from_events(&[older, newer], &[pubkey.clone()]);
    let summary = batch
        .profiles
        .get(&pubkey)
        .expect("latest kind 0 is still returned");
    assert_eq!(summary.display_name.as_deref(), Some("Mallory"));
    assert_handle_not_presented(summary.nip05_handle.as_deref(), VICTIM_HANDLE);
}

#[test]
fn batch_lookup_does_not_give_the_attacker_a_handle_claimed_by_someone_else() {
    let victim = Keys::generate();
    let attacker = Keys::generate();
    let victim_pubkey = victim.public_key().to_hex();
    let attacker_pubkey = attacker.public_key().to_hex();
    let victim_event = signed_kind0(
        &victim,
        1_000,
        &format!(r#"{{"display_name":"Alice","nip05":"{VICTIM_HANDLE}"}}"#),
    );
    let attacker_event = signed_kind0(
        &attacker,
        2_000,
        &format!(r#"{{"display_name":"Mallory","nip05":"{VICTIM_HANDLE}"}}"#),
    );

    let batch = users_batch_from_events(
        &[victim_event, attacker_event],
        &[victim_pubkey, attacker_pubkey.clone()],
    );
    let attacker_summary = batch
        .profiles
        .get(&attacker_pubkey)
        .expect("attacker profile is still returned");
    assert_handle_not_presented(attacker_summary.nip05_handle.as_deref(), VICTIM_HANDLE);
}

#[test]
fn user_search_does_not_present_or_rank_an_unbound_handle() {
    let attacker = Keys::generate();
    let pubkey = attacker.public_key().to_hex();
    let contested = signed_kind0(
        &attacker,
        2_000,
        &format!(r#"{{"display_name":"Mallory","about":"not alice","nip05":"{VICTIM_HANDLE}"}}"#),
    );
    let off_domain = signed_kind0(
        &attacker,
        3_000,
        &format!(r#"{{"display_name":"Mallory","nip05":"{OFF_DOMAIN_HANDLE}"}}"#),
    );

    for (event, claimed) in [
        (&contested, VICTIM_HANDLE),
        (&off_domain, OFF_DOMAIN_HANDLE),
    ] {
        let direct = user_search_result_from_event(event);
        assert_eq!(direct.pubkey, pubkey);
        assert_handle_not_presented(direct.nip05_handle.as_deref(), claimed);

        let mapped = search_users_from_events(std::slice::from_ref(event));
        assert_eq!(mapped.users.len(), 1);
        assert_handle_not_presented(mapped.users[0].nip05_handle.as_deref(), claimed);

        let listed = list_user_search_results(std::slice::from_ref(event), 10);
        assert!(
            listed.users.iter().any(|user| user.pubkey == pubkey),
            "the profile itself stays listable"
        );
        assert!(listed
            .users
            .iter()
            .all(|user| { !presents_unbound_handle(user.nip05_handle.as_deref(), claimed) }));

        let local_part = claimed
            .split_once('@')
            .map(|(local, _)| local)
            .unwrap_or(claimed);
        for query in [claimed, local_part] {
            let ranked = rank_user_search_results(std::slice::from_ref(event), query, 10);
            assert!(
                ranked.users.iter().all(|user| user.pubkey != pubkey),
                "search for unbound handle {query:?} returned the attacker"
            );
            assert!(ranked
                .users
                .iter()
                .all(|user| { !presents_unbound_handle(user.nip05_handle.as_deref(), claimed) }));
        }
    }
}
