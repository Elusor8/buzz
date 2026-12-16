//! Confirm kind:0 `nip05` claims against the community's NIP-05 directory.
//!
//! A kind:0 `nip05` value is signed only by its author, so any member can claim
//! another member's handle or an off-domain address. The relay's
//! `/.well-known/nostr.json` resolves from its users table, which only binds a
//! canonical on-domain handle to one pubkey. A handle is shown only when that
//! document maps it to the event's own pubkey.

use std::collections::{HashMap, HashSet};

use futures_util::{stream, StreamExt};
use nostr::Event;
use serde::Deserialize;

use crate::{app_state::AppState, nostr_convert, relay::relay_api_base_url_with_override};

const MAX_CONCURRENT_LOOKUPS: usize = 8;

#[derive(Deserialize)]
struct Nip05Document {
    #[serde(default)]
    names: HashMap<String, String>,
}

/// Lowercased `(local, domain)` of a claim, if it is a `local@domain` handle
/// on `relay_domain`. Off-domain claims can never be vouched for by this relay.
fn on_domain_local_part(claim: &str, relay_domain: &str) -> Option<String> {
    let (local, domain) = claim.trim().split_once('@')?;
    if local.is_empty() || domain.is_empty() || !domain.eq_ignore_ascii_case(relay_domain) {
        return None;
    }
    Some(local.to_lowercase())
}

fn relay_domain(api_base_url: &str) -> Option<String> {
    let url = url::Url::parse(api_base_url).ok()?;
    url.host_str().map(str::to_lowercase)
}

/// Group the on-domain claims in `events` by lowercased local part.
fn claims_by_local_part(events: &[&Event], relay_domain: &str) -> HashMap<String, HashSet<String>> {
    let mut claims: HashMap<String, HashSet<String>> = HashMap::new();
    for event in events {
        let Some(claim) = nostr_convert::claimed_nip05(event) else {
            continue;
        };
        if let Some(local) = on_domain_local_part(&claim, relay_domain) {
            claims
                .entry(local)
                .or_default()
                .insert(event.pubkey.to_hex());
        }
    }
    claims
}

/// Keep only claims whose directory entry names the claiming pubkey.
fn bind_verified(
    claims: HashMap<String, HashSet<String>>,
    directory: &HashMap<String, String>,
    relay_domain: &str,
) -> HashMap<String, String> {
    let mut verified = HashMap::new();
    for (local, pubkeys) in claims {
        let Some(bound) = directory.get(&local) else {
            continue;
        };
        for pubkey in pubkeys {
            if bound.eq_ignore_ascii_case(&pubkey) {
                verified.insert(pubkey, format!("{local}@{relay_domain}"));
            }
        }
    }
    verified
}

async fn lookup_local_part(state: &AppState, api_base_url: &str, local: &str) -> Option<String> {
    let url = format!(
        "{}/.well-known/nostr.json",
        api_base_url.trim_end_matches('/')
    );
    let response = state
        .http_client
        .get(url)
        .query(&[("name", local)])
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let document = response.json::<Nip05Document>().await.ok()?;
    document.names.get(local).cloned()
}

/// Map pubkey hex → handle for every event whose `nip05` claim the active
/// community's NIP-05 directory binds to that event's pubkey. Unreachable
/// directories and lookup failures verify nothing.
pub(crate) async fn verified_nip05_handles(
    state: &AppState,
    events: &[&Event],
) -> HashMap<String, String> {
    let api_base_url = relay_api_base_url_with_override(state);
    let Some(domain) = relay_domain(&api_base_url) else {
        return HashMap::new();
    };
    let claims = claims_by_local_part(events, &domain);
    if claims.is_empty() {
        return HashMap::new();
    }

    let directory: HashMap<String, String> = stream::iter(claims.keys().cloned())
        .map(|local| {
            let api_base_url = api_base_url.as_str();
            async move {
                let bound = lookup_local_part(state, api_base_url, &local).await;
                bound.map(|pubkey| (local, pubkey))
            }
        })
        .buffer_unordered(MAX_CONCURRENT_LOOKUPS)
        .filter_map(|entry| async move { entry })
        .collect()
        .await;

    bind_verified(claims, &directory, &domain)
}

#[cfg(test)]
mod tests {
    use nostr::{EventBuilder, Keys, Kind};

    use super::*;

    fn kind0(keys: &Keys, nip05: &str) -> Event {
        EventBuilder::new(
            Kind::Metadata,
            serde_json::json!({ "display_name": "X", "nip05": nip05 }).to_string(),
        )
        .sign_with_keys(keys)
        .expect("sign kind 0")
    }

    #[test]
    fn relay_domain_strips_scheme_and_port() {
        assert_eq!(
            relay_domain("http://localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            relay_domain("https://Community.Example").as_deref(),
            Some("community.example")
        );
    }

    #[test]
    fn off_domain_and_malformed_claims_are_never_looked_up() {
        let keys = Keys::generate();
        let events = [
            kind0(&keys, "ceo@company.test"),
            kind0(&keys, "no-at-sign"),
            kind0(&keys, "@community.example"),
        ];
        let refs: Vec<&Event> = events.iter().collect();
        assert!(claims_by_local_part(&refs, "community.example").is_empty());
    }

    #[test]
    fn only_the_pubkey_the_directory_binds_gets_the_handle() {
        let victim = Keys::generate();
        let attacker = Keys::generate();
        let events = [
            kind0(&victim, "alice@community.example"),
            kind0(&attacker, "  Alice@Community.Example  "),
        ];
        let refs: Vec<&Event> = events.iter().collect();
        let claims = claims_by_local_part(&refs, "community.example");
        assert_eq!(claims.len(), 1);

        let directory = HashMap::from([("alice".to_string(), victim.public_key().to_hex())]);
        let verified = bind_verified(claims, &directory, "community.example");

        assert_eq!(
            verified
                .get(&victim.public_key().to_hex())
                .map(String::as_str),
            Some("alice@community.example")
        );
        assert!(!verified.contains_key(&attacker.public_key().to_hex()));
    }

    #[test]
    fn claims_missing_from_the_directory_verify_nothing() {
        let attacker = Keys::generate();
        let events = [kind0(&attacker, "alice@community.example")];
        let refs: Vec<&Event> = events.iter().collect();
        let claims = claims_by_local_part(&refs, "community.example");
        assert!(bind_verified(claims, &HashMap::new(), "community.example").is_empty());
    }
}
