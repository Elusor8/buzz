//! Static policy checks, not transport tests. For a media response such as
//! 302 Found or 307 Temporary Redirect, both entry points must return 502
//! without considering whether the destination is on the same origin.

const APP_STATE: &str = include_str!("../src/app_state.rs");
const MEDIA_PROXY: &str = include_str!("../src/media_proxy.rs");

// Scope each check to one top-level function, ignoring line comments and wrapping.
fn function(source: &str, name: &str) -> String {
    let (_, body) = source
        .split_once(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("missing {name}"));
    body.lines()
        .take_while(|line| *line != "}")
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect()
}

fn assert_contains(source: &str, snippet: &str) {
    let compact: String = snippet.split_whitespace().collect();
    assert!(source.contains(&compact), "expected {snippet}");
}

#[test]
fn media_client_disables_redirects() {
    let builder = function(APP_STATE, "build_media_fetch_client");
    assert_contains(
        &builder,
        ".redirect(reqwest::redirect::Policy::none()).build()",
    );
    let state = function(APP_STATE, "build_app_state");
    assert_contains(
        &state,
        "media_fetch_client: build_media_fetch_client().expect(",
    );
}

fn media_handler(name: &str) -> String {
    let handler = function(MEDIA_PROXY, name);
    assert!(
        handler.contains(".media_fetch_client.get(&upstream_url)"),
        "{name} must use the dedicated media client"
    );
    assert_eq!(handler.matches(".send()").count(), 1, "{name}");
    handler
}

#[test]
fn proxy_rejects_redirects_before_forwarding_status() {
    let handler = media_handler("proxy_handler");
    let (before_status, _) = handler
        .split_once("StatusCode::from_u16(")
        .expect("proxy forwards ordinary response status");
    assert_contains(
        before_status,
        "if resp.status().is_redirection() { return (StatusCode::BAD_GATEWAY,",
    );
}

#[test]
fn buzz_media_rejects_redirects_before_handling_success() {
    let handler = media_handler("handle_buzz_media");
    let (before_success, _) = handler
        .split_once("Ok(resp)=>")
        .expect("handler has an ordinary response arm");
    assert_contains(
        before_success,
        "Ok(resp) if resp.status().is_redirection() => { error_response(502,",
    );
}
