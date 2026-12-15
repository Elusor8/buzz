use axum::http::{header, HeaderMap};
use subtle::ConstantTimeEq;

use super::error::ApiError;
use crate::state::AppState;

pub(crate) fn is_admin_host(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(config) = state.config.admin.as_ref() else {
        return false;
    };
    headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host == config.host)
}

/// Authorize a deployment-admin API request.
///
/// The admin `Host` and same-origin checks only route browser traffic; the
/// operator bearer credential (`BUZZ_ADMIN_TOKEN`) is what authenticates the
/// caller. Requests are refused while no credential is configured.
pub fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let config = state
        .config
        .admin
        .as_ref()
        .ok_or_else(ApiError::not_found)?;
    if !is_admin_host(state, headers) {
        return Err(ApiError::forbidden());
    }
    if headers.get(header::ORIGIN).is_some_and(|origin| {
        origin
            .to_str()
            .map_or(true, |origin| !origin_matches_host(origin, &config.host))
    }) {
        return Err(ApiError::forbidden());
    }
    let expected = state
        .config
        .admin_token
        .as_deref()
        .ok_or_else(ApiError::unauthorized)?;
    if !bearer_matches(headers, expected) {
        return Err(ApiError::unauthorized());
    }
    Ok(())
}

fn bearer_matches(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Some(presented) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
    else {
        return false;
    };
    !expected.is_empty() && bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        == Some(host)
}

#[cfg(test)]
mod tests {
    use super::{bearer_matches, origin_matches_host};
    use axum::http::{header, HeaderMap, HeaderValue};

    const TOKEN: &str = "placeholder-operator-token-0123456789abcdef";

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                header::AUTHORIZATION,
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        headers
    }

    #[test]
    fn operator_bearer_must_match_exactly() {
        assert!(bearer_matches(
            &headers(&[&format!("Bearer {TOKEN}")]),
            TOKEN
        ));
        assert!(bearer_matches(
            &headers(&[&format!("bearer {TOKEN}")]),
            TOKEN
        ));
        assert!(!bearer_matches(&headers(&[]), TOKEN));
        assert!(!bearer_matches(&headers(&[TOKEN]), TOKEN));
        assert!(!bearer_matches(
            &headers(&[&format!("Basic {TOKEN}")]),
            TOKEN
        ));
        assert!(!bearer_matches(&headers(&["Bearer "]), TOKEN));
        assert!(!bearer_matches(
            &headers(&[&format!("Bearer {}", &TOKEN[..TOKEN.len() - 1])]),
            TOKEN
        ));
        assert!(!bearer_matches(
            &headers(&[&format!("Bearer {TOKEN}x")]),
            TOKEN
        ));
        assert!(!bearer_matches(
            &headers(&["Bearer wrong", &format!("Bearer {TOKEN}")]),
            TOKEN
        ));
        assert!(!bearer_matches(&headers(&["Bearer "]), ""));
    }

    #[test]
    fn browser_origin_must_match_admin_host() {
        assert!(origin_matches_host(
            "https://admin.example.com",
            "admin.example.com"
        ));
        assert!(origin_matches_host(
            "http://admin.localhost:3000",
            "admin.localhost:3000"
        ));
        assert!(!origin_matches_host(
            "https://attacker.example",
            "admin.example.com"
        ));
        assert!(!origin_matches_host("null", "admin.example.com"));
    }
}
