use super::download_avatar;

/// True when `ip` is a globally routable unicast address: not loopback,
/// unspecified, private, link-local, CGNAT, multicast, broadcast, reserved,
/// documentation, or an IPv6 form that embeds one of those IPv4 addresses.
pub(super) fn is_public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};

    fn public_v4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        !(a == 0
            || ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_documentation()
            || a >= 240
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 0 && c == 0)
            || (a == 198 && (b == 18 || b == 19)))
    }

    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| {
                Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
            };
            if s[..5] == [0; 5] && (s[5] == 0 || s[5] == 0xffff) {
                // ::, ::1, IPv4-compatible, and IPv4-mapped forms.
                return !(s[5] == 0 && s[6] == 0) && public_v4(embedded(s[6], s[7]));
            }
            if s[0] == 0x64 && s[1] == 0xff9b {
                return public_v4(embedded(s[6], s[7]));
            }
            if s[0] == 0x2002 {
                return public_v4(embedded(s[1], s[2]));
            }
            !((s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] & 0xff00) == 0xff00
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// Resolve `url`'s host once and return the addresses a download may use.
///
/// Every resolved address must be public; the caller pins the client to
/// exactly these addresses so a second lookup (DNS rebinding) cannot swap in
/// an internal host between this check and the connection.
async fn resolve_public_avatar_host(
    url: &url::Url,
) -> Result<Option<(String, Vec<std::net::SocketAddr>)>, String> {
    let refused = || "Agent avatar URL points at a local or private network address.".to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "Agent avatar URL has no port.".to_string())?;
    match url.host() {
        Some(url::Host::Ipv4(ip)) if is_public_ip(ip.into()) => Ok(None),
        Some(url::Host::Ipv6(ip)) if is_public_ip(ip.into()) => Ok(None),
        Some(url::Host::Domain(domain)) => {
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            if host == "localhost" || host.ends_with(".localhost") {
                return Err(refused());
            }
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| format!("Failed to resolve agent avatar host: {e}"))?
                .collect();
            if addrs.is_empty() || !addrs.iter().all(|addr| is_public_ip(addr.ip())) {
                return Err(refused());
            }
            Ok(Some((domain.to_string(), addrs)))
        }
        _ => Err(refused()),
    }
}

/// Fetch a publisher-chosen avatar over HTTP(S) with a hard size cap.
///
/// Only public addresses are reachable: IP literals are range-checked, host
/// names are resolved once and pinned, the system proxy is bypassed (a proxy
/// would re-resolve the host), and redirects are never followed. `auth` is an
/// optional header value attached verbatim.
pub(super) async fn fetch_avatar(url: &str, auth: Option<&str>) -> Result<Vec<u8>, String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("Invalid agent avatar URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Agent avatar URL must be http or https.".to_string());
    }
    let mut builder = avatar_client_builder().no_proxy();
    if let Some((domain, addrs)) = resolve_public_avatar_host(&parsed).await? {
        builder = builder.resolve_to_addrs(&domain, &addrs);
    }
    download_avatar(builder, parsed.as_str(), auth).await
}

/// Fetch an avatar from the active relay's own origin (the caller checks
/// same-origin). The relay is user-configured and may be a local dev relay,
/// so its address is not range-checked; redirects are still never followed so
/// the Blossom get-auth header cannot be forwarded off the relay.
pub(super) async fn fetch_relay_avatar(url: &str, auth: Option<&str>) -> Result<Vec<u8>, String> {
    download_avatar(avatar_client_builder(), url, auth).await
}

fn avatar_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
}
