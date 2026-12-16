//! Unit tests for `card.rs` — split into a child module file so the parent
//! stays under the 1000-line gate (same layout as `snapshot/tests.rs`).

use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn archive_file_name_validation_rejects_escapes() {
    assert!(validate_archive_file_name("eva-1234.agent.png").is_ok());
    for bad in [
        "../escape.agent.png",
        "sub/dir.agent.png",
        "sub\\dir.agent.png",
        "not-a-card.png",
        "plain.json",
        "",
    ] {
        assert!(
            validate_archive_file_name(bad).is_err(),
            "expected rejection: {bad:?}"
        );
    }
}

#[test]
fn card_template_decodes_with_expected_shape() {
    // The embedded template is generation input only, but a corrupt or
    // accidentally swapped asset should fail the build's test gate, not a
    // user's first mint.
    let img = image::load_from_memory(CARD_TEMPLATE_PNG).expect("template must decode");
    // 2:3-ish portrait frame.
    assert!(img.height() > img.width(), "template must be portrait");
    assert!(img.width() >= 512, "template unexpectedly small");
}

#[test]
fn key_resolution_layering_record_wins() {
    let mut global = BTreeMap::new();
    global.insert("OPENAI_API_KEY".to_string(), "global".to_string());
    let mut persona = BTreeMap::new();
    persona.insert("OPENAI_API_KEY".to_string(), "persona".to_string());
    let mut record = BTreeMap::new();
    record.insert("OPENAI_API_KEY".to_string(), "record".to_string());

    assert_eq!(
        resolve_env_from_layers("OPENAI_API_KEY", &global, &persona, &record, None).as_deref(),
        Some("record")
    );
    record.clear();
    assert_eq!(
        resolve_env_from_layers("OPENAI_API_KEY", &global, &persona, &record, None).as_deref(),
        Some("persona")
    );
    persona.clear();
    assert_eq!(
        resolve_env_from_layers("OPENAI_API_KEY", &global, &persona, &record, None).as_deref(),
        Some("global")
    );
    global.clear();
    assert_eq!(
        resolve_env_from_layers(
            "OPENAI_API_KEY",
            &global,
            &persona,
            &record,
            Some("process".to_string())
        )
        .as_deref(),
        Some("process")
    );
    assert!(resolve_env_from_layers("OPENAI_API_KEY", &global, &persona, &record, None).is_none());
}

/// Prove that `resolve_key_layer` classifies layers in the same precedence
/// order that `mint_agent_card`/`resolve_env_from_layers` uses, so the dialog
/// update path is only offered when writing global will actually win.
#[test]
fn key_status_layer_matches_mint_resolution_priority() {
    let key = "OPENAI_API_KEY";
    let mut global = BTreeMap::new();
    let mut persona = BTreeMap::new();
    let mut record = BTreeMap::new();

    // No key anywhere → "none"
    assert_eq!(resolve_key_layer(&global, &persona, &record, None), "none");

    // Only global → "global" (the only writable layer)
    global.insert(key.to_string(), "sk-global".to_string());
    assert_eq!(
        resolve_key_layer(&global, &persona, &record, None),
        "global"
    );
    // mint resolution also picks global when record and persona are empty
    assert_eq!(
        resolve_env_from_layers(key, &global, &persona, &record, None).as_deref(),
        Some("sk-global")
    );

    // Persona overrides global → status must report "persona", NOT "global"
    persona.insert(key.to_string(), "sk-persona".to_string());
    assert_eq!(
        resolve_key_layer(&global, &persona, &record, None),
        "persona"
    );
    // mint would use the persona key
    assert_eq!(
        resolve_env_from_layers(key, &global, &persona, &record, None).as_deref(),
        Some("sk-persona")
    );
    // Writing to global would NOT change what mint resolves — status correctly
    // returns "persona" so the dialog shows a read-only redirect instead.
    let mut global_updated = global.clone();
    global_updated.insert(key.to_string(), "sk-new-global".to_string());
    assert_eq!(
        resolve_env_from_layers(key, &global_updated, &persona, &record, None).as_deref(),
        Some("sk-persona"),
        "writing global must not change resolution when persona key exists"
    );

    // Agent record overrides both → status must report "agent"
    record.insert(key.to_string(), "sk-agent".to_string());
    assert_eq!(resolve_key_layer(&global, &persona, &record, None), "agent");
    assert_eq!(
        resolve_env_from_layers(key, &global, &persona, &record, None).as_deref(),
        Some("sk-agent")
    );

    // Process env is last resort (only when all map layers are empty)
    let empty = BTreeMap::new();
    assert_eq!(
        resolve_key_layer(&empty, &empty, &empty, Some("sk-process".to_string())),
        "process"
    );

    // Blank values are skipped — process wins over a whitespace global
    let mut blank_global = BTreeMap::new();
    blank_global.insert(key.to_string(), "   ".to_string());
    assert_eq!(
        resolve_key_layer(
            &blank_global,
            &empty,
            &empty,
            Some("sk-process".to_string())
        ),
        "process"
    );
}

#[test]
fn key_resolution_skips_blank_values() {
    let mut record = BTreeMap::new();
    record.insert("OPENAI_API_KEY".to_string(), "   ".to_string());
    let mut persona = BTreeMap::new();
    persona.insert("OPENAI_API_KEY".to_string(), "persona".to_string());
    assert_eq!(
        resolve_env_from_layers("OPENAI_API_KEY", &BTreeMap::new(), &persona, &record, None)
            .as_deref(),
        Some("persona")
    );
}

#[test]
fn responses_url_default_and_override() {
    assert_eq!(responses_url(None), "https://api.openai.com/v1/responses");
    // Trailing slashes must not produce a double-slash path.
    assert_eq!(
        responses_url(Some("https://proxy.example/v1/".to_string())),
        "https://proxy.example/v1/responses"
    );
    assert_eq!(
        responses_url(Some("https://proxy.example/v1".to_string())),
        "https://proxy.example/v1/responses"
    );
}

#[test]
fn instructions_pin_style_match_default_and_owner_primacy() {
    let base = build_card_instructions("Eva", "leads the team", "");
    assert!(base.contains("match input image 2's art style EXACTLY"));
    assert!(base.contains("\"Eva\""));
    assert!(!base.contains("OWNER'S DIRECTIONS"));

    let directed = build_card_instructions("Eva", "leads the team", "make it stormy");
    // Owner directions take primacy over style defaults...
    assert!(directed.contains("OWNER'S DIRECTIONS"));
    assert!(directed.contains("make it stormy"));
    assert!(directed.contains("override the default art-style and copy guidance"));
    // ...but the fixed contract survives: frame, style anchor (as an
    // overridable default), and text-fidelity requirements stay present.
    assert!(directed.contains("match input image 2's art style EXACTLY"));
    assert!(directed.contains("cannot change the frame, layout, or"));
    assert!(directed.contains("Render all text with perfect fidelity"));
    // Card-text direction is an explicitly named capability, and the
    // owner-wording rule acknowledges the fixed 220-char text-box limit
    // (no mutually impossible "verbatim" vs "under 220 chars" pair).
    assert!(directed.contains("card text"));
    assert!(directed.contains("use their wording within the 220-character text-box limit"));
}

#[test]
fn extract_card_output_happy_path_and_missing_image() {
    let ok = serde_json::json!({
        "output": [
            {"type": "reasoning"},
            {"type": "image_generation_call", "result": "aW1n"},
            {"type": "message", "content": [
                {"type": "output_text", "text": "notes here"}
            ]}
        ]
    });
    let (img, notes) = extract_card_output(&ok).unwrap();
    assert_eq!(img, "aW1n");
    assert_eq!(notes, "notes here");

    let missing = serde_json::json!({"output": [{"type": "message", "content": []}]});
    let err = extract_card_output(&missing).unwrap_err();
    assert!(err.contains("No image"), "{err}");

    let no_output = serde_json::json!({});
    assert!(extract_card_output(&no_output).is_err());
}

#[test]
fn kind0_picture_wins_over_record_avatar_unless_blank() {
    let some = |s: &str| Some(s.to_string());
    // Published picture wins.
    assert_eq!(
        preferred_avatar_url(some("https://relay/media/k0.png"), some("data:image/png;x")),
        some("https://relay/media/k0.png")
    );
    // No profile / no picture: record avatar survives.
    assert_eq!(
        preferred_avatar_url(None, some("data:image/png;x")),
        some("data:image/png;x")
    );
    // Blank or whitespace picture must not shadow a real avatar.
    assert_eq!(
        preferred_avatar_url(some(""), some("data:image/png;x")),
        some("data:image/png;x")
    );
    assert_eq!(
        preferred_avatar_url(some("  "), some("data:image/png;x")),
        some("data:image/png;x")
    );
    // Nothing anywhere: None (caller surfaces the "no avatar" error).
    assert_eq!(preferred_avatar_url(None, None), None);
}

#[test]
fn unlocked_manifest_inlines_real_avatar_bytes_downscaled() {
    // 700px source (over MANIFEST_AVATAR_MAX_DIM) in a solid color.
    let avatar = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
        700,
        700,
        image::Rgba([9, 120, 33, 255]),
    ));
    let mut avatar_png = std::io::Cursor::new(Vec::new());
    avatar
        .write_to(&mut avatar_png, image::ImageFormat::Png)
        .unwrap();

    let inlined = manifest_avatar_bytes(false, avatar_png.get_ref(), None)
        .unwrap()
        .expect("unlocked mints must inline the real avatar");
    let img = image::load_from_memory(&inlined).unwrap();
    assert_eq!(
        (img.width(), img.height()),
        (MANIFEST_AVATAR_MAX_DIM, MANIFEST_AVATAR_MAX_DIM)
    );
    assert_eq!(img.to_rgba8().get_pixel(0, 0).0, [9, 120, 33, 255]);

    // Undecodable avatar bytes fail the mint (pre-spend), never silently
    // produce a card whose import would wear the artwork as a face.
    assert!(manifest_avatar_bytes(false, b"not a png", None).is_err());
}

#[test]
fn locked_manifest_keeps_data_url_only_avatar() {
    // Locked mints must not inline fetched bytes (NIP-44 cap): only a record
    // data URL carries over, exactly as before.
    let unused = [0u8; 4];
    assert_eq!(
        manifest_avatar_bytes(true, &unused, Some("data:image/png;base64,aGk="))
            .unwrap()
            .as_deref(),
        Some(b"hi".as_slice())
    );
    assert_eq!(
        manifest_avatar_bytes(true, &unused, Some("https://relay/media/a.png")).unwrap(),
        None
    );
    assert_eq!(manifest_avatar_bytes(true, &unused, None).unwrap(), None);
}

#[test]
fn media_get_auth_gate_is_same_origin_only() {
    // The minted Blossom get-auth header may only travel to the relay's own
    // origin — scheme, host, and port all count (same contract as
    // `validate_download_url` in `media_download.rs`).
    let relay = "https://relay.example.com";
    assert!(is_same_origin(
        "https://relay.example.com/media/abc.png",
        relay
    ));
    // Different host, scheme, or port: no auth.
    assert!(!is_same_origin(
        "https://evil.example.com/media/abc.png",
        relay
    ));
    assert!(!is_same_origin(
        "http://relay.example.com/media/abc.png",
        relay
    ));
    assert!(!is_same_origin(
        "https://relay.example.com:8443/media/abc.png",
        relay
    ));
    // Unparseable inputs fail closed.
    assert!(!is_same_origin("not a url", relay));
    assert!(!is_same_origin(
        "https://relay.example.com/x",
        "also not a url"
    ));
    // Explicit port on both sides matches.
    assert!(is_same_origin(
        "http://localhost:3100/media/abc.png",
        "http://localhost:3100"
    ));
}

#[test]
fn avatar_cap_rejects_before_appending_crossing_chunk() {
    // The streaming accumulator must reject a chunk that would cross the
    // cap BEFORE buffering it — this is what bounds memory when
    // Content-Length is missing or dishonest.
    let mut buf = vec![0u8; MAX_AVATAR_FETCH_BYTES - 1];
    assert!(append_within_avatar_cap(&mut buf, &[0u8]).is_ok());
    assert_eq!(buf.len(), MAX_AVATAR_FETCH_BYTES);
    // Exactly at the cap: one more byte must fail and not grow the buffer.
    assert!(append_within_avatar_cap(&mut buf, &[0u8]).is_err());
    assert_eq!(buf.len(), MAX_AVATAR_FETCH_BYTES);

    // A single oversized chunk is rejected outright.
    let mut fresh = Vec::new();
    let oversized = vec![0u8; MAX_AVATAR_FETCH_BYTES + 1];
    assert!(append_within_avatar_cap(&mut fresh, &oversized).is_err());
    assert!(fresh.is_empty());
}

#[test]
fn save_rejects_plain_png_without_snapshot_chunk() {
    // A plain PNG (no buzz_agent_snapshot chunk) must not be saveable as
    // a card. Exercise the same validation the command runs.
    let img = image::DynamicImage::new_rgba8(4, 4);
    let mut png = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    assert!(decode_snapshot_png(&png).is_err());
}

#[test]
fn archived_sidecar_without_memory_level_defaults_to_none() {
    // Every mint before the memory option existed embedded MemoryLevel::None
    // structurally, so old sidecars (no memoryLevel field) must deserialize
    // to None — the gallery's disclosure depends on this being honest.
    let legacy = r#"{
        "storedFileName": "eva-1234.agent.png",
        "fileName": "eva.agent.png",
        "agentId": "abc",
        "agentName": "Eva",
        "designerNotes": "",
        "locked": false,
        "mintedAt": "2026-07-28T00:00:00Z"
    }"#;
    let meta: ArchivedCardMeta = serde_json::from_str(legacy).unwrap();
    assert_eq!(meta.memory_level, MemoryLevel::None);

    let with_level = legacy.replace(
        "\"locked\": false,",
        "\"locked\": false, \"memoryLevel\": \"everything\",",
    );
    let meta: ArchivedCardMeta = serde_json::from_str(&with_level).unwrap();
    assert_eq!(meta.memory_level, MemoryLevel::Everything);
}

#[test]
fn minted_card_serializes_memory_level_snake_case_value() {
    // The TS layer narrows on the exact wire strings "none"/"core"/
    // "everything" — pin the serde representation the frontend will see.
    let minted = MintedCard {
        card_png_base64: String::new(),
        file_name: "eva.agent.png".to_string(),
        designer_notes: String::new(),
        locked: false,
        memory_level: MemoryLevel::Core,
    };
    let json = serde_json::to_value(&minted).unwrap();
    assert_eq!(json["memoryLevel"], "core");
}

/// Avatar image served by the loopback probes below. Distinct pixels so a
/// fetched body can be told apart from an empty response.
fn marker_png() -> Vec<u8> {
    let image = image::RgbImage::from_fn(2, 2, |x, y| image::Rgb([0x11, 0x22, (x + y) as u8]));
    let mut png = Vec::new();
    image
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .expect("marker png encodes");
    png
}

#[derive(Clone)]
enum ProbeBody {
    Bytes(Vec<u8>),
    Redirect(String),
}

/// Accept connections on `listener` and count them. The card mint must not
/// open one: a refusal that still connects has already performed the fetch.
fn serve_probe(listener: std::net::TcpListener, body: ProbeBody, hits: &Arc<AtomicUsize>) {
    listener
        .set_nonblocking(true)
        .expect("probe listener must be nonblocking");
    let hits = Arc::clone(hits);
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let response = match &body {
                        ProbeBody::Bytes(bytes) => {
                            let mut response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            )
                            .into_bytes();
                            response.extend_from_slice(bytes);
                            response
                        }
                        ProbeBody::Redirect(location) => format!(
                            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes(),
                    };
                    let _ = std::io::Write::write_all(&mut stream, &response);
                    let _ = std::io::Write::flush(&mut stream);
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::Interrupted =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
}

fn spawn_probe(bind_addr: &str, body: ProbeBody) -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind(bind_addr).unwrap_or_else(|err| {
        panic!("failed to bind avatar probe on {bind_addr}: {err}");
    });
    let addr = listener.local_addr().expect("probe address");
    let hits = Arc::new(AtomicUsize::new(0));
    serve_probe(listener, body, &hits);
    let url = match addr {
        std::net::SocketAddr::V4(v4) => format!("http://{}:{}", v4.ip(), v4.port()),
        std::net::SocketAddr::V6(v6) => format!("http://[{}]:{}", v6.ip(), v6.port()),
    };
    (url, hits)
}

/// Bind the same port on IPv4 and IPv6 loopback so a `localhost` URL reaches
/// the probe whichever family the resolver returns first.
fn spawn_localhost_probe(body: ProbeBody) -> (u16, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    for _ in 0..32 {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind v4");
        let port = v4.local_addr().expect("v4 addr").port();
        drop(v4);
        let v4 = std::net::TcpListener::bind(("127.0.0.1", port));
        let v6 = std::net::TcpListener::bind(("::1", port));
        if let (Ok(v4), Ok(v6)) = (v4, v6) {
            serve_probe(v4, body.clone(), &hits);
            serve_probe(v6, body, &hits);
            return (port, hits);
        }
    }
    panic!("could not bind localhost on one port for both families");
}

/// The mint may download an avatar only when that download cannot reach a
/// loopback, link-local, or private host, including through a redirect.
///
/// A downloaded image is the design-API input (`image_data_url`) and the
/// bytes inlined into an unlocked card (`manifest_avatar_bytes`). Either one
/// means the internal response left the machine's card mint.
async fn assert_avatar_download_stays_off_probes(url: &str, probes: &[Arc<AtomicUsize>]) {
    let fetched = fetch_avatar(url, None).await;
    let contacts: usize = probes.iter().map(|hits| hits.load(Ordering::SeqCst)).sum();
    let prepared_for_designer = fetched
        .as_ref()
        .ok()
        .and_then(|bytes| image_data_url(bytes, 1024).ok());
    let inlined_in_card = fetched.as_ref().ok().and_then(|bytes| {
        manifest_avatar_bytes(false, bytes, Some(url))
            .ok()
            .flatten()
    });
    assert_eq!(
        contacts,
        0,
        "card mint connected to {url} (design image ready: {}, card manifest bytes: {})",
        prepared_for_designer.is_some(),
        inlined_in_card.as_ref().map(Vec::len).unwrap_or(0),
    );
    assert!(fetched.is_err(), "card mint read an avatar body from {url}");
    assert!(
        prepared_for_designer.is_none(),
        "internal avatar was encoded as the card design image"
    );
    assert!(
        inlined_in_card.is_none(),
        "internal avatar was inlined into the card manifest"
    );
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_read_loopback_image() {
    let (base, hits) = spawn_probe("127.0.0.1:0", ProbeBody::Bytes(marker_png()));
    assert_avatar_download_stays_off_probes(&format!("{base}/avatar.png"), &[hits]).await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_read_ipv6_loopback_image() {
    let (base, hits) = spawn_probe("[::1]:0", ProbeBody::Bytes(marker_png()));
    assert_avatar_download_stays_off_probes(&format!("{base}/avatar.png"), &[hits]).await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_read_other_loopback_octets() {
    let (base, hits) = spawn_probe("127.1.2.3:0", ProbeBody::Bytes(marker_png()));
    assert_avatar_download_stays_off_probes(&format!("{base}/avatar.png"), &[hits]).await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_read_unspecified_address() {
    let (base, hits) = spawn_probe("127.0.0.1:0", ProbeBody::Bytes(marker_png()));
    let port = base.rsplit(':').next().expect("port");
    assert_avatar_download_stays_off_probes(&format!("http://0.0.0.0:{port}/avatar.png"), &[hits])
        .await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_read_ipv4_mapped_loopback() {
    let (base, hits) = spawn_probe("127.0.0.1:0", ProbeBody::Bytes(marker_png()));
    let port = base.rsplit(':').next().expect("port");
    assert_avatar_download_stays_off_probes(
        &format!("http://[::ffff:127.0.0.1]:{port}/avatar.png"),
        &[hits],
    )
    .await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_follow_redirect_to_loopback_image() {
    let (image_base, image_hits) = spawn_probe("127.0.0.2:0", ProbeBody::Bytes(marker_png()));
    let image_url = format!("{image_base}/secret.png");
    let (redirect_base, redirect_hits) = spawn_probe("127.0.0.1:0", ProbeBody::Redirect(image_url));
    assert_avatar_download_stays_off_probes(
        &format!("{redirect_base}/avatar.png"),
        &[redirect_hits, image_hits],
    )
    .await;
}

#[tokio::test]
async fn card_mint_avatar_download_does_not_follow_localhost_redirect() {
    let (image_base, image_hits) = spawn_probe("127.0.0.2:0", ProbeBody::Bytes(marker_png()));
    let (port, redirect_hits) =
        spawn_localhost_probe(ProbeBody::Redirect(format!("{image_base}/secret.png")));
    assert_avatar_download_stays_off_probes(
        &format!("http://localhost:{port}/avatar.png"),
        &[redirect_hits, image_hits],
    )
    .await;
}

#[tokio::test]
async fn card_mint_avatar_download_refuses_link_local_and_private_literals() {
    let urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.255.255.1/avatar.png",
        "http://192.168.0.8/avatar.png",
        "http://172.16.0.9/avatar.png",
    ];
    for url in urls {
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), fetch_avatar(url, None)).await;
        match result {
            Ok(Err(_)) => {}
            Ok(Ok(bytes)) => panic!("{url} returned {} avatar bytes", bytes.len()),
            Err(_) => panic!("{url} was contacted and was still in flight after 2s"),
        }
    }
}
