//! Unit tests for `card.rs` — split into a child module file so the parent
//! stays under the 1000-line gate (same layout as `snapshot/tests.rs`).

use super::*;
use std::collections::BTreeMap;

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

/// A shared agent's avatar is fetched and fully decoded before the card
/// scales it down. A compressed image whose bitmap is far larger than the
/// card must not become resident memory on that path.
///
/// The fixture stays under [`MAX_AVATAR_FETCH_BYTES`] so the download cap is
/// not what stops it, and its decoded size stays within the image crate's
/// default allocation ceiling so the library still accepts the decode.
#[tokio::test]
async fn fetched_oversized_avatar_is_not_decoded_at_full_size() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // A card-sized avatar still has to come back scaled. Refusing every
    // image would not be a fix.
    let small = image::RgbaImage::from_pixel(8, 8, image::Rgba([4, 5, 6, 255]));
    let mut small_png = Vec::new();
    image::DynamicImage::ImageRgba8(small)
        .write_to(
            &mut std::io::Cursor::new(&mut small_png),
            image::ImageFormat::Png,
        )
        .expect("encode small avatar");
    let inlined = manifest_avatar_bytes(false, &small_png, None)
        .expect("card-sized avatar should inline")
        .expect("unlocked mint inlines avatar bytes");
    let small_img = image::load_from_memory(&inlined).expect("inlined png");
    assert!(small_img.width().max(small_img.height()) <= MANIFEST_AVATAR_MAX_DIM);
    let model = image_data_url(&small_png, 1024).expect("card-sized model input");
    assert!(model.starts_with("data:image/png;base64,"));

    // 8192×4096 RGBA expands to 128MiB and compresses far below the fetch cap.
    // Mint keeps a 512px manifest face and passes a 1024px image to the model.
    let width: u32 = 8192;
    let height: u32 = 4096;
    let decoded = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    let bomb = solid_rgba_png(width, height);
    assert!(
        bomb.len() <= MAX_AVATAR_FETCH_BYTES,
        "fixture must fit the download cap, got {} bytes",
        bomb.len()
    );
    assert!(
        bomb.len().saturating_mul(8) < decoded,
        "fixture compressed to {} bytes, decoded bitmap is {decoded}",
        bomb.len()
    );

    let served = Arc::new(AtomicBool::new(false));
    let url = serve_png_once(bomb.clone(), Arc::clone(&served));
    let baseline = resident_bytes();
    assert!(
        baseline > 0,
        "this test needs a resident-set reading to see the decoded bitmap"
    );
    let peak = Arc::new(AtomicUsize::new(baseline));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let peak = Arc::clone(&peak);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(resident_bytes(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };

    let growth_now = || peak.load(Ordering::Relaxed).saturating_sub(baseline);
    let over_budget = || growth_now().saturating_mul(2) >= decoded;

    let prepared = match fetch_avatar(&url, None).await {
        Ok(bytes) => {
            assert!(bytes.len() <= MAX_AVATAR_FETCH_BYTES);
            assert_eq!(bytes, bomb);
            Some(bytes)
        }
        Err(err) => {
            assert!(
                served.load(Ordering::Relaxed),
                "avatar host was not reached, so this was not a mint refusal: {err}"
            );
            None
        }
    };

    let decode_finished = if let Some(bytes) = prepared {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let manifest = manifest_avatar_bytes(false, &bytes, None);
            let model_input = image_data_url(&bytes, 1024);
            let _ = tx.send((manifest, model_input));
        });
        let started = Instant::now();
        let mut finished = None;
        while started.elapsed() < Duration::from_secs(120) {
            if over_budget() {
                finished = Some(Err(growth_now()));
                break;
            }
            match rx.try_recv() {
                Ok(value) => {
                    finished = Some(Ok(value));
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    finished = Some(Err(growth_now()));
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
        Some(finished.unwrap_or_else(|| Err(growth_now())))
    } else {
        None
    };

    stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
    let growth = growth_now();

    match decode_finished {
        Some(Err(seen)) => panic!(
            "card mint resident set grew by {seen} bytes for an avatar whose decoded bitmap is {decoded} bytes; the card scales the picture down only after that allocation"
        ),
        Some(Ok((manifest, model_input))) => {
            assert!(
                growth.saturating_mul(2) < decoded,
                "card mint kept {growth} extra resident bytes for a {decoded}-byte decoded avatar"
            );
            if let Ok(Some(png)) = &manifest {
                let img = image::load_from_memory(png).expect("manifest avatar png");
                assert!(img.width().max(img.height()) <= MANIFEST_AVATAR_MAX_DIM);
            }
            if let Ok(data_url) = &model_input {
                let encoded = data_url
                    .strip_prefix("data:image/png;base64,")
                    .expect("model image data url");
                use base64::Engine as _;
                let png = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .expect("model image base64");
                let img = image::load_from_memory(&png).expect("model avatar png");
                assert!(img.width().max(img.height()) <= 1024);
            }
        }
        None => {
            assert!(
                growth.saturating_mul(2) < decoded,
                "avatar fetch grew resident set by {growth} bytes before refusing a {decoded}-byte bitmap"
            );
        }
    }
}

fn solid_rgba_png(width: u32, height: u32) -> Vec<u8> {
    use png::{BitDepth, ColorType, Compression, Encoder};
    use std::io::Write;

    let mut buf = Vec::new();
    {
        let mut encoder = Encoder::new(&mut buf, width, height);
        encoder.set_color(ColorType::Rgba);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_compression(Compression::Fast);
        let mut writer = encoder.write_header().expect("png header");
        {
            let mut stream = writer.stream_writer().expect("png stream");
            let row = vec![0u8; (width as usize).saturating_mul(4)];
            for _ in 0..height {
                stream.write_all(&row).expect("png row");
            }
            stream.finish().expect("png finish");
        }
        writer.finish().expect("png end");
    }
    buf
}

fn serve_png_once(body: Vec<u8>, served: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind avatar host");
    let addr = listener.local_addr().expect("avatar host addr");
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let Ok(n) = stream.read(&mut tmp) else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|window| window == b"\r\n\r\n") || buf.len() > 65_536 {
                break;
            }
        }
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // Mark the host reached before the write so a client that refuses
        // the body is not mistaken for a connection failure.
        served.store(true, Ordering::Relaxed);
        if stream.write_all(header.as_bytes()).is_err() || stream.write_all(&body).is_err() {
            return;
        }
        let _ = stream.flush();
    });
    format!("http://{addr}/avatar.png")
}

fn resident_bytes() -> usize {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb.parse::<usize>() {
                        return kb.saturating_mul(1024);
                    }
                }
            }
        }
    }
    if let Some(kb) =
        command_stdout_usize("ps", &["-o", "rss=", "-p", &std::process::id().to_string()])
    {
        return kb.saturating_mul(1024);
    }
    #[cfg(windows)]
    if let Some(bytes) = command_stdout_usize(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "(Get-Process -Id $PID).WorkingSet64",
        ],
    ) {
        return bytes;
    }
    0
}

fn command_stdout_usize(program: &str, args: &[&str]) -> Option<usize> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().parse().ok()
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
