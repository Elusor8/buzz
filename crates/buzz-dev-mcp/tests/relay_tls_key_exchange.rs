//! These tests fail while the developer MCP process offers only classical TLS
//! key exchange. They pass once that process's relay and tool HTTPS/WSS
//! clients offer a hybrid or post-quantum group.

use std::io::Write;
use std::process::{Command, Stdio};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test_support/tls_client_hello.rs"
));

fn buzz_multicall() -> String {
    let exe = env!("CARGO_BIN_EXE_buzz-dev-mcp");
    let dir = std::env::temp_dir().join(format!(
        "buzz-dev-mcp-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let link = dir.join("buzz");
    std::os::unix::fs::symlink(exe, &link).expect("symlink argv0 to buzz");
    link.to_string_lossy().into_owned()
}

fn spawn_buzz(port: u16, args: &[&str], secret: &str) -> Result<std::process::Child, String> {
    let bin = buzz_multicall();
    Command::new(&bin)
        .args(args)
        .env("BUZZ_PRIVATE_KEY", secret)
        .env("BUZZ_RELAY_URL", format!("https://127.0.0.1:{port}"))
        .env_remove("BUZZ_AUTH_TAG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {bin}: {e}"))
}

#[test]
fn dev_mcp_https_relay_client_hello_offers_hybrid_key_exchange() {
    let secret = ephemeral_secret_hex();
    let offered = capture_offered_groups(|port| {
        let relay = format!("https://127.0.0.1:{port}");
        spawn_buzz(port, &["--relay", &relay, "users", "get"], &secret)
    })
    .unwrap_or_else(|err| panic!("{}", redact(&err, &secret)));
    assert_offers_hybrid(&offered);
}

#[test]
fn dev_mcp_wss_relay_client_hello_offers_hybrid_key_exchange() {
    let secret = ephemeral_secret_hex();
    let offered = capture_offered_groups(|port| {
        let relay = format!("https://127.0.0.1:{port}");
        spawn_buzz(
            port,
            &[
                "--relay",
                &relay,
                "users",
                "set-presence",
                "--status",
                "online",
            ],
            &secret,
        )
    })
    .unwrap_or_else(|err| panic!("{}", redact(&err, &secret)));
    assert_offers_hybrid(&offered);
}

#[test]
fn dev_mcp_view_image_https_client_hello_offers_hybrid_key_exchange() {
    let offered = capture_offered_groups(|port| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_buzz-dev-mcp"))
            .env_remove("BUZZ_PRIVATE_KEY")
            .env_remove("BUZZ_AUTH_TAG")
            .env_remove("BUZZ_RELAY_URL")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn buzz-dev-mcp: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("mcp stdin")?;
        let mut stdout = child.stdout.take().ok_or("mcp stdout")?;
        let url = format!("https://127.0.0.1:{port}/pixel.png");
        thread::spawn(move || {
            let _ = writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"tls-probe","version":"0"}}}}}}"#
            );
            let _ = stdin.flush();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(15) && !buf.windows(6).any(|w| w == b"\"id\":1" || w == b"\"id\": 1")
            {
                match stdout.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            let call = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}
{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"view_image","arguments":{{"source":"{url}"}}}}}}"#
            );
            let _ = stdin.write_all(call.as_bytes());
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
            // Hold stdin open and drain stdout so the server can open TLS.
            while stdout.read(&mut tmp).ok().filter(|n| *n > 0).is_some() {}
            drop(stdin);
        });
        Ok(child)
    })
    .expect("view_image TLS ClientHello");
    assert_offers_hybrid(&offered);
}
