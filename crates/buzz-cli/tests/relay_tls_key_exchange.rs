//! These tests fail while the `buzz` CLI offers only classical TLS key
//! exchange on relay HTTPS and WSS. They pass once those clients offer a
//! hybrid or post-quantum group.

use std::process::{Command, Stdio};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test_support/tls_client_hello.rs"
));

fn spawn_buzz(port: u16, args: &[&str], secret: &str) -> Result<std::process::Child, String> {
    Command::new(env!("CARGO_BIN_EXE_buzz"))
        .args(args)
        .env("BUZZ_PRIVATE_KEY", secret)
        .env("BUZZ_RELAY_URL", format!("https://127.0.0.1:{port}"))
        .env_remove("BUZZ_AUTH_TAG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn buzz: {e}"))
}

#[test]
fn buzz_cli_https_relay_client_hello_offers_hybrid_key_exchange() {
    let secret = ephemeral_secret_hex();
    let offered = capture_offered_groups(|port| {
        let relay = format!("https://127.0.0.1:{port}");
        spawn_buzz(port, &["--relay", &relay, "users", "get"], &secret)
    })
    .unwrap_or_else(|err| panic!("{}", redact(&err, &secret)));
    assert_offers_hybrid(&offered);
}

#[test]
fn buzz_cli_wss_relay_client_hello_offers_hybrid_key_exchange() {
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
