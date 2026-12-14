//! This test fails while `buzz-acp` offers only classical TLS key exchange on
//! its relay WebSocket. It passes once that client offers a hybrid or
//! post-quantum group.

use std::process::{Command, Stdio};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test_support/tls_client_hello.rs"
));

#[test]
fn buzz_acp_wss_relay_client_hello_offers_hybrid_key_exchange() {
    let secret = ephemeral_secret_hex();
    let offered = capture_offered_groups(|port| {
        let relay = format!("wss://127.0.0.1:{port}");
        Command::new(env!("CARGO_BIN_EXE_buzz-acp"))
            .args(["--lazy-pool", "--relay-url", &relay])
            .env("BUZZ_PRIVATE_KEY", &secret)
            .env_remove("BUZZ_AUTH_TAG")
            .env_remove("BUZZ_ACP_SETUP_PAYLOAD")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn buzz-acp: {e}"))
    })
    .unwrap_or_else(|err| panic!("{}", redact(&err, &secret)));
    assert_offers_hybrid(&offered);
}
