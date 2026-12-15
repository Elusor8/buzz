#[path = "../../test_support/relay_tls.rs"]
mod relay_tls;

// A separate test binary isolates rustls's process-wide default provider.
#[tokio::test]
async fn cli_prefers_hybrid_key_exchange() {
    assert_eq!(buzz_cli::run_from_args(["buzz", "--help"]).await, 0);
    let provider = rustls::crypto::CryptoProvider::get_default().expect("CLI installed a provider");
    relay_tls::assert_relay_groups(provider);
}
