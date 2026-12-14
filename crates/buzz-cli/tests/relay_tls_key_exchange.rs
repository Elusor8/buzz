// A separate test binary isolates rustls's process-wide default provider.
#[tokio::test]
async fn cli_prefers_hybrid_key_exchange() {
    assert_eq!(buzz_cli::run_from_args(["buzz", "--version"]).await, 0);
    let provider = rustls::crypto::CryptoProvider::get_default().expect("CLI installed a provider");
    assert_eq!(
        provider.kx_groups.first().map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}
