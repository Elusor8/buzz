#[path = "../../test_support/relay_tls.rs"]
mod relay_tls;

#[test]
fn cli_prefers_hybrid_key_exchange() {
    relay_tls::assert_installed_provider(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(
            runtime.block_on(buzz_cli::run_from_args(["buzz", "--help"])),
            0
        );
    });
}
