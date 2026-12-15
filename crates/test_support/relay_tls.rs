pub fn assert_installed_provider(install: impl FnOnce()) {
    use rustls::crypto::CryptoProvider;
    use rustls::NamedGroup::{X25519, X25519MLKEM768};

    // Rustls defaults are process-wide and cannot be reset between unit tests.
    const CHILD: &str = "BUZZ_PROVIDER_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("prefers_hybrid_key_exchange")
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    assert!(CryptoProvider::get_default().is_none());
    install();
    let provider = CryptoProvider::get_default().expect("startup installed a TLS provider");
    let mut groups = provider.kx_groups.iter().map(|group| group.name());
    assert_eq!(groups.next(), Some(X25519MLKEM768));
    assert!(groups.any(|group| group == X25519));
}
