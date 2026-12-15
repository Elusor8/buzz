pub fn assert_installed_provider(test_name: &str, install: impl FnOnce()) {
    use rustls::crypto::CryptoProvider;
    use rustls::NamedGroup::{X25519, X25519MLKEM768};

    // Rustls defaults are process-wide and cannot be reset between unit tests.
    const CHILD: &str = "BUZZ_PROVIDER_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--color", "never"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        // libtest exits successfully even when the filter matches nothing.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected = format!("test {test_name} ... ok");
        assert!(
            output.status.success() && stdout.lines().any(|line| line == expected),
            "expected passing provider test {test_name} in child:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    assert!(CryptoProvider::get_default().is_none());
    install();
    let provider = CryptoProvider::get_default().expect("startup installed a TLS provider");
    let mut groups = provider.kx_groups.iter().map(|group| group.name());
    assert_eq!(groups.next(), Some(X25519MLKEM768));
    assert!(groups.any(|group| group == X25519));
}
