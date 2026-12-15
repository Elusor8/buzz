pub fn assert_relay_groups(provider: &rustls::crypto::CryptoProvider) {
    use rustls::NamedGroup::{X25519, X25519MLKEM768};

    let mut groups = provider.kx_groups.iter().map(|group| group.name());
    assert_eq!(groups.next(), Some(X25519MLKEM768));
    assert!(groups.any(|group| group == X25519));
}
