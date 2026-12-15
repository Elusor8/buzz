//! Send an @mention event to a Buzz channel targeting a specific pubkey.
//! Usage: mention <channel_uuid> <target_pubkey_hex> <message>

use buzz_test_client::BuzzTestClient;
use nostr::{EventBuilder, Keys, Kind, Tag};

fn install_relay_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
#[path = "../../../test_support/relay_tls.rs"]
mod relay_tls;

#[test]
fn mention_prefers_hybrid_key_exchange() {
    relay_tls::assert_installed_provider(
        "mention_prefers_hybrid_key_exchange",
        install_relay_tls_provider,
    );
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // rustls needs a CryptoProvider even for plain ws:// connections.
    install_relay_tls_provider();
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("Usage: mention <channel_uuid> <target_pubkey_hex> <message>");
        std::process::exit(1);
    }
    let channel_id = &args[1];
    let target_pubkey = &args[2];
    let message = args[3..].join(" ");

    let url = std::env::var("BUZZ_RELAY_URL").unwrap_or_else(|_| "ws://localhost:3000".into());
    let keys = Keys::generate();
    println!("Sender pubkey: {}", keys.public_key().to_hex());

    let mut client = BuzzTestClient::connect(&url, &keys).await?;

    let h_tag = Tag::parse(["h", channel_id])?;
    let p_tag = Tag::parse(["p", target_pubkey])?;
    let event = EventBuilder::new(Kind::Custom(9), message)
        .tags([h_tag, p_tag])
        .sign_with_keys(&keys)?;

    let ok = client.send_event(event).await?;
    if ok.accepted {
        println!("✅ @mention sent: {}", ok.event_id);
    } else {
        eprintln!("❌ Rejected: {}", ok.message);
    }
    Ok(())
}
