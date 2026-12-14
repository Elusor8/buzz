// Shared probe for the TLS ClientHello produced by shipped Buzz clients.
//
// Included by integration tests. The security property is that the client
// offers a hybrid or post-quantum named group, so a peer that supports one
// can select it. A ClientHello that lists only classical groups (X25519,
// secp256r1, secp384r1) lets a recorder decrypt the session later if that
// classical share is broken.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

/// Hybrid and pure post-quantum groups from the TLS NamedGroup registry
/// (draft-ietf-tls-ecdhe-mlkem / FIPS 203). Classical groups are absent.
const POST_QUANTUM_GROUPS: &[u16] = &[
    0x11eb, // secp256r1MLKEM768
    0x11ec, // X25519MLKEM768
    0x0200, // MLKEM512
    0x0201, // MLKEM768
    0x0202, // MLKEM1024
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedGroups {
    pub named_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
}

impl OfferedGroups {
    pub fn offers_post_quantum(&self) -> bool {
        self.named_groups
            .iter()
            .chain(self.key_share_groups.iter())
            .any(|group| POST_QUANTUM_GROUPS.contains(group))
    }
}

/// Fresh identity for a relay client. The secret exists only in memory for
/// the child process and is never written into the test source.
pub fn ephemeral_secret_hex() -> String {
    nostr::Keys::generate().secret_key().to_secret_hex()
}

pub fn redact(text: &str, secret_hex: &str) -> String {
    text.replace(secret_hex, "[redacted]")
}

/// Bind `127.0.0.1:0`, run `spawn` with the chosen port, and return the
/// groups in the first TLS ClientHello sent to that port.
pub fn capture_offered_groups<F>(spawn: F) -> Result<OfferedGroups, String>
where
    F: FnOnce(u16) -> Result<Child, String>,
{
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;

    let mut child = spawn(port)?;
    let start = Instant::now();
    let mut stream = None;
    while start.elapsed() < Duration::from_secs(25) {
        match listener.accept() {
            Ok((sock, _)) => {
                stream = Some(sock);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                    let stderr = read_stderr(&mut child);
                    return Err(format!(
                        "client exited ({status}) before opening TLS: {stderr}"
                    ));
                }
                thread::sleep(Duration::from_millis(30));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    let Some(mut stream) = stream else {
        let _ = child.kill();
        let stderr = read_stderr(&mut child);
        return Err(format!("no TLS connection within 25s. stderr: {stderr}"));
    };

    let hello = match read_client_hello(&mut stream) {
        Ok(hello) => hello,
        Err(err) => {
            let _ = child.kill();
            return Err(err);
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    parse_client_hello(&hello)
}

fn read_stderr(child: &mut Child) -> String {
    let Some(stderr) = child.stderr.as_mut() else {
        return String::new();
    };
    let mut buf = String::new();
    let _ = stderr.read_to_string(&mut buf);
    // Keep failure output small. The identity secret is passed by environment
    // and must not be echoed if a child dumps its environment.
    if buf.len() > 2000 {
        buf.truncate(2000);
    }
    buf
}

fn read_client_hello(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hello) = extract_client_hello(&buf) {
                    return Ok(hello);
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if let Some(hello) = extract_client_hello(&buf) {
                    return Ok(hello);
                }
            }
            Err(err) => return Err(format!("reading ClientHello: {err}")),
        }
    }
    Err(format!(
        "peer closed or stalled before a full ClientHello ({} bytes)",
        buf.len()
    ))
}

/// Return the first handshake message when `buf` holds it across TLS records.
fn extract_client_hello(buf: &[u8]) -> Option<Vec<u8>> {
    let mut handshake = Vec::new();
    let mut offset = 0;
    while offset + 5 <= buf.len() {
        let record_type = buf[offset];
        let length = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        let record_end = offset + 5 + length;
        if record_end > buf.len() {
            return None;
        }
        if record_type == 0x16 {
            handshake.extend_from_slice(&buf[offset + 5..record_end]);
        }
        offset = record_end;
        if handshake.len() >= 4 {
            let msg_len = u24(&handshake[1..4]);
            if handshake.len() >= 4 + msg_len {
                return Some(handshake[..4 + msg_len].to_vec());
            }
        }
    }
    None
}

fn u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}

pub fn parse_client_hello(message: &[u8]) -> Result<OfferedGroups, String> {
    if message.first().copied() != Some(0x01) {
        return Err(format!(
            "first handshake message is not ClientHello (type {:02x})",
            message.first().copied().unwrap_or(0)
        ));
    }
    if message.len() < 4 {
        return Err("truncated handshake header".into());
    }
    let msg_len = u24(&message[1..4]);
    if message.len() < 4 + msg_len {
        return Err("truncated ClientHello".into());
    }
    let body = &message[4..4 + msg_len];
    // legacy_version (2) + random (32)
    let mut i = 34;
    if body.len() < i + 1 {
        return Err("truncated ClientHello session id".into());
    }
    let session_len = body[i] as usize;
    i += 1 + session_len;
    if body.len() < i + 2 {
        return Err("truncated ClientHello cipher suites".into());
    }
    let cipher_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + cipher_len;
    if body.len() < i + 1 {
        return Err("truncated ClientHello compression".into());
    }
    let comp_len = body[i] as usize;
    i += 1 + comp_len;
    if body.len() < i + 2 {
        return Err("ClientHello has no extensions".into());
    }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if body.len() < i + ext_len {
        return Err("truncated ClientHello extensions".into());
    }
    let extensions = &body[i..i + ext_len];
    let mut named_groups = Vec::new();
    let mut key_share_groups = Vec::new();
    let mut j = 0;
    while j + 4 <= extensions.len() {
        let ext_type = u16::from_be_bytes([extensions[j], extensions[j + 1]]);
        let ext_len = u16::from_be_bytes([extensions[j + 2], extensions[j + 3]]) as usize;
        j += 4;
        if j + ext_len > extensions.len() {
            return Err("truncated extension".into());
        }
        let data = &extensions[j..j + ext_len];
        j += ext_len;
        if ext_type == 0x000a {
            named_groups = parse_u16_list(data)?;
        } else if ext_type == 0x0033 {
            key_share_groups = parse_key_share_groups(data)?;
        }
    }
    if named_groups.is_empty() && key_share_groups.is_empty() {
        return Err("ClientHello advertised no key exchange groups".into());
    }
    Ok(OfferedGroups {
        named_groups,
        key_share_groups,
    })
}

fn parse_u16_list(data: &[u8]) -> Result<Vec<u16>, String> {
    if data.len() < 2 {
        return Err("truncated named group list".into());
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + len || len % 2 != 0 {
        return Err("malformed named group list".into());
    }
    let mut groups = Vec::new();
    let mut i = 2;
    while i < 2 + len {
        groups.push(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    Ok(groups)
}

fn parse_key_share_groups(data: &[u8]) -> Result<Vec<u16>, String> {
    if data.len() < 2 {
        return Err("truncated key share list".into());
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + len {
        return Err("malformed key share list".into());
    }
    let list = &data[2..2 + len];
    let mut groups = Vec::new();
    let mut i = 0;
    while i + 4 <= list.len() {
        let group = u16::from_be_bytes([list[i], list[i + 1]]);
        let share_len = u16::from_be_bytes([list[i + 2], list[i + 3]]) as usize;
        i += 4;
        if i + share_len > list.len() {
            return Err("truncated key share entry".into());
        }
        i += share_len;
        groups.push(group);
    }
    Ok(groups)
}

pub fn assert_offers_hybrid(offered: &OfferedGroups) {
    assert!(
        offered.offers_post_quantum(),
        "TLS ClientHello offered only classical key exchange (named groups {:04x?}, key shares {:04x?}). A peer cannot select a hybrid post-quantum share, so a recording of the session stays decryptable if that classical key exchange is broken.",
        offered.named_groups, offered.key_share_groups
    );
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    fn client_hello(named_groups: &[u16], key_shares: &[(u16, &[u8])]) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut group_body = Vec::new();
        group_body.extend_from_slice(&((named_groups.len() * 2) as u16).to_be_bytes());
        for group in named_groups {
            group_body.extend_from_slice(&group.to_be_bytes());
        }
        extensions.extend_from_slice(&0x000au16.to_be_bytes());
        extensions.extend_from_slice(&(group_body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&group_body);

        let mut shares = Vec::new();
        for (group, share) in key_shares {
            shares.extend_from_slice(&group.to_be_bytes());
            shares.extend_from_slice(&(share.len() as u16).to_be_bytes());
            shares.extend_from_slice(share);
        }
        let mut share_body = Vec::new();
        share_body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        share_body.extend_from_slice(&shares);
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(share_body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&share_body);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0); // empty session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut message = vec![0x01];
        let len = body.len();
        message.push((len >> 16) as u8);
        message.push((len >> 8) as u8);
        message.push(len as u8);
        message.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    #[test]
    fn parser_sees_hybrid_group_and_classical_key_share() {
        let record = client_hello(&[0x001d, 0x11ec], &[(0x001d, &[0xab; 32])]);
        let hello = extract_client_hello(&record).expect("record holds a ClientHello");
        let offered = parse_client_hello(&hello).expect("parse");
        assert_eq!(offered.named_groups, vec![0x001d, 0x11ec]);
        assert_eq!(offered.key_share_groups, vec![0x001d]);
        assert!(offered.offers_post_quantum());
    }

    #[test]
    fn parser_rejects_classical_only_offer() {
        let record = client_hello(&[0x001d, 0x0017, 0x0018], &[(0x001d, &[0xcd; 32])]);
        let hello = extract_client_hello(&record).expect("record holds a ClientHello");
        let offered = parse_client_hello(&hello).expect("parse");
        assert!(!offered.offers_post_quantum());
    }

    #[test]
    fn parser_reassembles_handshake_split_across_records() {
        let record = client_hello(&[0x11ec], &[(0x11ec, &[0x01; 8])]);
        let header = &record[..5];
        let payload = &record[5..];
        let split = payload.len() / 2;
        let mut first = header.to_vec();
        first[3..5].copy_from_slice(&(split as u16).to_be_bytes());
        first.extend_from_slice(&payload[..split]);
        let mut second = header.to_vec();
        second[3..5].copy_from_slice(&((payload.len() - split) as u16).to_be_bytes());
        second.extend_from_slice(&payload[split..]);
        first.extend_from_slice(&second);
        assert!(extract_client_hello(&first[..first.len() - 3]).is_none());
        let hello = extract_client_hello(&first).expect("reassembled");
        let offered = parse_client_hello(&hello).expect("parse");
        assert_eq!(offered.named_groups, vec![0x11ec]);
    }
}
