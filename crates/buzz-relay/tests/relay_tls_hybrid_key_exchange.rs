//! The relay process must negotiate a post-quantum hybrid key exchange on the
//! TLS sessions it opens for community traffic.
//!
//! `buzz-relay` installs one process-wide rustls crypto provider at startup,
//! then the Redis fan-out client builds its `ClientConfig` from that provider
//! and sends a ClientHello. A handshake that offers only classical groups can
//! be recorded and decrypted later. This test accepts the relay's real
//! ClientHello and requires a hybrid or ML-KEM group in `supported_groups`.
//!
//! S3 (rust-s3 / reqwest 0.12) and the relay's own reqwest 0.13 client copy
//! that same process provider when they build a TLS config. They do not open
//! a socket during the startup slice this test reaches, so they are not
//! captured on the wire here. Outbound `wss` is not a separate client in this
//! process.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// IANA groups whose shared secret is not recoverable by a quantum computer
/// attacking classical ECDH alone. rustls offers `X25519MLKEM768` (`0x11ec`)
/// from the aws-lc-rs provider; any one of these is enough.
const POST_QUANTUM_GROUPS: &[u16] = &[
    0x11eb, // secp256r1MLKEM768
    0x11ec, // X25519MLKEM768
    0x0200, // MLKEM512
    0x0201, // MLKEM768
    0x0202, // MLKEM1024
];

#[test]
fn relay_redis_tls_client_hello_offers_post_quantum_hybrid() {
    let pg_listener = TcpListener::bind("127.0.0.1:0").expect("bind postgres stub");
    let redis_listener = TcpListener::bind("127.0.0.1:0").expect("bind redis stub");
    pg_listener.set_nonblocking(false).expect("pg blocking");
    redis_listener
        .set_nonblocking(false)
        .expect("redis blocking");
    let pg_addr = pg_listener.local_addr().expect("pg addr");
    let redis_addr = redis_listener.local_addr().expect("redis addr");

    let hello: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let hello_for_redis = Arc::clone(&hello);
    thread::spawn(move || accept_redis(&redis_listener, &hello_for_redis));
    thread::spawn(move || accept_postgres(&pg_listener));

    let mut child = spawn_relay(pg_addr, redis_addr);
    let captured = wait_for_hello(&hello, Duration::from_secs(60));
    let _ = child.kill();
    let _ = child.wait();
    child.join_logs();

    let record = captured.unwrap_or_else(|| {
        panic!(
            "buzz-relay never sent a TLS ClientHello to REDIS_URL.\n--- stderr ---\n{}\n--- stdout ---\n{}",
            child.stderr(),
            child.stdout()
        )
    });
    let groups = supported_groups(&record).unwrap_or_else(|error| {
        panic!(
            "{error}\nclient bytes: {:02x?}\n--- stderr ---\n{}",
            &record[..record.len().min(64)],
            child.stderr()
        )
    });
    assert!(
        groups
            .iter()
            .any(|group| POST_QUANTUM_GROUPS.contains(group)),
        "relay Redis TLS ClientHello offered groups {groups:?} and no post-quantum hybrid. \
         A passive recorder of that session can recover the traffic after a cryptographically \
         relevant quantum computer exists. stderr:\n{}",
        child.stderr()
    );
}

fn spawn_relay(pg_addr: SocketAddr, redis_addr: SocketAddr) -> RelayLogs {
    let database_url = format!("postgres://relay@{pg_addr}/buzz?sslmode=disable");
    let redis_url = format!("rediss://{redis_addr}");
    let mut command = Command::new(env!("CARGO_BIN_EXE_buzz-relay"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("DATABASE_URL", database_url)
        .env("REDIS_URL", redis_url)
        .env("BUZZ_AUDIT_ENABLED", "false")
        .env("BUZZ_AUTO_MIGRATE", "false")
        .env("BUZZ_REQUIRE_RELAY_MEMBERSHIP", "false")
        .env("BUZZ_DB_POOL_SIZE", "2")
        .env("BUZZ_REDIS_POOL_SIZE", "1")
        .env("BUZZ_BIND_ADDR", "127.0.0.1:0")
        .env("BUZZ_HEALTH_PORT", "0")
        .env("BUZZ_METRICS_PORT", "0")
        .env("BUZZ_S3_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "buzz_relay=warn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(value) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", value);
    }
    if let Some(value) = std::env::var_os("SSL_CERT_DIR") {
        command.env("SSL_CERT_DIR", value);
    }
    if let Some(value) = std::env::var_os("LD_LIBRARY_PATH") {
        command.env("LD_LIBRARY_PATH", value);
    }

    let mut child = command.spawn().expect("spawn buzz-relay");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let stdout_text = Arc::new(Mutex::new(String::new()));
    let stderr_text = Arc::new(Mutex::new(String::new()));
    let stdout_buf = Arc::clone(&stdout_text);
    let stderr_buf = Arc::clone(&stderr_text);
    let stdout_thread = thread::spawn(move || drain(stdout, stdout_buf));
    let stderr_thread = thread::spawn(move || drain(stderr, stderr_buf));
    RelayLogs {
        child,
        stdout_text,
        stderr_text,
        stdout_thread: Some(stdout_thread),
        stderr_thread: Some(stderr_thread),
    }
}

struct RelayLogs {
    child: Child,
    stdout_text: Arc<Mutex<String>>,
    stderr_text: Arc<Mutex<String>>,
    stdout_thread: Option<thread::JoinHandle<()>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl RelayLogs {
    fn kill(&mut self) -> std::io::Result<()> {
        self.child.kill()
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait()
    }

    fn join_logs(&mut self) {
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }

    fn stdout(&self) -> String {
        self.stdout_text.lock().expect("stdout lock").clone()
    }

    fn stderr(&self) -> String {
        self.stderr_text.lock().expect("stderr lock").clone()
    }
}

fn drain(mut stream: impl Read, sink: Arc<Mutex<String>>) {
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let chunk = String::from_utf8_lossy(&buf[..n]);
                sink.lock().expect("log lock").push_str(&chunk);
            }
        }
    }
}

fn wait_for_hello(slot: &Mutex<Option<Vec<u8>>>, budget: Duration) -> Option<Vec<u8>> {
    let start = std::time::Instant::now();
    while start.elapsed() < budget {
        if let Some(bytes) = slot.lock().expect("hello lock").clone() {
            return Some(bytes);
        }
        thread::sleep(Duration::from_millis(50));
    }
    slot.lock().expect("hello lock").clone()
}

fn accept_redis(listener: &TcpListener, slot: &Mutex<Option<Vec<u8>>>) {
    loop {
        let Ok((mut stream, _)) = listener.accept() else {
            break;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        if let Ok(record) = read_tls_record(&mut stream) {
            let mut guard = slot.lock().expect("hello lock");
            if guard.is_none() {
                *guard = Some(record);
            }
        }
    }
}

fn read_tls_record(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while buf.len() < 5 {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before tls header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let need = 5 + record_len;
    while buf.len() < need {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf.truncate(need.min(buf.len()));
    Ok(buf)
}

fn accept_postgres(listener: &TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept() else {
            break;
        };
        thread::spawn(move || {
            let _ = serve_postgres(stream);
        });
    }
}

fn serve_postgres(mut stream: TcpStream) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    // sqlx 0.9 `establish` accepts only AuthenticationOk and ReadyForQuery
    // before the session is live. ParameterStatus is an unexpected message.
    let startup = read_startup(&mut stream)?;
    if startup_code(&startup) == 80877103 {
        stream.write_all(b"N")?;
        let _ = read_startup(&mut stream)?;
    }
    stream.write_all(&backend(b'R', &0i32.to_be_bytes()))?;
    stream.write_all(&backend(b'Z', b"I"))?;
    stream.flush()?;

    let mut saw_parse = false;
    let mut saw_describe = false;
    let mut saw_bind = false;
    let mut saw_close = false;
    let mut param_count = 0u16;
    loop {
        let message = match read_frontend(&mut stream) {
            Ok(message) => message,
            Err(_) => return Ok(()),
        };
        match message.tag {
            b'P' => {
                saw_parse = true;
                param_count = parse_param_count(&message.body);
            }
            b'D' => saw_describe = true,
            b'B' => saw_bind = true,
            b'C' => saw_close = true,
            b'E' | b'H' => {}
            b'S' => {
                let mut out = Vec::new();
                if saw_parse {
                    out.extend_from_slice(&backend(b'1', &[]));
                }
                if saw_describe {
                    out.extend_from_slice(&backend(b't', &param_description(param_count)));
                    out.extend_from_slice(&backend(b'T', &row_description()));
                }
                if saw_bind {
                    out.extend_from_slice(&backend(b'2', &[]));
                    out.extend_from_slice(&backend(b'D', &data_row()));
                    out.extend_from_slice(&backend(b'C', b"SELECT 1\0"));
                }
                if saw_close {
                    out.extend_from_slice(&backend(b'3', &[]));
                }
                out.extend_from_slice(&backend(b'Z', b"I"));
                stream.write_all(&out)?;
                stream.flush()?;
                saw_parse = false;
                saw_describe = false;
                saw_bind = false;
                saw_close = false;
                param_count = 0;
            }
            b'Q' => {
                let mut out = Vec::new();
                out.extend_from_slice(&backend(b'T', &row_description()));
                out.extend_from_slice(&backend(b'D', &data_row()));
                out.extend_from_slice(&backend(b'C', b"SELECT 1\0"));
                out.extend_from_slice(&backend(b'Z', b"I"));
                stream.write_all(&out)?;
                stream.flush()?;
            }
            b'X' => return Ok(()),
            _ => {}
        }
    }
}

struct FrontendMessage {
    tag: u8,
    body: Vec<u8>,
}

fn read_startup(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < 4 || len > 64 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "startup length",
        ));
    }
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body)?;
    Ok(body)
}

fn startup_code(body: &[u8]) -> i32 {
    if body.len() < 4 {
        return 0;
    }
    i32::from_be_bytes([body[0], body[1], body[2], body[3]])
}

fn read_frontend(stream: &mut TcpStream) -> std::io::Result<FrontendMessage> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len < 4 || len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frontend length",
        ));
    }
    let mut body = vec![0u8; len - 4];
    if len > 4 {
        stream.read_exact(&mut body)?;
    }
    Ok(FrontendMessage {
        tag: header[0],
        body,
    })
}

fn parse_param_count(body: &[u8]) -> u16 {
    let mut index = 0;
    for _ in 0..2 {
        let Some(end) = body[index..].iter().position(|byte| *byte == 0) else {
            return 0;
        };
        index += end + 1;
    }
    if index + 2 > body.len() {
        return 0;
    }
    u16::from_be_bytes([body[index], body[index + 1]])
}

fn backend(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn param_description(count: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&count.to_be_bytes());
    for _ in 0..count {
        body.extend_from_slice(&25u32.to_be_bytes());
    }
    body
}

fn row_description() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(b"result\0");
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0i16.to_be_bytes());
    body.extend_from_slice(&25u32.to_be_bytes());
    body.extend_from_slice(&(-1i16).to_be_bytes());
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&0i16.to_be_bytes());
    body
}

fn data_row() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes());
    let value = b"0";
    body.extend_from_slice(&(value.len() as i32).to_be_bytes());
    body.extend_from_slice(value);
    body
}

/// `supported_groups` (extension 10) from a TLS 1.2/1.3 ClientHello record.
fn supported_groups(record: &[u8]) -> Result<Vec<u16>, String> {
    if record.len() < 5 || record[0] != 22 {
        return Err(format!(
            "expected a TLS handshake record, got {} bytes starting {:02x?}",
            record.len(),
            &record[..record.len().min(8)]
        ));
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + record_len {
        return Err("truncated TLS record".to_string());
    }
    let handshake = &record[5..5 + record_len];
    if handshake.first().copied() != Some(1) {
        return Err("TLS record is not a ClientHello".to_string());
    }
    if handshake.len() < 4 {
        return Err("short handshake header".to_string());
    }
    let mut index = 4;
    let need = |cursor: usize, len: usize| -> Result<(), String> {
        if cursor + len > handshake.len() {
            Err("ClientHello truncated".to_string())
        } else {
            Ok(())
        }
    };
    need(index, 34)?;
    index += 2 + 32;
    need(index, 1)?;
    let session_len = handshake[index] as usize;
    index += 1;
    need(index, session_len)?;
    index += session_len;
    need(index, 2)?;
    let cipher_len = u16::from_be_bytes([handshake[index], handshake[index + 1]]) as usize;
    need(index, 2 + cipher_len)?;
    index += 2 + cipher_len;
    need(index, 1)?;
    let compression_len = handshake[index] as usize;
    need(index, 1 + compression_len)?;
    index += 1 + compression_len;
    need(index, 2)?;
    let extensions_len = u16::from_be_bytes([handshake[index], handshake[index + 1]]) as usize;
    index += 2;
    need(index, extensions_len)?;
    let extensions_end = index + extensions_len;
    while index + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([handshake[index], handshake[index + 1]]);
        let extension_len =
            u16::from_be_bytes([handshake[index + 2], handshake[index + 3]]) as usize;
        index += 4;
        need(index, extension_len)?;
        let data = &handshake[index..index + extension_len];
        index += extension_len;
        if extension_type == 0x000a {
            if data.len() < 2 {
                return Err("empty supported_groups".to_string());
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            if data.len() < 2 + list_len || list_len % 2 != 0 {
                return Err("malformed supported_groups".to_string());
            }
            let mut groups = Vec::with_capacity(list_len / 2);
            let mut cursor = 2;
            while cursor < 2 + list_len {
                groups.push(u16::from_be_bytes([data[cursor], data[cursor + 1]]));
                cursor += 2;
            }
            return Ok(groups);
        }
    }
    Err("ClientHello has no supported_groups extension".to_string())
}
