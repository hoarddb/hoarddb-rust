// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! A scripted hoardDB server for failure-path tests: real TLS 1.3, a real
//! scram-argon2id login, and a handler the test supplies for every later frame.
//! Certificates are minted per test run, so no private key is checked in.

#![allow(dead_code)]

use hoarddb::rawdoc::{self, RawDoc, RawEntry};
use hoarddb::{auth, Frame, Options};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub type Stream = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

pub const PASSWORD: &str = "sekret-password-123";
pub const SALT: [u8; 16] = [7; 16];
pub const FOREIGN_SALT: [u8; 16] = [9; 16];

pub const AUTH: u8 = 0x01;
pub const AUTH_OK: u8 = 0x02;
pub const AUTH_FAIL: u8 = 0x03;
pub const AUTH_CHALLENGE: u8 = 0x05;
pub const PING: u8 = 0xA0;
pub const PONG: u8 = 0xA1;
pub const ERROR: u8 = 0xA2;
pub const RING_KEYED: u8 = 0xDC;
pub const RING_ADMIN: u8 = 0xDD;
pub const RING_TOPOLOGY: u8 = 0xDE;
pub const RING_REPLY: u8 = 0xDF;
pub const RING_BATCH: u8 = 0xE0;

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TestCert {
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
    /// The raw public key bytes as the SubjectPublicKeyInfo carries them.
    pub public_key: Vec<u8>,
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn certificate(sig_alg: &[u8], spki: &[u8], sign: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let version = tlv(0xA0, &tlv(0x02, &[2]));
    let serial = tlv(0x02, &[1]);
    // CN=hoarddb-test
    let cn = seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0C, b"hoarddb-test")]);
    let name = seq(&[&tlv(0x31, &cn)]);
    let validity = seq(&[&tlv(0x17, b"250101000000Z"), &tlv(0x17, b"450101000000Z")]);
    let tbs = seq(&[&version, &serial, sig_alg, &name, &validity, &name, spki]);
    let signature = sign(&tbs);
    seq(&[&tbs, sig_alg, &bit_string(&signature)])
}

/// A self-signed ed25519 certificate, the kind a hoardDB node presents.
pub fn ed25519_cert() -> TestCert {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let public_key = pair.public_key().as_ref().to_vec();
    let alg = seq(&[&tlv(0x06, &[0x2B, 0x65, 0x70])]);
    let spki = seq(&[&alg, &bit_string(&public_key)]);
    let cert_der = certificate(&alg, &spki, |tbs| pair.sign(tbs).as_ref().to_vec());
    TestCert {
        cert_der,
        key_pkcs8: pkcs8.as_ref().to_vec(),
        public_key,
    }
}

/// A self-signed ECDSA P-256 certificate: not a key type a hoardDB node presents.
pub fn p256_cert() -> TestCert {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public_key = pair.public_key().as_ref().to_vec();
    let sig_alg = seq(&[&tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    let key_alg = seq(&[
        &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let spki = seq(&[&key_alg, &bit_string(&public_key)]);
    let cert_der = certificate(&sig_alg, &spki, |tbs| {
        pair.sign(&rng, tbs).unwrap().as_ref().to_vec()
    });
    TestCert {
        cert_der,
        key_pkcs8: pkcs8.as_ref().to_vec(),
        public_key,
    }
}

fn server_config(cert: &TestCert) -> Arc<rustls::ServerConfig> {
    // The driver uses this provider; see the note in src/conn.rs.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert_der.clone().into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pkcs8.clone().into()),
        )
        .unwrap();
    config.alpn_protocols = vec![b"hoarddb/1".to_vec()];
    Arc::new(config)
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

/// What the fake server does with the login of one accepted connection.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Login {
    /// A correct exchange.
    Ok,
    /// Close the socket before TLS: the dial is refused.
    Drop,
    /// Answer the proof with AUTH_FAIL CREDENTIALS, as for a disabled or re-created user.
    Credentials,
    /// Answer client-first with AUTH_FAIL RATE_LIMITED and close.
    RateLimited,
    /// Answer client-first with AUTH_FAIL INTERNAL and close.
    Internal,
    /// Answer client-first with AUTH_FAIL PROTOCOL_MISMATCH and close.
    ProtocolMismatch,
    /// Offer a salt the session's keys were not derived from.
    ForeignSalt,
    /// Answer client-first with the all-zero-ID OVERLOADED refusal and close.
    Overloaded,
}

fn session_keys() -> &'static auth::SessionKeys {
    static KEYS: OnceLock<auth::SessionKeys> = OnceLock::new();
    KEYS.get_or_init(|| auth::derive_keys(PASSWORD.as_bytes(), &SALT, 3, 65536, 4).unwrap())
}

pub fn send(stream: &mut Stream, opcode: u8, id: [u8; 16], payload: Vec<u8>) {
    let bytes = Frame::new(opcode, id, payload).encode().unwrap();
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

pub fn error_payload(code: i32, message: &str) -> Vec<u8> {
    RawDoc {
        entries: vec![
            RawEntry::i32("code", code),
            RawEntry::string("message", message),
        ],
    }
    .encode()
}

pub fn error_with_outcome(code: i32, message: &str, write_outcome: &str) -> Vec<u8> {
    RawDoc {
        entries: vec![
            RawEntry::i32("code", code),
            RawEntry::string("message", message),
            RawEntry::string("write_outcome", write_outcome),
        ],
    }
    .encode()
}

fn auth_fail(reason: i32, message: &str) -> Vec<u8> {
    RawDoc {
        entries: vec![
            RawEntry::i32("reason", reason),
            RawEntry::string("message", message),
        ],
    }
    .encode()
}

fn login(stream: &mut Stream, mode: Login, counters: &Counters) -> bool {
    let Ok(first) = hoarddb::read_frame_from(stream) else {
        return false;
    };
    match mode {
        Login::RateLimited => {
            send(
                stream,
                AUTH_FAIL,
                first.request_id,
                auth_fail(6, "too many failed logins from this address"),
            );
            return false;
        }
        Login::Internal => {
            send(
                stream,
                AUTH_FAIL,
                first.request_id,
                auth_fail(8, "this node has not received its user configuration yet"),
            );
            return false;
        }
        Login::ProtocolMismatch => {
            send(
                stream,
                AUTH_FAIL,
                first.request_id,
                auth_fail(5, "the server speaks protocol 2, the client sent 1"),
            );
            return false;
        }
        Login::Overloaded => {
            send(
                stream,
                ERROR,
                [0; 16],
                error_payload(0x0D, "the server is at its connection limit"),
            );
            return false;
        }
        _ => {}
    }
    let message = rawdoc::parse(&first.payload)
        .unwrap()
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let bare = message.strip_prefix("n,,").unwrap().to_string();
    let client_nonce = bare.split_once(",r=").unwrap().1.to_string();
    let server_nonce = auth::random_nonce_b64().unwrap();
    let salt = if mode == Login::ForeignSalt {
        FOREIGN_SALT
    } else {
        SALT
    };
    let server_first = auth::server_first(&client_nonce, &server_nonce, &salt, 3, 65536, 4);
    send(
        stream,
        AUTH_CHALLENGE,
        first.request_id,
        RawDoc {
            entries: vec![RawEntry::string("message", &server_first)],
        }
        .encode(),
    );
    let Ok(proof) = hoarddb::read_frame_from(stream) else {
        return false;
    };
    counters.proofs.fetch_add(1, Ordering::SeqCst);
    if mode == Login::Credentials {
        counters.failed_logins.fetch_add(1, Ordering::SeqCst);
        send(
            stream,
            AUTH_FAIL,
            proof.request_id,
            auth_fail(1, "invalid username or password"),
        );
        return false;
    }
    let auth_message = auth::auth_message(
        &bare,
        &server_first,
        &format!("{client_nonce}{server_nonce}"),
    );
    let (_, signature) = auth::proof_and_signature(session_keys(), &auth_message);
    send(
        stream,
        AUTH_OK,
        proof.request_id,
        RawDoc {
            entries: vec![
                RawEntry::bool("success", true),
                RawEntry::string("server_final", &auth::server_final(&signature)),
                RawEntry::i32("protocol_version", 1),
                RawEntry::i32("password_min_length", 8),
            ],
        }
        .encode(),
    );
    true
}

// ---------------------------------------------------------------------------
// The fake server
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Counters {
    /// TCP connections accepted.
    pub dials: AtomicUsize,
    /// AUTH_PROOF frames received.
    pub proofs: AtomicUsize,
    /// Proofs answered with AUTH_FAIL: what the real server's limiter counts.
    pub failed_logins: AtomicUsize,
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub conn: usize,
    pub opcode: u8,
    pub request_id: [u8; 16],
    pub payload: Vec<u8>,
}

pub struct Fake {
    pub addr: String,
    pub cert: TestCert,
    pub counters: Arc<Counters>,
    pub frames: Arc<Mutex<Vec<Seen>>>,
}

/// One request as the handler sees it: `conn` counts accepted connections from 0 and
/// `index` counts the frames after login on that connection from 0.
pub struct Request<'a> {
    pub conn: usize,
    pub index: usize,
    pub frame: &'a Frame,
}

impl Fake {
    /// Start a fake on 127.0.0.1 with an ed25519 certificate.
    pub fn start(
        login_mode: impl Fn(usize) -> Login + Send + Sync + 'static,
        handler: impl Fn(&Request, &mut Stream) -> bool + Send + Sync + 'static,
    ) -> Fake {
        Fake::start_on("127.0.0.1:0", ed25519_cert(), login_mode, handler).unwrap()
    }

    /// Start a fake on a chosen listen address and certificate. The handler returns
    /// false to close the connection.
    pub fn start_on(
        listen: &str,
        cert: TestCert,
        login_mode: impl Fn(usize) -> Login + Send + Sync + 'static,
        handler: impl Fn(&Request, &mut Stream) -> bool + Send + Sync + 'static,
    ) -> std::io::Result<Fake> {
        let listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?.to_string();
        let fake = Fake {
            addr,
            cert: cert.clone(),
            counters: Arc::new(Counters::default()),
            frames: Arc::new(Mutex::new(Vec::new())),
        };
        let counters = fake.counters.clone();
        let frames = fake.frames.clone();
        let config = server_config(&cert);
        let login_mode = Arc::new(login_mode);
        let handler = Arc::new(handler);
        // The accept loop and its connection threads end with the test process.
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { return };
                let conn = counters.dials.fetch_add(1, Ordering::SeqCst);
                let (counters, frames, config) = (counters.clone(), frames.clone(), config.clone());
                let (login_mode, handler) = (login_mode.clone(), handler.clone());
                std::thread::spawn(move || {
                    let mode = login_mode(conn);
                    if mode == Login::Drop {
                        return;
                    }
                    let tls = rustls::ServerConnection::new(config).unwrap();
                    let mut stream = rustls::StreamOwned::new(tls, tcp);
                    if !login(&mut stream, mode, &counters) {
                        return;
                    }
                    let mut index = 0;
                    while let Ok(frame) = hoarddb::read_frame_from(&mut stream) {
                        frames.lock().unwrap().push(Seen {
                            conn,
                            opcode: frame.opcode,
                            request_id: frame.request_id,
                            payload: frame.payload.clone(),
                        });
                        let request = Request {
                            conn,
                            index,
                            frame: &frame,
                        };
                        if !handler(&request, &mut stream) {
                            return;
                        }
                        index += 1;
                    }
                });
            }
        });
        Ok(fake)
    }

    /// Options that reach this fake in insecure mode with short timeouts.
    pub fn options(&self) -> Options {
        Options {
            addr: self.addr.clone(),
            user: "u".into(),
            password: PASSWORD.into(),
            insecure_reason: Some("a scripted test server".into()),
            request_timeout: Duration::from_millis(400),
            dial_timeout: Duration::from_secs(5),
            ..Default::default()
        }
    }

    /// This fake's key fingerprint, as a pin.
    pub fn fingerprint(&self) -> String {
        hoarddb::trust::fingerprint_key(&self.cert.public_key).unwrap()
    }

    pub fn key_hex(&self) -> String {
        hex::encode(&self.cert.public_key)
    }

    pub fn dials(&self) -> usize {
        self.counters.dials.load(Ordering::SeqCst)
    }

    pub fn failed_logins(&self) -> usize {
        self.counters.failed_logins.load(Ordering::SeqCst)
    }

    /// Every frame of one opcode the fake received after a login, in arrival order.
    pub fn seen(&self, opcode: u8) -> Vec<Seen> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.opcode == opcode)
            .cloned()
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Replies from the frozen vectors
// ---------------------------------------------------------------------------

fn vectors() -> &'static serde_json::Value {
    static VECTORS: OnceLock<serde_json::Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        let raw = std::fs::read_to_string("testdata/driver-vectors/v1.json").unwrap();
        let mut de = serde_json::Deserializer::from_str(&raw);
        de.disable_recursion_limit();
        serde::Deserialize::deserialize(&mut de).unwrap()
    })
}

/// The response payload of one named exchange vector.
pub fn vector_response(name: &str) -> Vec<u8> {
    let row = vectors()["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("no vector named {name:?}"));
    hex::decode(row["response"]["payload_hex"].as_str().unwrap()).unwrap()
}

/// Every `ring admin:` vector that carries a success reply, as (name, payload).
pub fn admin_replies() -> Vec<(String, Vec<u8>)> {
    vectors()["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            row["name"].as_str().unwrap().starts_with("ring admin:")
                && row["response"]["opcode_name"] == "RING_REPLY"
        })
        .map(|row| {
            (
                row["name"].as_str().unwrap().to_string(),
                hex::decode(row["response"]["payload_hex"].as_str().unwrap()).unwrap(),
            )
        })
        .collect()
}

/// The describe_bucket reply of app.User: `_id_`, `Name` string, `Purchases` fifoStore.
pub fn describe_user_bucket() -> Vec<u8> {
    vector_response("ring admin: describe a bucket")
}

/// A `get` reply that found the document {_id_: "ada", Name: "Ada"}.
pub fn get_found() -> Vec<u8> {
    vector_response("ring keyed: get one document")
}

/// A lone write reply saying `applied`.
pub fn applied() -> Vec<u8> {
    RawDoc {
        entries: vec![
            RawEntry::string("write_outcome", "applied"),
            RawEntry::i32("copies_confirmed", 1),
        ],
    }
    .encode()
}

/// A handler that answers describe_bucket from the vector and hands every other
/// frame to `rest`.
pub fn with_describe(
    rest: impl Fn(&Request, &mut Stream) -> bool + Send + Sync + 'static,
) -> impl Fn(&Request, &mut Stream) -> bool + Send + Sync + 'static {
    move |request, stream| {
        if request.frame.opcode == RING_ADMIN {
            send(
                stream,
                RING_REPLY,
                request.frame.request_id,
                describe_user_bucket(),
            );
            return true;
        }
        rest(request, stream)
    }
}

/// A fresh private directory (0700) for one test's files.
pub fn temp_dir(tag: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "hoarddb-rust-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
