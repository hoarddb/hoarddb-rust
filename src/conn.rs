// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! TLS transport with fingerprint trust, the login exchange, and frame I/O.

use crate::auth;
use crate::frame::{self, op, Frame, FrameError};
use crate::rawdoc::{self, RawDoc, RawEntry};
use crate::trust;
use crate::wire::error::{decode_auth_fail, decode_ring_error, AuthFail, RingError};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// What a call can fail with. More kinds may be added, so a `match` on it needs a
/// wildcard arm.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// A ring refusal from an ERROR frame.
    Ring(RingError),
    /// A refused login.
    Auth(AuthFail),
    /// The server key did not match the trust policy.
    Trust(String),
    /// The connection or TLS layer failed.
    Transport(String),
    /// The server's answer broke the protocol.
    Protocol(String),
    Decode(String),
    NotFound {
        expired: bool,
        message: String,
    },
    /// A write was sent, or may have been, and the driver cannot say whether the server
    /// applied it: the answer was lost, could not be used, or was an `UNAVAILABLE` that
    /// did not state an outcome. `message` says what to do; `cause` is what happened
    /// last, and is the server's refusal when there was one.
    UnknownOutcome {
        request_id: [u8; 16],
        message: String,
        cause: Box<Error>,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Ring(e) => write!(f, "hoardDB refused the request: {e}"),
            Error::Auth(a) => write!(f, "hoardDB refused the login ({}): {}", a.name, a.message),
            Error::Trust(m) => write!(f, "trust: {m}"),
            Error::Transport(m) => write!(f, "transport: {m}"),
            Error::Protocol(m) => write!(f, "protocol: {m}"),
            Error::Decode(m) => write!(f, "decode: {m}"),
            Error::NotFound { message, .. } => write!(f, "NOT_FOUND: {message}"),
            Error::UnknownOutcome { message, .. } => f.write_str(message),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::UnknownOutcome { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        match self {
            Error::NotFound { .. } => true,
            Error::Ring(e) => e.code == 0x01,
            _ => false,
        }
    }
    pub fn is_expired(&self) -> bool {
        match self {
            Error::NotFound { expired, .. } => *expired,
            Error::Ring(e) if e.code == 0x01 => e.expired(),
            _ => false,
        }
    }
    /// The code of the server's refusal, also when the refusal left a write unknown.
    pub fn ring_code(&self) -> Option<u16> {
        match self {
            Error::Ring(e) => Some(e.code),
            Error::UnknownOutcome { cause, .. } => cause.ring_code(),
            _ => None,
        }
    }
    /// The stated outcome of a write that ended in an error: `not_applied` or `applied`
    /// from the server's refusal, `unknown` for [`Error::UnknownOutcome`]. `None` means
    /// nothing was stated, which is never `not_applied`: read the state back before
    /// sending a write that would apply twice.
    pub fn write_outcome(&self) -> Option<&str> {
        match self {
            Error::Ring(e) => e.write_outcome.as_deref(),
            Error::UnknownOutcome { .. } => Some("unknown"),
            _ => None,
        }
    }
    /// True for a write that was sent, or possibly sent, and not answered in a way the
    /// driver could use. Resend it only under [`Error::request_id`], or read the state
    /// back first. False does not mean the write was not applied: only
    /// `write_outcome() == Some("not_applied")` says that.
    pub fn is_unknown_outcome(&self) -> bool {
        matches!(self, Error::UnknownOutcome { .. })
    }
    /// The request ID a write of unknown outcome went out under.
    pub fn request_id(&self) -> Option<[u8; 16]> {
        match self {
            Error::UnknownOutcome { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }
    /// What happened last to a write of unknown outcome.
    pub fn cause(&self) -> Option<&Error> {
        match self {
            Error::UnknownOutcome { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub protocol_version: u64,
    pub server_version: String,
    pub capabilities: Vec<String>,
    pub password_min_length: i32,
}

/// Keys derived once per session from the password, reused by every connection.
#[derive(Clone)]
pub struct CachedKeys {
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub memory_kib: u32,
    pub lanes: u32,
    pub keys: auth::SessionKeys,
}

impl std::fmt::Debug for CachedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The salt and the keys are what a login is made of; neither goes to a log.
        f.debug_struct("CachedKeys")
            .field("iterations", &self.iterations)
            .field("memory_kib", &self.memory_kib)
            .field("lanes", &self.lanes)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct TrustOptions {
    pub fingerprint: Option<String>,
    pub insecure_reason: Option<String>,
    pub known_servers_path: Option<PathBuf>,
}

const ALPN: &[u8] = b"hoarddb/1";

#[derive(Debug)]
struct FingerprintVerifier {
    addr: String,
    pin: Option<String>,
    insecure_reason: Option<String>,
    known_servers_path: PathBuf,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn refused(message: impl Into<String>) -> rustls::Error {
    rustls::Error::General(message.into())
}

impl ServerCertVerifier for FingerprintVerifier {
    /// The trust policy in order: a pin, then insecure mode,
    /// then the shared trust store. A pin is checked whatever else is set, so an
    /// insecure reason left in a program cannot switch a pin off.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented_key = || -> Result<([u8; 32], String), rustls::Error> {
            let raw_key = trust::public_key_from_certificate_der(end_entity.as_ref())
                .map_err(|e| refused(e.to_string()))?;
            let fingerprint =
                trust::fingerprint_key(&raw_key).map_err(|e| refused(e.to_string()))?;
            Ok((raw_key, fingerprint))
        };
        if let Some(pin) = &self.pin {
            let (_, presented) = presented_key()?;
            if const_time_eq(pin.as_bytes(), presented.as_bytes()) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(refused(format!(
                "the server's key fingerprint changed: pinned {pin}, presented {presented}. If the server's key was rotated, pin the new fingerprint; if it was not, the connection may be intercepted. The driver does not retry"
            )));
        }
        if let Some(reason) = &self.insecure_reason {
            eprintln!("warning: insecure mode: {reason}");
            return Ok(ServerCertVerified::assertion());
        }
        let (raw_key, presented) = presented_key()?;
        let presented_hex: String = raw_key.iter().map(|b| format!("{b:02x}")).collect();
        let canonical = trust::canonical_address(&self.addr).unwrap_or_else(|_| self.addr.clone());
        // The file-safety rules apply on every read.
        let store = trust::read_known_servers(&self.known_servers_path)
            .map_err(|e| refused(e.to_string()))?;
        if let Some(text) = store {
            match trust::lookup_in_text(&text, &self.addr, &presented_hex) {
                Ok(trust::Lookup::Known) => return Ok(ServerCertVerified::assertion()),
                Ok(trust::Lookup::Unknown) => {}
                Err(e) => return Err(refused(e)),
            }
        }
        Err(refused(format!(
            "the server key for {canonical} is unknown (fingerprint {presented}). Pin it, trust it once with the hoardDB command-line tool, or for local development pass an explicit insecure reason"
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A TCP stream whose reads and writes share one deadline. A socket timeout alone
/// bounds each read, so a peer that sends a byte at a time could hold a call open for
/// as long as it liked; here every read is given only what is left of the deadline.
struct DeadlineSock {
    tcp: TcpStream,
    deadline: Instant,
}

impl DeadlineSock {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the deadline passed before the server answered",
            ));
        }
        Ok(left)
    }
}

impl Read for DeadlineSock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.remaining()?))?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineSock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.remaining()?))?;
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Why a dial failed, and whether the failure ends the session:
/// after such a failure no later dial can succeed, so none is made.
pub(crate) struct DialFailure {
    pub error: Error,
    pub ends_session: bool,
}

impl DialFailure {
    fn retryable(error: Error) -> DialFailure {
        DialFailure {
            error,
            ends_session: false,
        }
    }
    fn ending(error: Error) -> DialFailure {
        DialFailure {
            error,
            ends_session: true,
        }
    }
}

impl From<Error> for DialFailure {
    fn from(error: Error) -> DialFailure {
        DialFailure::retryable(error)
    }
}

/// What a login is made from: the password on the session's first connection, the
/// keys derived from it on every later one.
pub(crate) enum Secret<'a> {
    Password(&'a str),
    Keys(&'a CachedKeys),
}

pub struct Connection {
    stream: rustls::StreamOwned<rustls::ClientConnection, DeadlineSock>,
    pub info: ServerInfo,
    pub addr: String,
    cached: CachedKeys,
}

impl Connection {
    /// Give the next request `timeout` from now, for the whole exchange.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.set_deadline(Instant::now() + timeout);
    }

    /// Bound every read and write from now on by one point in time.
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.stream.sock.deadline = deadline;
    }

    pub fn connect(
        addr: &str,
        user: &str,
        password: &str,
        trust_opts: TrustOptions,
        client_name: &str,
        timeout: Duration,
    ) -> Result<Connection, Error> {
        let (conn, _) = Connection::connect_with_password(
            addr,
            user,
            password,
            trust_opts,
            client_name,
            timeout,
        )?;
        Ok(conn)
    }

    pub fn connect_with_password(
        addr: &str,
        user: &str,
        password: &str,
        trust_opts: TrustOptions,
        client_name: &str,
        timeout: Duration,
    ) -> Result<(Connection, CachedKeys), Error> {
        let conn = Connection::dial(
            addr,
            user,
            &trust_opts,
            client_name,
            timeout,
            Secret::Password(password),
        )
        .map_err(|failure| failure.error)?;
        let cached = conn.cached.clone();
        Ok((conn, cached))
    }

    pub fn connect_with_keys(
        addr: &str,
        user: &str,
        trust_opts: TrustOptions,
        client_name: &str,
        timeout: Duration,
        cached: &CachedKeys,
    ) -> Result<Connection, Error> {
        Connection::dial(
            addr,
            user,
            &trust_opts,
            client_name,
            timeout,
            Secret::Keys(cached),
        )
        .map_err(|failure| failure.error)
    }

    /// The keys this connection logged in with.
    pub fn cached_keys(&self) -> &CachedKeys {
        &self.cached
    }

    /// TCP, TLS 1.3 with the key check, and the login, all inside `timeout`.
    pub(crate) fn dial(
        addr: &str,
        user: &str,
        trust_opts: &TrustOptions,
        client_name: &str,
        timeout: Duration,
        secret: Secret<'_>,
    ) -> Result<Connection, DialFailure> {
        let pin = match &trust_opts.fingerprint {
            Some(p) => Some(
                trust::parse_fingerprint(p)
                    .map_err(|e| DialFailure::ending(Error::Trust(e.to_string())))?,
            ),
            None => None,
        };
        if trust_opts.insecure_reason.as_deref() == Some("") {
            return Err(DialFailure::ending(Error::Trust(
                "insecure mode needs a non-empty reason".into(),
            )));
        }
        let (host, port) = split_host_port(addr)?;
        let deadline = Instant::now() + timeout;
        let tcp = connect_tcp(&host, port, timeout)?;
        tcp.set_nodelay(true).ok();

        // rustls marks its ring provider deprecated for lacking post-quantum key
        // exchange. The other provider, aws-lc-rs, needs a C compiler and CMake on
        // every build host; moving to it is a recorded open decision, not a silent one.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let known_path = trust_opts
            .known_servers_path
            .clone()
            .unwrap_or_else(default_known_servers_path);
        let verifier = Arc::new(FingerprintVerifier {
            addr: addr.to_string(),
            pin,
            insecure_reason: trust_opts.insecure_reason.clone(),
            known_servers_path: known_path,
            algorithms,
        });
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::Trust(format!("TLS 1.3 configuration: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        // A node's certificate names no host and the key check ignores the name, so a
        // host TLS cannot write as a server name (an address with a zone, an unusual
        // label) is dialled without one instead of being refused.
        let server_name = match ServerName::try_from(host_without_zone(&host).to_string()) {
            Ok(name) => name,
            Err(_) => {
                config.enable_sni = false;
                ServerName::try_from("hoarddb.invalid")
                    .map_err(|e| Error::Transport(format!("server name: {e}")))?
            }
        };
        let tls = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| Error::Transport(e.to_string()))?;
        let mut stream = rustls::StreamOwned::new(tls, DeadlineSock { tcp, deadline });
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(handshake_failure)?;
        }
        if stream.conn.alpn_protocol() != Some(ALPN) {
            return Err(DialFailure::retryable(Error::Trust(
                "the server did not negotiate ALPN hoarddb/1".into(),
            )));
        }
        let mut pending = Handshaken {
            stream,
            info: ServerInfo::default(),
        };
        let cached = pending.login(user, secret, client_name)?;
        Ok(Connection {
            stream: pending.stream,
            info: pending.info,
            addr: addr.to_string(),
            cached,
        })
    }

    /// Write one request frame.
    pub(crate) fn send(&mut self, opcode: u8, payload: &[u8], id: [u8; 16]) -> Result<(), Error> {
        check_payload_size(payload.len())?;
        write_frame(
            &mut self.stream,
            &Frame {
                opcode,
                request_id: id,
                payload: payload.to_vec(),
            },
        )
    }

    /// Read the frame that answers request `id`. A frame under another ID means the
    /// connection is out of step with the caller and must not be used again.
    pub(crate) fn receive(&mut self, id: [u8; 16]) -> Result<Frame, Error> {
        let reply = read_frame(&mut self.stream)?;
        if reply.request_id != id && !frame::is_zero_id(&reply.request_id) {
            return Err(Error::Protocol(format!(
                "reply request ID {} does not match request ID {}",
                frame::hex_id(&reply.request_id),
                frame::hex_id(&id)
            )));
        }
        Ok(reply)
    }

    /// Send one request and read its reply, checking the request ID. An ERROR frame
    /// comes back as the refusal it carries. This is one attempt with no retry; the
    /// retry rules live in `Client`.
    pub fn request_with_id(
        &mut self,
        opcode: u8,
        payload: Vec<u8>,
        id: [u8; 16],
    ) -> Result<Frame, Error> {
        self.send(opcode, &payload, id)?;
        let reply = self.receive(id)?;
        if reply.opcode == op::ERROR {
            return Err(refusal_of(&reply.payload)?);
        }
        Ok(reply)
    }
}

/// Decode an ERROR payload into the refusal it carries; `Err` when it cannot be read.
pub(crate) fn refusal_of(payload: &[u8]) -> Result<Error, Error> {
    decode_ring_error(payload)
        .map(ring_error_to_error)
        .map_err(|e| {
            Error::Decode(format!(
                "the server sent an error frame the driver could not read: {}",
                e.message
            ))
        })
}

/// Refuse a request over the frame limit before anything is sent.
pub(crate) fn check_payload_size(len: usize) -> Result<(), Error> {
    if len > frame::MAX_PAYLOAD {
        return Err(Error::Protocol(format!(
            "a request payload of {len} bytes makes a frame of {} bytes (1 opcode + 16 request ID + {len} payload), and a frame carries at most {} bytes; split the batch or use a smaller value",
            len + 1 + 16,
            frame::MAX_FRAME_LENGTH
        )));
    }
    Ok(())
}

fn write_frame<S: Write>(stream: &mut S, frame: &Frame) -> Result<(), Error> {
    let bytes = frame
        .encode()
        .map_err(|e| Error::Transport(e.to_string()))?;
    stream
        .write_all(&bytes)
        .map_err(|e| Error::Transport(e.to_string()))?;
    stream.flush().map_err(|e| Error::Transport(e.to_string()))
}

fn read_frame<S: Read>(stream: &mut S) -> Result<Frame, Error> {
    frame::read_frame_from(stream).map_err(|e| match e {
        FrameError::Io(m) => Error::Transport(m),
        FrameError::Truncated => {
            Error::Transport("the connection closed before a complete frame arrived".into())
        }
        other => Error::Protocol(other.to_string()),
    })
}

/// A connection that has finished TLS and not yet logged in.
struct Handshaken {
    stream: rustls::StreamOwned<rustls::ClientConnection, DeadlineSock>,
    info: ServerInfo,
}

impl Handshaken {
    /// Read one login answer. An AUTH_FAIL and an ERROR frame are refusals; which of
    /// them end the session is the driver's rule.
    fn login_answer(&mut self, want: u8) -> Result<Frame, DialFailure> {
        let reply = read_frame(&mut self.stream)?;
        if reply.opcode == op::AUTH_FAIL {
            let refusal = decode_auth_fail(&reply.payload);
            // CREDENTIALS, PROTOCOL_MISMATCH and EXCHANGE cannot change on a second
            // try. RATE_LIMITED and INTERNAL are waits, and the caller holds off.
            let ends_session = matches!(refusal.reason, 1 | 5 | 9);
            return Err(DialFailure {
                error: Error::Auth(refusal),
                ends_session,
            });
        }
        if reply.opcode == op::ERROR {
            let refusal = match refusal_of(&reply.payload) {
                Ok(refusal) | Err(refusal) => refusal,
            };
            return Err(DialFailure::retryable(refusal));
        }
        if reply.opcode != want {
            return Err(DialFailure::retryable(Error::Protocol(format!(
                "expected {}, got opcode {}",
                frame::op::name(want),
                frame::op::name(reply.opcode)
            ))));
        }
        Ok(reply)
    }

    fn login(
        &mut self,
        user: &str,
        secret: Secret<'_>,
        client_name: &str,
    ) -> Result<CachedKeys, DialFailure> {
        let client_nonce = auth::random_nonce_b64().map_err(Error::Transport)?;
        let client_first = auth::client_first(user, &client_nonce);
        let payload = RawDoc {
            entries: vec![
                RawEntry::string("mechanism", auth::MECHANISM),
                RawEntry::string("message", &client_first),
                RawEntry::i64("protocol_version", 1),
                RawEntry::array("capabilities", vec![]),
                RawEntry::string("client", client_name),
            ],
        }
        .encode();
        write_frame(
            &mut self.stream,
            &Frame {
                opcode: op::AUTH,
                request_id: frame::new_request_id(),
                payload,
            },
        )?;
        let reply = self.login_answer(op::AUTH_CHALLENGE)?;
        let challenge_doc =
            rawdoc::parse(&reply.payload).map_err(|e| Error::Decode(e.to_string()))?;
        let server_first = challenge_doc
            .get("message")
            .ok_or_else(|| Error::Decode("AUTH_CHALLENGE has no message".into()))?
            .as_str()
            .map_err(Error::Decode)?
            .to_string();
        let challenge =
            auth::parse_challenge(&server_first, &client_nonce).map_err(Error::Trust)?;
        let cached = match secret {
            Secret::Keys(cached) => {
                if cached.salt != challenge.salt
                    || cached.iterations != challenge.iterations
                    || cached.memory_kib != challenge.memory_kib
                    || cached.lanes != challenge.lanes
                {
                    // No proof is sent, so the server counts no failed login.
                    return Err(DialFailure::retryable(Error::Trust(format!(
                        "the password for user {user:?} changed; reconnect with the new password (create a new Client with it)"
                    ))));
                }
                cached.clone()
            }
            Secret::Password(password) => CachedKeys {
                keys: auth::derive_keys(
                    password.as_bytes(),
                    &challenge.salt,
                    challenge.iterations,
                    challenge.memory_kib,
                    challenge.lanes,
                )
                .map_err(Error::Trust)?,
                salt: challenge.salt.clone(),
                iterations: challenge.iterations,
                memory_kib: challenge.memory_kib,
                lanes: challenge.lanes,
            },
        };
        let bare = auth::client_first_bare(user, &client_nonce);
        let auth_message = auth::auth_message(&bare, &server_first, &challenge.combined_nonce);
        let (proof, server_signature) = auth::proof_and_signature(&cached.keys, &auth_message);
        let client_final = auth::client_final(&challenge.combined_nonce, &proof);
        let payload = RawDoc {
            entries: vec![RawEntry::string("message", &client_final)],
        }
        .encode();
        write_frame(
            &mut self.stream,
            &Frame {
                opcode: op::AUTH_PROOF,
                request_id: frame::new_request_id(),
                payload,
            },
        )?;
        let reply = self.login_answer(op::AUTH_OK)?;
        let doc = rawdoc::parse(&reply.payload).map_err(|e| Error::Decode(e.to_string()))?;
        // A login the server cannot prove itself for ends the session.
        let unproven = |message: &str| DialFailure::ending(Error::Trust(message.into()));
        let server_final = doc
            .get("server_final")
            .ok_or_else(|| {
                unproven("AUTH_OK carries no server_final; the server's identity for this login is not proven")
            })?
            .as_str()
            .map_err(|_| unproven("AUTH_OK server_final is not a string"))?;
        if !auth::verify_server_final(server_final, &server_signature) {
            return Err(unproven(
                "server_final did not verify; the login is refused and the session ends",
            ));
        }
        let success = doc
            .get("success")
            .and_then(|e| e.as_bool().ok())
            .unwrap_or(false);
        if !success {
            return Err(unproven("AUTH_OK says success false"));
        }
        let protocol_version = doc
            .get("protocol_version")
            .and_then(|e| e.any_i64().ok())
            .unwrap_or(0) as u64;
        let server_version = doc
            .get("server_version")
            .and_then(|e| e.as_str().ok())
            .unwrap_or("")
            .to_string();
        let capabilities = doc
            .get("capabilities")
            .and_then(|e| e.as_string_array().ok())
            .unwrap_or_default();
        let password_min_length = doc
            .get("password_min_length")
            .and_then(|e| e.any_i64().ok())
            .unwrap_or(0) as i32;
        self.info = ServerInfo {
            protocol_version,
            server_version,
            capabilities,
            password_min_length,
        };
        Ok(cached)
    }
}

/// A handshake that failed on the key check is a trust refusal; one that failed
/// because the socket closed or timed out is a transport failure and may be retried.
fn handshake_failure(e: io::Error) -> DialFailure {
    let tls = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        // A changed or unknown key cannot change on a second dial.
        Some(rustls::Error::General(message)) => DialFailure::ending(Error::Trust(message.clone())),
        Some(other) => {
            DialFailure::retryable(Error::Trust(format!("TLS handshake failed: {other}")))
        }
        None => DialFailure::retryable(Error::Transport(format!(
            "the connection failed during the TLS handshake: {e}"
        ))),
    }
}

/// Split `host`, `host:port` or `[IPv6]:port` into the host and the port to dial. The
/// port defaults to 7433. An IPv6 address must be in brackets, as in a URI.
pub fn split_host_port(addr: &str) -> Result<(String, u16), Error> {
    let bad = |why: &str| {
        Error::Transport(format!(
            "address {addr:?} {why}; write host, host:port or [IPv6]:port"
        ))
    };
    let (host, port_text) = if let Some(rest) = addr.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| bad("has an unclosed bracket"))?;
        let after = &rest[close + 1..];
        let port_text = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return Err(bad("has text after the closing bracket")),
        };
        (&rest[..close], port_text)
    } else {
        match addr.matches(':').count() {
            0 => (addr, None),
            1 => {
                let (host, port) = addr.split_once(':').unwrap_or((addr, ""));
                (host, Some(port))
            }
            _ => return Err(bad("is an IPv6 address outside brackets")),
        }
    };
    if host.is_empty() {
        return Err(bad("names no host"));
    }
    let port = match port_text {
        None => trust::DEFAULT_PORT,
        Some(text) => match text.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return Err(bad("has a port that is not 1 to 65535")),
        },
    };
    Ok((host.to_string(), port))
}

fn host_without_zone(host: &str) -> &str {
    host.split_once('%').map_or(host, |(address, _)| address)
}

/// `host:port` as a person writes it, with an IPv6 host back in brackets.
fn display_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, Error> {
    let shown = display_host_port(host, port);
    let mut last_err = None;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| Error::Transport(format!("cannot resolve {shown}: {e}")))?
        .collect();
    // One limit for every address the name resolves to, not one each.
    let deadline = Instant::now() + timeout;
    for sa in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            last_err.get_or_insert(io::Error::new(
                io::ErrorKind::TimedOut,
                "the dial timeout passed before a connection was made",
            ));
            break;
        }
        match TcpStream::connect_timeout(&sa, left) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    let hint = if host == "localhost" || host.starts_with("127.") || host == "::1" {
        "; the server listens on loopback 127.0.0.1:7433 by default"
    } else {
        ""
    };
    Err(Error::Transport(format!(
        "unreachable {shown}: {}{hint}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no address".into())
    )))
}

pub fn default_known_servers_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".hoarddb").join("known_servers");
    }
    PathBuf::from(".hoarddb/known_servers")
}

pub(crate) fn ring_error_to_error(err: RingError) -> Error {
    if err.code == 0x01 {
        return Error::NotFound {
            expired: err.expired(),
            message: err.message.clone(),
        };
    }
    Error::Ring(err)
}

impl RingError {
    pub fn expired(&self) -> bool {
        if let Some(raw) = &self.detail_raw {
            if let Ok(doc) = rawdoc::parse(raw) {
                if let Some(e) = doc.get("expired") {
                    return e.as_bool().unwrap_or(false);
                }
            }
        }
        false
    }
}

pub fn decode_reply_doc(frame: &Frame) -> Result<RawDoc, Error> {
    rawdoc::parse(&frame.payload).map_err(|e| Error::Decode(e.to_string()))
}
