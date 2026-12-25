// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! One request, its resends and what the caller is told about a write.

use crate::client::Client;
use crate::conn::{self, CachedKeys, Connection, DialFailure, Error, Secret, TrustOptions};
use crate::frame::{self, op, Frame};
use crate::rawdoc;
use crate::wire::topology;
use std::collections::HashMap;
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

const FIRST_BACKOFF: Duration = Duration::from_millis(50);
const LONGEST_BACKOFF: Duration = Duration::from_secs(1);
/// How long no login is tried after the server's failed-login limiter refused one.
const RATE_LIMIT_HOLD: Duration = Duration::from_secs(5);

const UNAVAILABLE: u16 = 0x06;
const NOT_AUTHENTICATED: u16 = 0x0C;
const OVERLOADED: u16 = 0x0D;
const NOT_OWNER: u16 = 0x13;
const STALE_EPOCH: u16 = 0x14;
const NO_QUORUM: u16 = 0x16;
const LEASE_LAPSED: u16 = 0x18;
pub(crate) const SCHEMA_NOT_CURRENT: u16 = 0x20;
const DECL_UNAVAILABLE: u16 = 0x22;
const BUCKET_ID_COLLISION: u16 = 0x25;
const MINT_FAILED: u16 = 0x28;
const STOPPING: u16 = 0x2C;
const AUTH_FAIL_RATE_LIMITED: u8 = 6;

/// What a request is, for the retry table: whether sending it twice is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Read,
    /// A write the owner applies at most once under one request ID and to the same
    /// effect: insert, upsert, delete, ack, release, extend, store put, an update of
    /// set/unset/rename, a batch of those.
    DedupedWrite,
    /// A write that would apply twice: push, pop, take, claim, increment.
    OnceWrite,
    /// `create_database` and `create_bucket`: repeated under one request ID.
    AdminCreate,
    /// Every other admin command that writes: sent once.
    AdminOnce,
}

impl Kind {
    fn is_write(self) -> bool {
        self != Kind::Read
    }
    fn resend_is_safe(self) -> bool {
        matches!(self, Kind::Read | Kind::DedupedWrite | Kind::AdminCreate)
    }
}

/// What is known about a write after one send, least certain last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Word {
    NotApplied,
    Applied,
    Unknown,
}

/// The session's connections and the two states in which none is dialled.
#[derive(Default)]
pub(crate) struct Links {
    primary: Option<Connection>,
    /// Connections to owners a `NOT_OWNER` named, by address.
    peers: HashMap<String, Connection>,
    /// Set when a login failure ended the session: every later call returns it.
    ended: Option<Error>,
    /// Set while the failed-login limiter's refusal is honoured.
    hold: Option<(Instant, Error)>,
}

impl Links {
    pub(crate) fn with_primary(conn: Connection) -> Links {
        Links {
            primary: Some(conn),
            ..Links::default()
        }
    }
    fn discard(&mut self, owner: Option<&str>) {
        match owner {
            None => self.primary = None,
            Some(addr) => {
                self.peers.remove(addr);
            }
        }
    }
    fn get(&mut self, owner: Option<&str>) -> Option<&mut Connection> {
        match owner {
            None => self.primary.as_mut(),
            Some(addr) => self.peers.get_mut(addr),
        }
    }
}

/// Sleep one backoff step if it ends before `limit`; false when it would not.
pub(crate) fn pause(backoff: &mut Duration, limit: Instant) -> bool {
    if Instant::now() + *backoff >= limit {
        return false;
    }
    std::thread::sleep(*backoff);
    *backoff = (*backoff * 2).min(LONGEST_BACKOFF);
    true
}

/// Dial until `limit`, repeating only the dial an `OVERLOADED` node refused.
pub(crate) fn dial_patiently(
    addr: &str,
    user: &str,
    trust: &TrustOptions,
    client_name: &str,
    limit: Instant,
    password: Option<&str>,
    keys: Option<&CachedKeys>,
) -> Result<Connection, DialFailure> {
    let mut backoff = FIRST_BACKOFF;
    loop {
        let remaining = limit.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DialFailure::from(Error::Transport(format!(
                "no connection to {addr} could be opened before the deadline; raise request_timeout or dial_timeout, or check that the node answers"
            ))));
        }
        let secret = match (password, keys) {
            (_, Some(keys)) => Secret::Keys(keys),
            (Some(password), None) => Secret::Password(password),
            (None, None) => {
                return Err(DialFailure::from(Error::Protocol(
                    "a login needs a password or the session's keys".into(),
                )))
            }
        };
        match Connection::dial(addr, user, trust, client_name, remaining, secret) {
            Ok(conn) => return Ok(conn),
            Err(failure) => {
                let overloaded = failure.error.ring_code() == Some(OVERLOADED);
                if overloaded && !failure.ends_session && pause(&mut backoff, limit) {
                    continue;
                }
                return Err(failure);
            }
        }
    }
}

fn owner_addr(detail: Option<&[u8]>) -> Option<String> {
    let doc = rawdoc::parse(detail?).ok()?;
    let addr = doc.get("owner_addr")?.as_str().ok()?;
    (!addr.is_empty()).then(|| addr.to_string())
}

/// True for the refusals a ring handler sends and the connection survives.
/// After any other code the connection is not used again.
fn connection_survives(code: u16) -> bool {
    matches!(
        code,
        0x01 | 0x03 | 0x04 | 0x06 | 0x0E | 0x10 | 0x12 | 0x13..=0x2D
    )
}

impl Client {
    /// The connection for this attempt, dialled if there is none.
    fn link<'l>(
        &self,
        links: &'l mut Links,
        owner: Option<&str>,
        deadline: Instant,
    ) -> Result<&'l mut Connection, Error> {
        if let Some(ended) = &links.ended {
            return Err(ended.clone());
        }
        if let Some((until, refusal)) = &links.hold {
            if Instant::now() < *until {
                return Err(refusal.clone());
            }
            links.hold = None;
        }
        if links.get(owner).is_none() {
            let addr = owner.unwrap_or(&self.settings.addr);
            // A pin names the configured node's key, not another node's.
            let trust = TrustOptions {
                fingerprint: match owner {
                    None => self.settings.trust.fingerprint.clone(),
                    Some(_) => None,
                },
                ..self.settings.trust.clone()
            };
            let limit = deadline.min(Instant::now() + self.settings.dial_timeout);
            let dialled = dial_patiently(
                addr,
                &self.settings.user,
                &trust,
                &self.settings.client_name,
                limit,
                None,
                Some(&self.keys),
            );
            match dialled {
                Ok(conn) => match owner {
                    None => links.primary = Some(conn),
                    Some(addr) => {
                        links.peers.insert(addr.to_string(), conn);
                    }
                },
                Err(failure) => {
                    if failure.ends_session && owner.is_none() {
                        links.ended = Some(failure.error.clone());
                    } else if matches!(&failure.error, Error::Auth(a) if a.reason == AUTH_FAIL_RATE_LIMITED)
                    {
                        let jitter =
                            Duration::from_millis(4 * u64::from(frame::new_request_id()[0]));
                        links.hold = Some((
                            Instant::now() + RATE_LIMIT_HOLD + jitter,
                            failure.error.clone(),
                        ));
                    }
                    return Err(failure.error);
                }
            }
        }
        links
            .get(owner)
            .ok_or_else(|| Error::Transport("no connection".into()))
    }

    /// Send one request under one request ID, resend it as the retry table allows
    /// until `request_timeout` has passed, and decode its answer. A connection that
    /// lost an answer, or gave one that cannot be used, is never used again.
    pub(crate) fn call<T>(
        &self,
        opcode: u8,
        payload: &[u8],
        request_id: Option<[u8; 16]>,
        kind: Kind,
        decode: impl FnOnce(Frame) -> Result<T, Error>,
    ) -> Result<T, Error> {
        conn::check_payload_size(payload.len())?;
        let id = request_id.unwrap_or_else(frame::new_request_id);
        let deadline = Instant::now() + self.request_timeout;
        // The guarded state is only ever replaced whole, so a panic elsewhere cannot
        // leave it half-written.
        let mut links: MutexGuard<'_, Links> = self.links.lock().unwrap_or_else(|p| p.into_inner());
        let mut trail: Option<Word> = None;
        let mut backoff = FIRST_BACKOFF;
        let mut owner: Option<String> = None;
        let mut redirect: Option<Error> = None;
        let mut refreshed_topology = false;
        let mut reauthenticated = false;
        let mut resent_after_loss = false;
        let settle = |trail: Option<Word>, error: Error| -> Error {
            if kind.is_write() && trail == Some(Word::Unknown) {
                unknown_outcome(id, kind, error)
            } else {
                error
            }
        };
        loop {
            let target = owner.as_deref();
            let answer = match self.link(&mut links, target, deadline) {
                Ok(conn) => {
                    conn.set_deadline(deadline);
                    conn.send(opcode, payload, id)
                        .and_then(|()| conn.receive(id))
                }
                Err(error) => {
                    // Nothing was sent in this attempt. When the owner a redirect
                    // named cannot be reached, the redirect itself is the answer.
                    if let Some(redirect) = redirect.take() {
                        return Err(settle(trail, redirect));
                    }
                    // A node that is restarting refuses or drops dials for a moment;
                    // dialling again is safe for any request, a write included.
                    let waiting = links.ended.is_none() && links.hold.is_none();
                    if waiting
                        && matches!(error, Error::Transport(_))
                        && pause(&mut backoff, deadline)
                    {
                        continue;
                    }
                    return Err(settle(trail, error));
                }
            };
            let reply = match answer {
                Ok(reply) => reply,
                Err(error) => {
                    links.discard(target);
                    if kind.is_write() {
                        trail = Some(Word::Unknown);
                    }
                    if kind.resend_is_safe() && !resent_after_loss && Instant::now() < deadline {
                        resent_after_loss = true;
                        continue;
                    }
                    return Err(settle(trail, error));
                }
            };
            if reply.opcode != op::ERROR {
                return decode(reply).map_err(|error| {
                    links.discard(target);
                    settle(Some(Word::Unknown), error)
                });
            }
            let refusal = match conn::refusal_of(&reply.payload) {
                Ok(refusal) => refusal,
                Err(error) => {
                    links.discard(target);
                    return Err(settle(Some(Word::Unknown), error));
                }
            };
            let Error::Ring(ring) = &refusal else {
                // NOT_FOUND: the request's answer, whatever was lost before it.
                return Err(refusal);
            };
            let code = ring.code;
            match code {
                NOT_OWNER => {
                    let named = owner_addr(ring.detail_raw.as_deref());
                    if let (None, Some(addr)) = (&owner, named) {
                        owner = Some(addr);
                        redirect = Some(refusal);
                        continue;
                    }
                    return Err(settle(trail, refusal));
                }
                STALE_EPOCH => {
                    if !refreshed_topology {
                        refreshed_topology = true;
                        if self.refresh_topology(&mut links, target, deadline) {
                            continue;
                        }
                    }
                    return Err(settle(trail, refusal));
                }
                NOT_AUTHENTICATED => {
                    links.discard(target);
                    if kind == Kind::Read && !reauthenticated {
                        reauthenticated = true;
                        continue;
                    }
                    return Err(settle(trail, refusal));
                }
                UNAVAILABLE => {
                    let word = match (kind, ring.write_outcome.as_deref()) {
                        // An admin command's frame is never read for a word.
                        (Kind::AdminOnce, _) => Word::Unknown,
                        (_, Some("not_applied")) => Word::NotApplied,
                        (_, Some("applied")) => Word::Applied,
                        _ => Word::Unknown,
                    };
                    if kind.is_write() {
                        trail = trail.max(Some(word));
                    }
                    let resend = match kind {
                        Kind::Read | Kind::DedupedWrite | Kind::AdminCreate => true,
                        Kind::OnceWrite => trail == Some(Word::NotApplied),
                        Kind::AdminOnce => false,
                    };
                    if resend && pause(&mut backoff, deadline) {
                        continue;
                    }
                    return Err(settle(trail, refusal));
                }
                NO_QUORUM | LEASE_LAPSED | DECL_UNAVAILABLE | BUCKET_ID_COLLISION | MINT_FAILED
                | STOPPING => {
                    // Refused before the write was ordered: this attempt wrote nothing.
                    if kind.is_write() {
                        trail = trail.max(Some(Word::NotApplied));
                    }
                    if kind != Kind::AdminOnce && pause(&mut backoff, deadline) {
                        continue;
                    }
                    return Err(settle(trail, refusal));
                }
                SCHEMA_NOT_CURRENT => return Err(refusal),
                _ => {
                    if !connection_survives(code) {
                        links.discard(target);
                    }
                    return Err(refusal);
                }
            }
        }
    }

    /// One `RING_TOPOLOGY` round trip after a `STALE_EPOCH`. The driver keeps no
    /// table; the refresh is what the server's rule asks for before the one resend.
    fn refresh_topology(&self, links: &mut Links, owner: Option<&str>, deadline: Instant) -> bool {
        let Ok(payload) = topology::encode_topology_request(&topology::TopologyRequest {
            epoch: 0,
            state_seq: 0,
        }) else {
            return false;
        };
        let id = frame::new_request_id();
        let Some(conn) = links.get(owner) else {
            return false;
        };
        conn.set_deadline(deadline);
        let answered = conn
            .send(op::RING_TOPOLOGY, &payload, id)
            .and_then(|()| conn.receive(id));
        match answered {
            Ok(reply) if reply.opcode == op::RING_REPLY => true,
            Ok(_) => false,
            Err(_) => {
                links.discard(owner);
                false
            }
        }
    }

    /// Report an answer whose members cannot be read. The frame itself was sound, so
    /// the connection stays; a write it answered may be applied.
    pub(crate) fn unusable_answer(&self, id: [u8; 16], kind: Kind, error: Error) -> Error {
        if kind.is_write() {
            unknown_outcome(id, kind, error)
        } else {
            error
        }
    }
}

fn unknown_outcome(id: [u8; 16], kind: Kind, cause: Error) -> Error {
    if cause.is_unknown_outcome() {
        return cause;
    }
    let hex = frame::hex_id(&id);
    let advice = match kind {
        Kind::AdminOnce => format!(
            "Run the matching describe (describe_database, describe_bucket or describe_user) to see whether it took effect before you send it again. It went out under request ID {hex}."
        ),
        Kind::AdminCreate => format!(
            "Run the matching describe (describe_database or describe_bucket) to see whether it exists, or send the same create again: a create that already ran is refused by name. It went out under request ID {hex}."
        ),
        Kind::OnceWrite => format!(
            "It went out under request ID {hex}. Read the state back before you send it again, because a second send under a new ID applies it twice; a resend under the same ID (Bucket::with_request_id) is applied at most once while the owner still remembers the ID."
        ),
        Kind::Read | Kind::DedupedWrite => format!(
            "It went out under request ID {hex}. Send it again under the same ID (Bucket::with_request_id, Batch::send_with) and it is applied at most once, or read the state back."
        ),
    };
    Error::UnknownOutcome {
        request_id: id,
        message: format!(
            "the outcome of this write is unknown: the server may or may not have applied it ({cause}). {advice}"
        ),
        cause: Box::new(cause),
    }
}
