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
use std::sync::{Condvar, Mutex};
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

/// One request as it goes out, under the ID every send of it carries.
struct Outgoing<'p> {
    opcode: u8,
    payload: &'p [u8],
    id: [u8; 16],
    kind: Kind,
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

/// A lock whose waiters give up at a deadline. The standard mutex waits without limit,
/// and a call that waits for the connection has only its own timeout to wait in.
pub(crate) struct Gate<T> {
    slot: Mutex<Option<T>>,
    returned: Condvar,
}

/// The value of a [`Gate`] while one caller has it; dropping it gives the value back.
pub(crate) struct Held<'g, T> {
    gate: &'g Gate<T>,
    value: Option<T>,
}

impl<T> Gate<T> {
    pub(crate) fn new(value: T) -> Gate<T> {
        Gate {
            slot: Mutex::new(Some(value)),
            returned: Condvar::new(),
        }
    }

    /// Take the value, waiting for it no later than `deadline`.
    fn take_until(&self, deadline: Option<Instant>) -> Option<Held<'_, T>> {
        // The slot holds the value or nothing, so a panic elsewhere cannot leave it
        // half-written and a poisoned lock is still sound to use.
        let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(value) = slot.take() {
                return Some(Held {
                    gate: self,
                    value: Some(value),
                });
            }
            slot = match deadline {
                None => self.returned.wait(slot).unwrap_or_else(|p| p.into_inner()),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    self.returned
                        .wait_timeout(slot, left)
                        .unwrap_or_else(|p| p.into_inner())
                        .0
                }
            };
        }
    }

    /// Run `work` on the value. `None` when another caller still had the value at
    /// `deadline`: `work` did not run.
    pub(crate) fn hold_until<R>(
        &self,
        deadline: Instant,
        work: impl FnOnce(&mut T) -> R,
    ) -> Option<R> {
        let mut held = self.take_until(Some(deadline))?;
        held.value.as_mut().map(work)
    }

    /// Take the value for as long as the caller keeps what is returned.
    #[cfg(test)]
    pub(crate) fn lock(&self) -> Option<Held<'_, T>> {
        self.take_until(None)
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        let mut slot = self.gate.slot.lock().unwrap_or_else(|p| p.into_inner());
        *slot = self.value.take();
        self.gate.returned.notify_one();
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

    /// The point in time one call of the public API ends at: `request_timeout` from
    /// now. A call made of several requests (a declaration read first, a resend
    /// after a refusal) takes it once and gives it to each of them.
    pub(crate) fn deadline(&self) -> Instant {
        Instant::now() + self.request_timeout
    }

    /// [`Client::call_by`] for a call that is this one request and nothing else.
    pub(crate) fn call<T>(
        &self,
        opcode: u8,
        payload: &[u8],
        request_id: Option<[u8; 16]>,
        kind: Kind,
        decode: impl FnOnce(Frame) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.call_by(self.deadline(), opcode, payload, request_id, kind, decode)
    }

    /// Send one request under one request ID, resend it as the retry table allows
    /// until `deadline`, and decode its answer. A connection that lost an answer, or
    /// gave one that cannot be used, is never used again.
    pub(crate) fn call_by<T>(
        &self,
        deadline: Instant,
        opcode: u8,
        payload: &[u8],
        request_id: Option<[u8; 16]>,
        kind: Kind,
        decode: impl FnOnce(Frame) -> Result<T, Error>,
    ) -> Result<T, Error> {
        conn::check_payload_size(payload.len())?;
        let id = request_id.unwrap_or_else(frame::new_request_id);
        // The time spent waiting for another thread's call to finish is part of this
        // call's timeout. A call that used it all up was never sent: it is refused as
        // that, and the connection the other call was using is left alone.
        self.links
            .hold_until(deadline, |links| {
                let request = Outgoing {
                    opcode,
                    payload,
                    id,
                    kind,
                };
                self.exchange(links, deadline, request, decode)
            })
            .unwrap_or_else(|| {
                Err(Error::Transport(format!(
                    "the request waited its whole request_timeout ({:?}) for the connection while other calls on this Client were using it, so it was not sent and nothing was applied; raise request_timeout, or give each thread its own Client",
                    self.request_timeout
                )))
            })
    }

    /// One request on the session's connections, which the caller holds.
    fn exchange<T>(
        &self,
        links: &mut Links,
        deadline: Instant,
        request: Outgoing<'_>,
        decode: impl FnOnce(Frame) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let Outgoing {
            opcode,
            payload,
            id,
            kind,
        } = request;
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
            // A send after the deadline would fail in the socket and take a sound
            // connection with it; no time left means this attempt is not made.
            if Instant::now() >= deadline {
                let unsent = Error::Transport(format!(
                    "the request_timeout ({:?}) ran out before the request could be sent, so this attempt sent nothing; raise request_timeout if the server needs longer to answer",
                    self.request_timeout
                ));
                return Err(settle(trail, redirect.take().unwrap_or(unsent)));
            }
            let target = owner.as_deref();
            let answer = match self.link(links, target, deadline) {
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
                        if self.refresh_topology(links, target, deadline) {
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

#[cfg(test)]
mod tests {
    use crate::scripted::{send, Fake, Login, PING, PONG, RING_KEYED};
    use crate::Client;
    use std::time::{Duration, Instant};

    #[test]
    fn a_call_that_waited_its_whole_timeout_for_the_connection_sends_nothing() {
        let fake = Fake::start(
            |_| Login::Ok,
            |request, stream| {
                send(stream, PONG, request.frame.request_id, Vec::new());
                true
            },
        );
        // The scripted server's options give a request 400 ms.
        let client = Client::connect(fake.options()).unwrap();
        let started = Instant::now();
        let (answer, waited) = std::thread::scope(|scope| {
            // Stand in for another thread's call that has the connection in use.
            let in_use = client.links.lock();
            let waiting = scope.spawn(|| {
                let answer = client.raw_request(RING_KEYED, Vec::new(), None);
                (answer, started.elapsed())
            });
            std::thread::sleep(Duration::from_millis(900));
            drop(in_use);
            waiting.join().unwrap()
        });

        let err = answer.expect_err("the call had no time left to be sent in");
        assert!(
            !err.is_unknown_outcome(),
            "nothing was sent, so nothing can have been applied: {err}"
        );
        assert!(fake.seen(RING_KEYED).is_empty());
        assert!(
            waited < Duration::from_millis(800),
            "the call came back {waited:?} after it began, later than its timeout allows"
        );
        assert!(err.to_string().contains("request_timeout"), "{err}");

        // The connection was in use, not broken: the session still has it.
        client.raw_request(PING, Vec::new(), None).unwrap();
        assert_eq!(fake.dials(), 1, "a sound connection was closed");
    }
}
