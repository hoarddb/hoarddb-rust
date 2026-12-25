// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! The hoardDB ring client: databases and buckets, documents, stores, batches,
//! get-many, users and topology.

use crate::auth;
use crate::bson::{self, Document, Value};
use crate::conn::{CachedKeys, Error, ServerInfo, TrustOptions};
use crate::exchange::{self, Gate, Kind, Links};
use crate::frame::{self, op, Frame};
use crate::rawdoc::{self, RawDoc, RawEntry};
use crate::wire::{admin, batch, entries, error, keyed, list, reply, topology};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 7433;
pub const MAX_BATCH_OPS: usize = 255;
const NOT_FOUND: u16 = 0x01;
const PERMISSION_DENIED: u16 = 0x03;
const UNAVAILABLE: u16 = 0x06;
/// The words of the server's refusal of a bucket ID it does not have.
const UNKNOWN_BUCKET_ID: &str = "no bucket has the id";

#[derive(Clone)]
pub struct Options {
    pub addr: String,
    pub user: String,
    pub password: String,
    pub fingerprint: Option<String>,
    pub insecure_reason: Option<String>,
    pub known_servers_path: Option<std::path::PathBuf>,
    pub dial_timeout: Duration,
    pub request_timeout: Duration,
    pub client_name: String,
}

/// Prints every option but the password.
impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("addr", &self.addr)
            .field("user", &self.user)
            .field("password", &"***")
            .field("fingerprint", &self.fingerprint)
            .field("insecure_reason", &self.insecure_reason)
            .field("known_servers_path", &self.known_servers_path)
            .field("dial_timeout", &self.dial_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("client_name", &self.client_name)
            .finish()
    }
}

impl Default for Options {
    fn default() -> Self {
        Options {
            addr: "127.0.0.1:7433".into(),
            user: "admin".into(),
            password: String::new(),
            fingerprint: None,
            insecure_reason: None,
            known_servers_path: None,
            dial_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            client_name: "hoarddb-rust/0.1".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldDecl {
    pub name: String,
    pub ty: String,
    pub of: Option<String>,
    pub expire_path: Option<String>,
    pub aggregates: Vec<AggregateDecl>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AggregateDecl {
    pub store: String,
    pub kind: String,
    pub field: Option<String>,
    pub by: Option<String>,
}

impl FieldDecl {
    pub fn new(name: &str, ty: &str) -> Self {
        FieldDecl {
            name: name.into(),
            ty: ty.into(),
            of: None,
            expire_path: None,
            aggregates: Vec::new(),
        }
    }
    pub fn of(mut self, of: &str) -> Self {
        self.of = Some(of.into());
        self
    }
    pub fn expire_path(mut self, path: &str) -> Self {
        self.expire_path = Some(path.into());
        self
    }
    pub fn aggregate(mut self, agg: AggregateDecl) -> Self {
        self.aggregates.push(agg);
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldInfo {
    pub id: u16,
    pub name: String,
    pub ty: String,
    pub of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AggregateInfo {
    pub store: String,
    pub id: i32,
    pub kind: String,
    pub field: Option<String>,
    pub by: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BucketInfo {
    pub bucket_id: u64,
    pub state: String,
    pub decl_version: i64,
    pub schema_version_seen: i64,
    pub fields: Vec<FieldInfo>,
    pub aggregates: Vec<AggregateInfo>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseInfo {
    pub database_id: i64,
    pub rf: i32,
    pub storage: String,
    pub durability: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PageRequest {
    pub limit: Option<i32>,
    pub cursor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListedBucket {
    pub name: String,
    pub bucket_id: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BucketPage {
    pub buckets: Vec<ListedBucket>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListedDatabase {
    pub name: String,
    pub database_id: i64,
    pub rf: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DatabasePage {
    pub databases: Vec<ListedDatabase>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseDescription {
    pub name: String,
    pub database_id: i64,
    pub rf: i32,
    pub storage: String,
    pub durability: Option<String>,
    pub buckets: Vec<ListedBucket>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
    pub copies_ready: i32,
    pub copies_total: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteResult {
    pub outcome: String,
    pub copies: i32,
    pub position: Option<String>,
    pub deduped: bool,
    pub not_applied: bool,
    pub reason: Option<String>,
    pub guard_field: Option<String>,
    pub document: Option<Vec<u8>>,
    pub id: Option<Vec<u8>>,
    pub elements: Vec<Vec<u8>>,
}

impl WriteResult {
    pub fn applied(&self) -> bool {
        matches!(self.outcome.as_str(), "applied" | "applied_degraded")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub lease: [u8; 16],
    pub elements: Vec<Document>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LeaseChange {
    pub live: bool,
    pub result: WriteResult,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ElementPage {
    pub elements: Vec<Document>,
    pub keys: Vec<String>,
    pub priorities: Vec<i64>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub slot: u16,
    pub enc_id: Vec<u8>,
    pub document: Document,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EntryPage {
    pub entries: Vec<Entry>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GetAnswer {
    pub found: bool,
    pub document: Option<Document>,
    pub error: Option<error::RingError>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub role: String,
    pub db: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UserRow {
    pub name: String,
    pub roles: Vec<Grant>,
    pub enabled: bool,
    pub login_generation: i64,
    pub created_ms: i64,
    pub password_changed_ms: i64,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UserChange {
    pub name: String,
    pub revision: i64,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UsersPage {
    pub revision: i64,
    pub user_drop_seq: i64,
    pub users: Vec<UserRow>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UserDescription {
    pub user_drop_seq: i64,
    pub user: UserRow,
}

/// Why a request could not be built from a bucket's declaration.
enum Unbuilt {
    /// It names a field the declaration in hand does not have. That declaration may
    /// be older than an alter by another client, so it is read again once before
    /// the caller is told the field is not there.
    Undeclared(String),
    Invalid(String),
}

impl From<String> for Unbuilt {
    fn from(message: String) -> Unbuilt {
        Unbuilt::Invalid(message)
    }
}

impl From<Unbuilt> for Error {
    fn from(unbuilt: Unbuilt) -> Error {
        match unbuilt {
            Unbuilt::Undeclared(message) | Unbuilt::Invalid(message) => Error::Protocol(message),
        }
    }
}

#[derive(Debug, Clone)]
struct BucketMeta {
    info: BucketInfo,
    fields: HashMap<String, FieldInfo>,
}

pub(crate) struct Settings {
    pub(crate) addr: String,
    pub(crate) user: String,
    pub(crate) trust: TrustOptions,
    pub(crate) dial_timeout: Duration,
    pub(crate) client_name: String,
}

pub struct Client {
    pub(crate) links: Gate<Links>,
    info: ServerInfo,
    pub(crate) request_timeout: Duration,
    meta: Mutex<HashMap<(String, String), BucketMeta>>,
    pub(crate) settings: Settings,
    /// Derived from the password at the first login; every later login uses them.
    pub(crate) keys: CachedKeys,
}

/// An admin command's decoded reply, with what is needed to report a reply whose
/// members cannot be read: for a command that writes, that leaves the outcome unknown.
struct Answered<'c> {
    client: &'c Client,
    doc: RawDoc,
    id: [u8; 16],
    kind: Kind,
}

impl std::ops::Deref for Answered<'_> {
    type Target = RawDoc;
    fn deref(&self) -> &RawDoc {
        &self.doc
    }
}

impl Answered<'_> {
    fn read<T>(&self, parse: impl FnOnce(&RawDoc) -> Result<T, Error>) -> Result<T, Error> {
        parse(&self.doc).map_err(|e| self.client.unusable_answer(self.id, self.kind, e))
    }
}

fn admin_kind(cmd: &str) -> Kind {
    if cmd.starts_with("show_") || cmd.starts_with("describe_") || cmd == "seeding_status" {
        Kind::Read
    } else if cmd == "create_database" || cmd == "create_bucket" {
        Kind::AdminCreate
    } else {
        Kind::AdminOnce
    }
}

fn keyed_kind(request: &keyed::RingKeyedRequest) -> Kind {
    let Some(op) = &request.op else {
        return Kind::Read;
    };
    match op.class {
        keyed::OP_INSERT
        | keyed::OP_UPSERT
        | keyed::OP_DELETE
        | keyed::OP_ACK
        | keyed::OP_RELEASE
        | keyed::OP_EXTEND => Kind::DedupedWrite,
        // set, unset and rename give the same document however often they run.
        keyed::OP_UPDATE if op.fields.iter().all(|f| matches!(f.op_code, 1 | 2 | 9)) => {
            Kind::DedupedWrite
        }
        keyed::OP_STORE_VERB
            if !op.fields.is_empty()
                && op
                    .fields
                    .iter()
                    .all(|f| matches!(f.verb, keyed::VERB_PUT | keyed::VERB_PUT_MANY)) =>
        {
            Kind::DedupedWrite
        }
        _ => Kind::OnceWrite,
    }
}

fn expect_reply(request: &str, frame: &Frame) -> Result<(), Error> {
    if frame.opcode != op::RING_REPLY {
        return Err(Error::Protocol(format!(
            "{request} was answered with opcode {}, not RING_REPLY",
            frame::op::name(frame.opcode)
        )));
    }
    Ok(())
}

fn ring_reply(request: &str, frame: &Frame) -> Result<reply::RingReply, Error> {
    expect_reply(request, frame)?;
    reply::decode_ring_reply(&frame.payload).map_err(|e| Error::Decode(e.message))
}

fn member<'d>(doc: &'d RawDoc, key: &str) -> Result<&'d RawEntry, Error> {
    doc.get(key).ok_or_else(|| {
        Error::Decode(format!(
            "the server's reply has no \"{key}\" member; it does not answer this command"
        ))
    })
}

/// True for the server's refusal of a bucket ID it does not have, which is what a
/// cached declaration is answered with after its bucket was dropped.
fn unknown_bucket_id(refusal: &Error) -> bool {
    let message = match refusal {
        Error::Ring(e) if e.code == PERMISSION_DENIED => &e.message,
        Error::NotFound { message, .. } => message,
        _ => return false,
    };
    message.contains(UNKNOWN_BUCKET_ID)
}

/// True for one answer of a batch or a get-many that a declaration read again can
/// change: the schema moved, or the bucket ID is not known.
fn answered_for_an_old_declaration(refusal: &error::RingError) -> bool {
    refusal.code == exchange::SCHEMA_NOT_CURRENT
        || (matches!(refusal.code, NOT_FOUND | PERMISSION_DENIED)
            && refusal.message.contains(UNKNOWN_BUCKET_ID))
}

fn same_declaration(was: &BucketInfo, now: &BucketInfo) -> bool {
    was.bucket_id == now.bucket_id
        && was.decl_version == now.decl_version
        && was.schema_version_seen == now.schema_version_seen
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn wipe_password(password: &mut String) {
    unsafe {
        for byte in password.as_bytes_mut() {
            *byte = 0;
        }
    }
    password.clear();
}

impl Client {
    pub fn connect(mut opts: Options) -> Result<Client, Error> {
        let trust = TrustOptions {
            fingerprint: opts.fingerprint.clone(),
            insecure_reason: opts.insecure_reason.clone(),
            known_servers_path: opts.known_servers_path.clone(),
        };
        let dialled = exchange::dial_patiently(
            &opts.addr,
            &opts.user,
            &trust,
            &opts.client_name,
            Instant::now() + opts.dial_timeout,
            Some(&opts.password),
            None,
        );
        // The password was derived into the session keys; wipe our copy.
        wipe_password(&mut opts.password);
        let conn = dialled.map_err(|failure| failure.error)?;
        let info = conn.info.clone();
        let keys = conn.cached_keys().clone();
        Ok(Client {
            links: Gate::new(Links::with_primary(conn)),
            info,
            request_timeout: opts.request_timeout,
            meta: Mutex::new(HashMap::new()),
            settings: Settings {
                addr: opts.addr,
                user: opts.user,
                trust,
                dial_timeout: opts.dial_timeout,
                client_name: opts.client_name,
            },
            keys,
        })
    }

    /// Connect with a `hoarddb://` URI. The hosts are tried in the order given and
    /// the first that answers is used; a transport failure, an `AUTH_FAIL`
    /// `INTERNAL` or `PROTOCOL_MISMATCH` moves on to the next host, while a refused
    /// credential and a pin mismatch stop the attempt. A password the URI leaves
    /// out is read from `HOARDDB_ROOT_PASSWORD`, a user from
    /// `HOARDDB_ROOT_USER` (default `admin`).
    pub fn connect_uri(uri: &str) -> Result<Client, Error> {
        let mut parsed = crate::uri::parse_uri(uri)
            .map_err(|e| Error::Protocol(format!("the connection URI is not usable: {e}")))?;
        let user = match &parsed.username {
            Some(user) => user.clone(),
            None => std::env::var("HOARDDB_ROOT_USER").unwrap_or_else(|_| "admin".into()),
        };
        let mut password = match parsed.password.take() {
            Some(password) => password,
            None => std::env::var("HOARDDB_ROOT_PASSWORD").map_err(|_| {
                Error::Protocol(
                    "the connection URI carries no password and HOARDDB_ROOT_PASSWORD is not set; put the password in the URI (hoarddb://user:password@host) or export HOARDDB_ROOT_PASSWORD".into(),
                )
            })?,
        };
        let mut failures: Vec<Error> = Vec::new();
        for host in &parsed.hosts {
            let mut opts = Options {
                addr: host_port(&host.host, host.port),
                user: user.clone(),
                password: password.clone(),
                fingerprint: parsed
                    .pin_for_host(&host.host, host.port)
                    .map(str::to_string),
                ..Options::default()
            };
            if let Some(name) = &parsed.params.client_name {
                opts.client_name = name.clone();
            }
            if parsed.params.dial_timeout_ms > 0 {
                opts.dial_timeout = Duration::from_millis(parsed.params.dial_timeout_ms);
            }
            match Client::connect(opts) {
                Ok(client) => {
                    wipe_password(&mut password);
                    return Ok(client);
                }
                Err(error) => {
                    // INTERNAL is a node that is not ready and PROTOCOL_MISMATCH is a node
                    // not upgraded yet: both are per host. CREDENTIALS refuses the shared
                    // password, and a wrong pin or another refusal ends the attempt.
                    let try_next = matches!(&error, Error::Transport(_))
                        || matches!(&error, Error::Auth(auth) if auth.reason == 5 || auth.reason == 8);
                    if !try_next {
                        wipe_password(&mut password);
                        return Err(error);
                    }
                    failures.push(error);
                }
            }
        }
        wipe_password(&mut password);
        if failures.len() == 1 {
            return Err(failures.swap_remove(0));
        }
        Err(Error::Transport(format!(
            "no host of the connection URI answered: {}",
            failures
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )))
    }

    /// Connect with the URI in the `HOARDDB_URI` environment variable.
    pub fn connect_env() -> Result<Client, Error> {
        let uri = std::env::var("HOARDDB_URI").map_err(|_| {
            Error::Protocol(
                "HOARDDB_URI is not set; export it, for example HOARDDB_URI=hoarddb://admin@127.0.0.1:7433, or call Client::connect with Options".into(),
            )
        })?;
        Client::connect_uri(&uri)
    }

    pub fn server_info(&self) -> &ServerInfo {
        &self.info
    }

    pub fn password_min_length(&self) -> i32 {
        self.info.password_min_length
    }

    pub fn next_request_id() -> [u8; 16] {
        frame::new_request_id()
    }

    /// Send one raw ring request and return the frame that answers it. A read opcode
    /// (PING, RING_LIST, RING_COUNT, RING_TOPOLOGY, RING_GET_MANY) is resent as the
    /// retry table allows; any other opcode is treated as a write that could apply
    /// twice, so it is resent only when the server said it was not applied.
    pub fn raw_request(
        &self,
        opcode: u8,
        payload: Vec<u8>,
        request_id: Option<[u8; 16]>,
    ) -> Result<Frame, Error> {
        let kind = match opcode {
            op::PING | op::RING_LIST | op::RING_COUNT | op::RING_TOPOLOGY | op::RING_GET_MANY => {
                Kind::Read
            }
            _ => Kind::OnceWrite,
        };
        self.call(opcode, &payload, request_id, kind, Ok)
    }

    pub fn bucket(&self, database: &str, name: &str) -> Bucket<'_> {
        Bucket {
            client: self,
            database: database.to_string(),
            name: name.to_string(),
            request_id: None,
        }
    }

    // -----------------------------------------------------------------------
    // Admin
    // -----------------------------------------------------------------------

    fn admin(&self, doc: RawDoc) -> Result<Answered<'_>, Error> {
        self.admin_by(doc, self.deadline())
    }

    fn admin_by(&self, doc: RawDoc, deadline: Instant) -> Result<Answered<'_>, Error> {
        let payload = doc.encode();
        admin::decode_ring_admin(&payload).map_err(Error::Decode)?;
        let kind = admin_kind(doc.get("cmd").and_then(|e| e.as_str().ok()).unwrap_or(""));
        let id = frame::new_request_id();
        let doc = self.call_by(
            deadline,
            op::RING_ADMIN,
            &payload,
            Some(id),
            kind,
            |frame| {
                expect_reply("RING_ADMIN", &frame)?;
                admin::decode_ring_admin_reply(&frame.payload)
                    .map(|r| r.raw)
                    .map_err(Error::Decode)
            },
        )?;
        Ok(Answered {
            client: self,
            doc,
            id,
            kind,
        })
    }

    pub fn create_database(&self, name: &str, rf: i32) -> Result<DatabaseInfo, Error> {
        self.create_database_with(name, rf, "", "")
    }

    pub fn create_database_with_storage(
        &self,
        name: &str,
        rf: i32,
        storage: &str,
    ) -> Result<DatabaseInfo, Error> {
        self.create_database_with(name, rf, storage, "")
    }

    pub fn create_database_with(
        &self,
        name: &str,
        rf: i32,
        storage: &str,
        durability: &str,
    ) -> Result<DatabaseInfo, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "create_database"),
            RawEntry::string("name", name),
        ];
        if rf > 0 {
            entries.push(RawEntry::i32("rf", rf));
        }
        if !storage.is_empty() {
            entries.push(RawEntry::string("storage", storage));
        }
        if !durability.is_empty() {
            entries.push(RawEntry::string("durability", durability));
        }
        let r = self.admin(RawDoc { entries })?;
        r.read(parse_database_info)
    }

    pub fn alter_database_rf(&self, database: &str, rf: i32) -> Result<DatabaseInfo, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "alter_database"),
                RawEntry::string("database", database),
                RawEntry::i32("rf", rf),
            ],
        })?;
        r.read(parse_alter_database_reply)
    }

    pub fn make_database_durable(&self, database: &str) -> Result<DatabaseInfo, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "alter_database"),
                RawEntry::string("database", database),
                RawEntry::string("durability", "durable"),
            ],
        })?;
        r.read(parse_alter_database_reply)
    }

    pub fn sync_database(&self, database: &str) -> Result<(i64, i32), Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "sync_database"),
                RawEntry::string("database", database),
            ],
        })?;
        r.read(|r| {
            let id = member(r, "database_id")?.as_i64().map_err(Error::Decode)?;
            let nodes = member(r, "synced_nodes")?.as_i32().map_err(Error::Decode)?;
            Ok((id, nodes))
        })
    }

    pub fn show_databases(&self, page: &PageRequest) -> Result<DatabasePage, Error> {
        let mut entries = vec![RawEntry::string("cmd", "show_databases")];
        if let Some(l) = page.limit {
            entries.push(RawEntry::i32("limit", l));
        }
        if let Some(c) = &page.cursor {
            entries.push(RawEntry::binary("cursor", 0, c));
        }
        let r = self.admin(RawDoc { entries })?;
        let mut databases = Vec::new();
        for item in r
            .get("databases")
            .ok_or_else(|| Error::Decode("show_databases reply lacks databases".into()))?
            .as_array_canonical()
            .map_err(Error::Decode)?
        {
            let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
                .map_err(|e| Error::Decode(e.to_string()))?;
            databases.push(ListedDatabase {
                name: member(&d, "name")?
                    .as_str()
                    .map_err(Error::Decode)?
                    .to_string(),
                database_id: member(&d, "database_id")?.as_i64().map_err(Error::Decode)?,
                rf: member(&d, "rf")?.as_i32().map_err(Error::Decode)?,
            });
        }
        Ok(DatabasePage {
            databases,
            more: reply_bool(&r, "more")?,
            cursor: reply_cursor(&r)?,
        })
    }

    pub fn describe_database(
        &self,
        database: &str,
        page: &PageRequest,
    ) -> Result<DatabaseDescription, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "describe_database"),
            RawEntry::string("database", database),
        ];
        if let Some(l) = page.limit {
            entries.push(RawEntry::i32("limit", l));
        }
        if let Some(c) = &page.cursor {
            entries.push(RawEntry::binary("cursor", 0, c));
        }
        let r = self.admin(RawDoc { entries })?;
        Ok(DatabaseDescription {
            name: member(&r, "name")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            database_id: member(&r, "database_id")?.as_i64().map_err(Error::Decode)?,
            rf: member(&r, "rf")?.as_i32().map_err(Error::Decode)?,
            storage: member(&r, "storage")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            durability: r
                .get("durability")
                .map(|e| e.as_str().map(|s| s.to_string()))
                .transpose()
                .map_err(Error::Decode)?,
            buckets: parse_listed_buckets(&r)?,
            more: reply_bool(&r, "more")?,
            cursor: reply_cursor(&r)?,
            copies_ready: r
                .get("copies_ready")
                .and_then(|e| e.as_i32().ok())
                .unwrap_or(0),
            copies_total: r
                .get("copies_total")
                .and_then(|e| e.as_i32().ok())
                .unwrap_or(0),
        })
    }

    pub fn create_bucket(
        &self,
        database: &str,
        name: &str,
        fields: &[FieldDecl],
    ) -> Result<BucketInfo, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "create_bucket"),
            RawEntry::string("database", database),
            RawEntry::string("name", name),
        ];
        let (fields_entry, aggregates_entry, expire_paths) = fields_entries(fields)?;
        entries.push(fields_entry);
        if let Some(a) = aggregates_entry {
            entries.push(a);
        }
        if let Some(ep) = expire_paths {
            entries.push(ep);
        }
        let r = self.admin(RawDoc { entries })?;
        let info = r.read(parse_bucket_info)?;
        self.cache_bucket(database, name, info.clone());
        Ok(info)
    }

    pub fn alter_bucket(
        &self,
        database: &str,
        name: &str,
        add: &[FieldDecl],
        drop: &[String],
    ) -> Result<BucketInfo, Error> {
        // The alter command carries field names and types only. Sending the fields
        // without the rest would answer Ok for a change that was made in part.
        for field in add {
            let extra = match (field.aggregates.is_empty(), &field.expire_path) {
                (false, _) => "an aggregate",
                (true, Some(_)) => "an expiry path",
                (true, None) => continue,
            };
            return Err(Error::Protocol(format!(
                "alter_bucket cannot add field {:?} with {extra}: the server takes aggregates and expiry paths only when the bucket is created. Declare the field in create_bucket, or add it here without {extra}",
                field.name
            )));
        }
        let (add_entry, _, _) = fields_entries(add)?;
        let drop_entry = RawEntry::array(
            "drop",
            drop.iter().map(|s| RawEntry::string("item", s)).collect(),
        );
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "alter_bucket"),
                RawEntry::string("database", database),
                RawEntry::string("bucket", name),
                RawEntry {
                    key: "add".into(),
                    ..add_entry
                },
                drop_entry,
            ],
        })?;
        let info = r.read(parse_bucket_info)?;
        self.cache_bucket(database, name, info.clone());
        Ok(info)
    }

    pub fn drop_bucket(&self, database: &str, name: &str, confirm: &str) -> Result<(), Error> {
        self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "drop_bucket"),
                RawEntry::string("database", database),
                RawEntry::string("bucket", name),
                RawEntry::string("confirm", confirm),
            ],
        })?;
        self.forget_bucket(database, name);
        Ok(())
    }

    pub fn describe_bucket(&self, database: &str, name: &str) -> Result<BucketInfo, Error> {
        self.describe_by(database, name, self.deadline())
    }

    fn describe_by(
        &self,
        database: &str,
        name: &str,
        deadline: Instant,
    ) -> Result<BucketInfo, Error> {
        let r = self.admin_by(
            RawDoc {
                entries: vec![
                    RawEntry::string("cmd", "describe_bucket"),
                    RawEntry::string("database", database),
                    RawEntry::string("bucket", name),
                ],
            },
            deadline,
        )?;
        let info = r.read(parse_bucket_info)?;
        self.cache_bucket(database, name, info.clone());
        Ok(info)
    }

    pub fn show_buckets(&self, database: &str, page: &PageRequest) -> Result<BucketPage, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "show_buckets"),
            RawEntry::string("database", database),
        ];
        if let Some(l) = page.limit {
            entries.push(RawEntry::i32("limit", l));
        }
        if let Some(c) = &page.cursor {
            entries.push(RawEntry::binary("cursor", 0, c));
        }
        let r = self.admin(RawDoc { entries })?;
        Ok(BucketPage {
            buckets: parse_listed_buckets(&r)?,
            more: reply_bool(&r, "more")?,
            cursor: reply_cursor(&r)?,
        })
    }

    // -----------------------------------------------------------------------
    // Users
    // -----------------------------------------------------------------------

    fn build_credential(
        &self,
        password: &str,
        existing_salt: Option<&[u8]>,
    ) -> Result<RawEntry, Error> {
        if self.info.password_min_length <= 0 {
            return Err(Error::Trust(
                "the server reported no password minimum length; refusing to derive a credential"
                    .into(),
            ));
        }
        let count = password.chars().count() as i32;
        if count < self.info.password_min_length {
            return Err(Error::Trust(format!(
                "the password is {count} characters and the server accepts at least {}; set a longer password (the server's minimum is printed as password_min_length and can be configured with HOARDDB_PASSWORD_MIN_LENGTH)",
                self.info.password_min_length
            )));
        }
        let salt = match existing_salt {
            Some(s) => s.to_vec(),
            None => auth::random_salt().map_err(Error::Transport)?.to_vec(),
        };
        let cred = auth::derive_credential(password.as_bytes(), &salt).map_err(Error::Transport)?;
        Ok(credential_entry(&cred))
    }

    pub fn create_user(
        &self,
        name: &str,
        password: &str,
        roles: &[Grant],
        expect_drop_seq: i64,
    ) -> Result<UserChange, Error> {
        let cred = self.build_credential(password, None)?;
        let roles_entry = grants_entry("roles", roles);
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "create_user"),
                RawEntry::string("name", name),
                RawEntry::i64("expect_drop_seq", expect_drop_seq),
                roles_entry,
                cred,
            ],
        })?;
        r.read(parse_user_change)
    }

    pub fn alter_user_password(&self, name: &str, password: &str) -> Result<UserChange, Error> {
        let cred = self.build_credential(password, None)?;
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "alter_user"),
                RawEntry::string("name", name),
                cred,
            ],
        })?;
        r.read(parse_user_change)
    }

    pub fn alter_user_enabled(
        &self,
        name: &str,
        enabled: bool,
        expect_seq: Option<i64>,
    ) -> Result<UserChange, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "alter_user"),
            RawEntry::string("name", name),
        ];
        if let Some(s) = expect_seq {
            entries.push(RawEntry::i64("expect_seq", s));
        }
        entries.push(RawEntry::bool("enabled", enabled));
        self.admin(RawDoc { entries })?.read(parse_user_change)
    }

    pub fn alter_user_roles(&self, name: &str, roles: &[Grant]) -> Result<UserChange, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "alter_user"),
                RawEntry::string("name", name),
                grants_entry("roles", roles),
            ],
        })?;
        r.read(parse_user_change)
    }

    pub fn drop_user(&self, name: &str, expect_seq: Option<i64>) -> Result<UserChange, Error> {
        let mut entries = vec![
            RawEntry::string("cmd", "drop_user"),
            RawEntry::string("name", name),
        ];
        if let Some(s) = expect_seq {
            entries.push(RawEntry::i64("expect_seq", s));
        }
        self.admin(RawDoc { entries })?.read(parse_user_change)
    }

    pub fn grant_role(&self, name: &str, role: &str, db: &str) -> Result<UserChange, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "grant_role"),
                RawEntry::string("name", name),
                RawEntry::string("role", role),
                RawEntry::string("db", db),
            ],
        })?;
        r.read(parse_user_change)
    }

    pub fn revoke_role(&self, name: &str, role: &str, db: &str) -> Result<UserChange, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "revoke_role"),
                RawEntry::string("name", name),
                RawEntry::string("role", role),
                RawEntry::string("db", db),
            ],
        })?;
        r.read(parse_user_change)
    }

    pub fn show_users(&self) -> Result<UsersPage, Error> {
        let r = self.admin(RawDoc {
            entries: vec![RawEntry::string("cmd", "show_users")],
        })?;
        let revision = member(&r, "revision")?.as_i64().map_err(Error::Decode)?;
        let user_drop_seq = member(&r, "user_drop_seq")?
            .as_i64()
            .map_err(Error::Decode)?;
        let mut users = Vec::new();
        for item in member(&r, "users")?
            .as_array_canonical()
            .map_err(Error::Decode)?
        {
            users.push(parse_user_row(&item)?);
        }
        Ok(UsersPage {
            revision,
            user_drop_seq,
            users,
        })
    }

    pub fn describe_user(&self, name: &str) -> Result<UserDescription, Error> {
        let r = self.admin(RawDoc {
            entries: vec![
                RawEntry::string("cmd", "describe_user"),
                RawEntry::string("name", name),
            ],
        })?;
        Ok(UserDescription {
            user_drop_seq: member(&r, "user_drop_seq")?
                .as_i64()
                .map_err(Error::Decode)?,
            user: parse_user_row(member(&r, "user")?)?,
        })
    }

    // -----------------------------------------------------------------------
    // Topology / dump
    // -----------------------------------------------------------------------

    pub fn topology(&self) -> Result<topology::TopologyReply, Error> {
        self.topology_from(0, 0)
    }

    pub fn topology_from(
        &self,
        epoch: i64,
        state_seq: i64,
    ) -> Result<topology::TopologyReply, Error> {
        let payload =
            topology::encode_topology_request(&topology::TopologyRequest { epoch, state_seq })
                .map_err(Error::Decode)?;
        let frame = self.raw_request(op::RING_TOPOLOGY, payload, None)?;
        if frame.opcode != op::RING_REPLY {
            return Err(Error::Protocol(
                "RING_TOPOLOGY answer is not RING_REPLY".into(),
            ));
        }
        topology::decode_topology_reply(&frame.payload).map_err(Error::Decode)
    }

    pub fn describe_node(&self) -> Result<RawDoc, Error> {
        self.admin(RawDoc {
            entries: vec![RawEntry::string("cmd", "describe_node")],
        })
        .map(|answered| answered.doc)
    }

    pub fn read_raw(
        &self,
        opcode: u8,
        payload: Vec<u8>,
        request_id: Option<[u8; 16]>,
    ) -> Result<RawDoc, Error> {
        let frame = self.raw_request(opcode, payload, request_id)?;
        if frame.payload.is_empty() {
            return Ok(RawDoc::default());
        }
        rawdoc::parse(&frame.payload).map_err(|e| Error::Decode(e.to_string()))
    }

    // -----------------------------------------------------------------------
    // Internal metadata
    // -----------------------------------------------------------------------

    fn cache_bucket(&self, database: &str, name: &str, info: BucketInfo) {
        if let Ok(mut map) = self.meta.lock() {
            let mut fields = HashMap::new();
            for f in &info.fields {
                fields.insert(f.name.clone(), f.clone());
            }
            map.insert(
                (database.to_string(), name.to_string()),
                BucketMeta { info, fields },
            );
        }
    }

    fn forget_bucket(&self, database: &str, name: &str) {
        if let Ok(mut map) = self.meta.lock() {
            map.remove(&(database.to_string(), name.to_string()));
        }
    }

    fn cached_meta(&self, database: &str, name: &str) -> Option<BucketMeta> {
        let map = self.meta.lock().ok()?;
        map.get(&(database.to_string(), name.to_string())).cloned()
    }

    fn meta_for(&self, database: &str, name: &str, deadline: Instant) -> Result<BucketMeta, Error> {
        match self.cached_meta(database, name) {
            Some(meta) => Ok(meta),
            None => self.refresh_meta(database, name, deadline),
        }
    }

    fn refresh_meta(
        &self,
        database: &str,
        name: &str,
        deadline: Instant,
    ) -> Result<BucketMeta, Error> {
        let info = self.describe_by(database, name, deadline)?;
        let mut fields = HashMap::new();
        for f in &info.fields {
            fields.insert(f.name.clone(), f.clone());
        }
        Ok(BucketMeta { info, fields })
    }

    fn keyed<F>(
        &self,
        database: &str,
        bucket: &str,
        id: &str,
        request_id: Option<[u8; 16]>,
        build: F,
    ) -> Result<reply::RingReply, Error>
    where
        F: Fn(&BucketMeta, &[u8]) -> Result<keyed::RingKeyedRequest, Unbuilt>,
    {
        let enc_id = keyed::encode_string_id(id);
        // One timeout for the whole call: reading the declaration, the send, and
        // every send after a refusal draw on the same request_timeout.
        let deadline = self.deadline();
        // A declaration read in this call is not read again for a field it lacks.
        let (mut meta, mut relearned) = match self.cached_meta(database, bucket) {
            Some(meta) => (meta, false),
            None => (self.refresh_meta(database, bucket, deadline)?, true),
        };
        // One ID for every send of this request, the resend after a re-read
        // declaration included: that is what lets the owner apply it once.
        let request_id = request_id.unwrap_or_else(frame::new_request_id);
        let (mut redeclared, mut redescribed) = (false, false);
        loop {
            let request = match build(&meta, &enc_id) {
                Ok(request) => request,
                Err(Unbuilt::Undeclared(_)) if !relearned => {
                    relearned = true;
                    meta = self.refresh_meta(database, bucket, deadline)?;
                    continue;
                }
                Err(unbuilt) => return Err(unbuilt.into()),
            };
            let payload = keyed::encode_ring_keyed(&request).map_err(Error::Protocol)?;
            let answered = self.call_by(
                deadline,
                op::RING_KEYED,
                &payload,
                Some(request_id),
                keyed_kind(&request),
                |frame| ring_reply("RING_KEYED", &frame),
            );
            match answered {
                Err(Error::Ring(e)) if e.code == exchange::SCHEMA_NOT_CURRENT && !redeclared => {
                    redeclared = true;
                    meta = self.refresh_meta(database, bucket, deadline)?;
                }
                // The cached declaration may be of a bucket that was dropped and created
                // again under the name. The refusal wrote nothing, so the request goes
                // out once more, and only when the declaration really is another one.
                Err(refusal) if unknown_bucket_id(&refusal) && !redescribed => {
                    redescribed = true;
                    let fresh = self.refresh_meta(database, bucket, deadline)?;
                    if same_declaration(&meta.info, &fresh.info) {
                        return Err(refusal);
                    }
                    meta = fresh;
                }
                answered => return answered,
            }
        }
    }

    pub fn new_batch(&self) -> Batch<'_> {
        Batch {
            client: self,
            ops: Vec::new(),
            buckets: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Bucket / entity / store handles
// ---------------------------------------------------------------------------

pub struct Bucket<'a> {
    client: &'a Client,
    database: String,
    name: String,
    request_id: Option<[u8; 16]>,
}

pub struct Entity<'a> {
    bucket: &'a Bucket<'a>,
    id: String,
}

impl<'a> Bucket<'a> {
    pub fn database(&self) -> &str {
        &self.database
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// A handle whose next keyed call goes out under `request_id`. Use it to send a
    /// write again after [`Error::is_unknown_outcome`], with [`Error::request_id`]:
    /// the owner applies one request ID at most once. Use one handle for one call.
    pub fn with_request_id(&self, request_id: [u8; 16]) -> Bucket<'a> {
        Bucket {
            client: self.client,
            database: self.database.clone(),
            name: self.name.clone(),
            request_id: Some(request_id),
        }
    }
    pub fn info(&self) -> Result<BucketInfo, Error> {
        self.client.describe_bucket(&self.database, &self.name)
    }
    pub fn entity(&self, id: &str) -> Entity<'_> {
        Entity {
            bucket: self,
            id: id.to_string(),
        }
    }
    pub fn store(&self, id: &str, field: &str) -> Store<'_> {
        Store {
            bucket: self,
            id: id.to_string(),
            field: field.to_string(),
        }
    }

    pub fn insert(&self, id: &str, doc: &Document) -> Result<WriteResult, Error> {
        self.insert_with(id, doc, None)
    }
    pub fn insert_with(
        &self,
        id: &str,
        doc: &Document,
        request_id: Option<[u8; 16]>,
    ) -> Result<WriteResult, Error> {
        let db = self.database.clone();
        let bk = self.name.clone();
        let doc = doc.clone();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            build_write_op(meta, enc_id, &doc, |meta, enc_id, fields, id_value| {
                keyed::Op {
                    class: keyed::OP_INSERT,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    id_value,
                    fields,
                    ..keyed::Op::default()
                }
            })
        };
        let _ = (db, bk);
        let r = self.client.keyed(
            &self.database,
            &self.name,
            id,
            request_id.or(self.request_id),
            build,
        )?;
        Ok(write_result(&r))
    }
    pub fn upsert(&self, id: &str, doc: &Document) -> Result<WriteResult, Error> {
        let doc = doc.clone();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            build_write_op(meta, enc_id, &doc, |meta, enc_id, fields, id_value| {
                keyed::Op {
                    class: keyed::OP_UPSERT,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    id_value,
                    fields,
                    ..keyed::Op::default()
                }
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        Ok(write_result(&r))
    }
    pub fn update(&self, id: &str, update: &Update) -> Result<WriteResult, Error> {
        let update = update.clone();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let fields = build_update_fields(meta, &update)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: None,
                op: Some(keyed::Op {
                    class: keyed::OP_UPDATE,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    fields,
                    ..keyed::Op::default()
                }),
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        Ok(write_result(&r))
    }
    pub fn delete(&self, id: &str) -> Result<WriteResult, Error> {
        let build = |meta: &BucketMeta, enc_id: &[u8]| {
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: None,
                op: Some(keyed::Op {
                    class: keyed::OP_DELETE,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    ..keyed::Op::default()
                }),
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        Ok(write_result(&r))
    }
    pub fn get(&self, id: &str) -> Result<Document, Error> {
        let build = |meta: &BucketMeta, enc_id: &[u8]| {
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_GET,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: 0,
                    form: keyed::ReadForm::Get,
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        if r.found != Some(true) {
            return Err(Error::NotFound {
                expired: false,
                message: format!(
                    "document \"{id}\" is not in {}.{}",
                    self.database, self.name
                ),
            });
        }
        let bytes = r
            .elements
            .first()
            .ok_or_else(|| Error::Decode("get reply found but has no document".into()))?;
        bson::decode_document(bytes).map_err(|e| Error::Decode(e.to_string()))
    }
    pub fn get_fields(&self, id: &str, fields: &[String]) -> Result<Document, Error> {
        let names = fields.to_vec();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_GET_FIELDS,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: 0,
                    form: keyed::ReadForm::GetFields(names.clone()),
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        if r.found != Some(true) {
            return Err(Error::NotFound {
                expired: false,
                message: format!(
                    "document \"{id}\" is not in {}.{}",
                    self.database, self.name
                ),
            });
        }
        let bytes = r
            .elements
            .first()
            .ok_or_else(|| Error::Decode("get_fields reply has no document".into()))?;
        bson::decode_document(bytes).map_err(|e| Error::Decode(e.to_string()))
    }
    pub fn list(&self, filter: Option<&Document>, page: &PageRequest) -> Result<EntryPage, Error> {
        let mut req = list::RingListRequest {
            database: self.database.clone(),
            bucket: self.name.clone(),
            ..Default::default()
        };
        if let Some(f) = filter {
            req.filter = Some(bson::encode_document(f).map_err(|e| Error::Decode(e.to_string()))?);
        }
        if let Some(l) = page.limit {
            req.limit = Some(l);
        }
        if let Some(c) = &page.cursor {
            req.cursor = Some(c.clone());
        }
        let payload = list::encode_ring_list(&req).map_err(Error::Protocol)?;
        let frame = self.client.raw_request(op::RING_LIST, payload, None)?;
        if frame.opcode != op::RING_REPLY {
            return Err(Error::Protocol("RING_LIST answer is not RING_REPLY".into()));
        }
        let r = reply::decode_ring_reply(&frame.payload)
            .map_err(|e| e.message)
            .map_err(Error::Decode)?;
        let raw_entries = r.entries.unwrap_or_default();
        let decoded = entries::decode_entries(&raw_entries).map_err(Error::Decode)?;
        let mut out = Vec::new();
        for (slot, enc_id, body) in decoded {
            let document =
                bson::decode_document(&body).map_err(|e| Error::Decode(e.to_string()))?;
            out.push(Entry {
                slot,
                enc_id,
                document,
            });
        }
        Ok(EntryPage {
            entries: out,
            more: r.more,
            cursor: r.cursor,
        })
    }
    pub fn count(&self, filter: Option<&Document>) -> Result<i64, Error> {
        let mut req = list::RingCountRequest {
            database: self.database.clone(),
            bucket: self.name.clone(),
            ..Default::default()
        };
        if let Some(f) = filter {
            req.filter = Some(bson::encode_document(f).map_err(|e| Error::Decode(e.to_string()))?);
        }
        let payload = list::encode_ring_count(&req).map_err(Error::Protocol)?;
        let frame = self.client.raw_request(op::RING_COUNT, payload, None)?;
        if frame.opcode != op::RING_REPLY {
            return Err(Error::Protocol(
                "RING_COUNT answer is not RING_REPLY".into(),
            ));
        }
        let r = reply::decode_ring_reply(&frame.payload)
            .map_err(|e| e.message)
            .map_err(Error::Decode)?;
        r.count
            .ok_or_else(|| Error::Decode("count reply has no count".into()))
    }

    pub fn get_many(
        &self,
        ids: &[String],
        fields: Option<&[String]>,
    ) -> Result<Vec<GetAnswer>, Error> {
        let reads_under = |meta: &BucketMeta| -> Vec<keyed::RingRead> {
            ids.iter()
                .map(|id| {
                    let (class, form) = match fields {
                        Some(fs) => (
                            keyed::CLASS_GET_FIELDS,
                            keyed::ReadForm::GetFields(fs.to_vec()),
                        ),
                        None => (keyed::CLASS_GET, keyed::ReadForm::Get),
                    };
                    keyed::RingRead {
                        class,
                        bucket_id: meta.info.bucket_id,
                        decl_version: meta.info.decl_version,
                        schema_version_seen: meta.info.schema_version_seen,
                        enc_id: keyed::encode_string_id(id),
                        field_id: 0,
                        form,
                        options: keyed::ReadOptions::default(),
                    }
                })
                .collect()
        };
        let deadline = self.client.deadline();
        let meta = self.client.meta_for(&self.database, &self.name, deadline)?;
        let answers = self.client.get_many_reads(&reads_under(&meta), deadline)?;
        let old = answers.iter().any(|a| {
            a.error
                .as_ref()
                .is_some_and(answered_for_an_old_declaration)
        });
        if !old {
            return Ok(answers);
        }
        // Reads write nothing, so they go out once more under the declaration in
        // force, unless it is the one they were just refused under.
        let fresh = self
            .client
            .refresh_meta(&self.database, &self.name, deadline)?;
        if same_declaration(&meta.info, &fresh.info) {
            return Ok(answers);
        }
        self.client.get_many_reads(&reads_under(&fresh), deadline)
    }

    // Store verbs delegated to Bucket methods (document id, field, args).
    pub fn push(&self, id: &str, field: &str, element: &Document) -> Result<WriteResult, Error> {
        self.store_verb(id, field, keyed::VERB_PUSH, element_arg(element)?)
    }
    pub fn pop(&self, id: &str, field: &str) -> Result<Document, Error> {
        let err_msg = format!(
            "the store {field} of {id} in {}.{} is empty",
            self.database, self.name
        );
        let (sent, request_id) = self.under_one_id();
        let r = sent.store_verb(id, field, keyed::VERB_POP, Vec::new())?;
        if r.elements.is_empty() {
            return Err(Error::NotFound {
                expired: false,
                message: err_msg,
            });
        }
        self.taken(request_id, &r.elements[..1])?
            .pop()
            .ok_or_else(|| Error::Decode("pop reply has no element".into()))
    }
    pub fn pop_n(&self, id: &str, field: &str, n: usize) -> Result<Vec<Document>, Error> {
        let arg = pop_arg(n)?;
        let (sent, request_id) = self.under_one_id();
        let r = sent.store_verb(id, field, keyed::VERB_POP, arg)?;
        self.taken(request_id, &r.elements)
    }
    pub fn put(
        &self,
        id: &str,
        field: &str,
        key: &str,
        element: &Document,
    ) -> Result<WriteResult, Error> {
        self.store_verb(id, field, keyed::VERB_PUT, put_arg(key, element)?)
    }
    pub fn take(&self, id: &str, field: &str, key: &str) -> Result<Document, Error> {
        let arg = take_arg(key)?;
        let (sent, request_id) = self.under_one_id();
        let r = sent.store_verb(id, field, keyed::VERB_TAKE, arg)?;
        if r.elements.is_empty() {
            return Err(Error::NotFound {
                expired: false,
                message: format!("key {key:?} is not in {field} of {id}"),
            });
        }
        self.taken(request_id, &r.elements[..1])?
            .pop()
            .ok_or_else(|| Error::Decode("take reply has no element".into()))
    }
    pub fn inc(
        &self,
        id: &str,
        field: &str,
        key: &str,
        increments: &Document,
    ) -> Result<WriteResult, Error> {
        self.inc_with(id, field, key, increments, false)
    }
    pub fn inc_after(
        &self,
        id: &str,
        field: &str,
        key: &str,
        increments: &Document,
    ) -> Result<(Document, WriteResult), Error> {
        let (sent, request_id) = self.under_one_id();
        let r = sent.inc_with(id, field, key, increments, true)?;
        let missing = || {
            let unanswered = Error::Decode("inc return-after reply has no element".into());
            self.client
                .unusable_answer(request_id, Kind::OnceWrite, unanswered)
        };
        let after = r.elements.first().ok_or_else(missing)?;
        let doc = self
            .taken(request_id, std::slice::from_ref(after))?
            .pop()
            .ok_or_else(missing)?;
        Ok((doc, r))
    }
    fn inc_with(
        &self,
        id: &str,
        field: &str,
        key: &str,
        increments: &Document,
        return_after: bool,
    ) -> Result<WriteResult, Error> {
        let mut entries = vec![
            RawEntry::string("k", key),
            RawEntry::binary(
                "v",
                0,
                &bson::encode_document(increments).map_err(|e| Error::Decode(e.to_string()))?,
            ),
        ];
        if return_after {
            entries.push(RawEntry::bool("r", true));
        }
        let arg = RawDoc { entries }.encode();
        self.store_verb(id, field, keyed::VERB_INC, arg)
    }
    pub fn push_heap(
        &self,
        id: &str,
        field: &str,
        entry_id: &str,
        priority: i64,
        element: &Document,
    ) -> Result<WriteResult, Error> {
        let arg = heap_push_arg(entry_id, priority, element)?;
        self.store_verb(id, field, keyed::VERB_PUSH, arg)
    }
    pub fn peek(&self, id: &str, field: &str, count: u16) -> Result<ElementPage, Error> {
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            if field_info.ty == "blobStore" {
                return Err(Unbuilt::Invalid(format!(
                    "a blobStore field {field_name:?} answers only count"
                )));
            }
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_PEEK,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: field_info.id,
                    form: keyed::ReadForm::Peek { limit: count },
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        element_page(&r)
    }
    pub fn store_list(
        &self,
        id: &str,
        field: &str,
        limit: u16,
        after: &[u8],
    ) -> Result<ElementPage, Error> {
        let limit = if limit == 0 { 100 } else { limit };
        let after = after.to_vec();
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_STORE_LIST,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: field_info.id,
                    form: keyed::ReadForm::StoreList {
                        limit,
                        after: after.clone(),
                    },
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        element_page(&r)
    }
    pub fn store_count(&self, id: &str, field: &str) -> Result<i64, Error> {
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_STORE_COUNT,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: field_info.id,
                    form: keyed::ReadForm::StoreCount,
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        r.count
            .ok_or_else(|| Error::Decode("store count reply has no count".into()))
    }
    pub fn store_get(&self, id: &str, field: &str, key: &str) -> Result<Document, Error> {
        let key_owned = key.to_string();
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            if matches!(
                field_info.ty.as_str(),
                "fifoStore" | "lifoStore" | "blobStore"
            ) {
                return Err(Unbuilt::Invalid(format!(
                    "store_get is not answered by a {} field",
                    field_info.ty
                )));
            }
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_STORE_GET,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: field_info.id,
                    form: keyed::ReadForm::StoreGet {
                        key: key_owned.clone(),
                    },
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        if r.found != Some(true) || r.elements.is_empty() {
            return Err(Error::NotFound {
                expired: false,
                message: format!("key {key:?} is not in {field} of {id}"),
            });
        }
        bson::decode_document(&r.elements[0]).map_err(|e| Error::Decode(e.to_string()))
    }
    pub fn claim(&self, id: &str, field: &str, count: u16) -> Result<Lease, Error> {
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: None,
                op: Some(keyed::Op {
                    class: keyed::OP_CLAIM,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    fields: vec![keyed::FieldOp {
                        field_id: field_info.id,
                        op_code: 0,
                        verb: 0,
                        value: Vec::new(),
                    }],
                    count,
                    ..keyed::Op::default()
                }),
            })
        };
        let (sent, request_id) = self.under_one_id();
        let r = self
            .client
            .keyed(&self.database, &self.name, id, sent.request_id, build)?;
        let lease = r
            .lease
            .as_ref()
            .and_then(|b| b.as_slice().try_into().ok())
            .unwrap_or([0u8; 16]);
        let elements = self.taken(request_id, &r.elements)?;
        Ok(Lease { lease, elements })
    }
    pub fn ack(&self, id: &str, field: &str, lease: [u8; 16]) -> Result<LeaseChange, Error> {
        self.lease_op(id, field, lease, 0, keyed::OP_ACK, keyed::OP_ACK)
    }
    pub fn release(&self, id: &str, field: &str, lease: [u8; 16]) -> Result<LeaseChange, Error> {
        self.lease_op(id, field, lease, 0, keyed::OP_RELEASE, keyed::OP_RELEASE)
    }
    pub fn extend(
        &self,
        id: &str,
        field: &str,
        lease: [u8; 16],
        lease_ms: i64,
    ) -> Result<LeaseChange, Error> {
        self.lease_op(
            id,
            field,
            lease,
            lease_ms,
            keyed::OP_EXTEND,
            keyed::OP_EXTEND,
        )
    }
    fn lease_op(
        &self,
        id: &str,
        field: &str,
        lease: [u8; 16],
        until: i64,
        class: u8,
        _expect: u8,
    ) -> Result<LeaseChange, Error> {
        if lease == [0u8; 16] {
            return Err(Error::Protocol("a lease id is all zeros".into()));
        }
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: None,
                op: Some(keyed::Op {
                    class,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    fields: vec![keyed::FieldOp {
                        field_id: field_info.id,
                        op_code: 0,
                        verb: 0,
                        value: Vec::new(),
                    }],
                    lease_id: lease,
                    now: 0,
                    until,
                    ..keyed::Op::default()
                }),
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        Ok(LeaseChange {
            live: r.found == Some(true),
            result: write_result(&r),
        })
    }
    pub fn lease_get(&self, id: &str, field: &str, lease: [u8; 16]) -> Result<Lease, Error> {
        if lease == [0u8; 16] {
            return Err(Error::Protocol(
                "a lease_get of an all-zero lease id is refused".into(),
            ));
        }
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: Some(keyed::RingRead {
                    class: keyed::CLASS_LEASE_GET,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    field_id: field_info.id,
                    form: keyed::ReadForm::LeaseGet { lease },
                    options: keyed::ReadOptions::default(),
                }),
                op: None,
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        let elements = if r.found == Some(true) {
            decode_elements(&r.elements)?
        } else {
            Vec::new()
        };
        let returned = r
            .lease
            .as_ref()
            .and_then(|b| b.as_slice().try_into().ok())
            .unwrap_or(lease);
        Ok(Lease {
            lease: returned,
            elements,
        })
    }
    /// This handle with the request ID of its next call settled, and that ID: the
    /// caller's own when one was given, a new one otherwise. A call that must name
    /// its request ID in an error after the server answered starts here.
    fn under_one_id(&self) -> (Bucket<'a>, [u8; 16]) {
        let request_id = self.request_id.unwrap_or_else(frame::new_request_id);
        (self.with_request_id(request_id), request_id)
    }

    /// Decode the elements a write took out of a store or changed in it. The server
    /// answered, so the write is applied and the elements are no longer where they
    /// were. Bytes that cannot be read are therefore not a read that failed and can
    /// be tried again: the error is the one for a write the driver cannot account
    /// for, under the request ID it went out with.
    fn taken(&self, request_id: [u8; 16], elements: &[Vec<u8>]) -> Result<Vec<Document>, Error> {
        decode_elements(elements).map_err(|unreadable| {
            let cause = Error::Decode(format!(
                "the server answered this write, but an element of the answer could not be decoded ({unreadable}); read the store back before sending it again"
            ));
            self.client
                .unusable_answer(request_id, Kind::OnceWrite, cause)
        })
    }

    fn store_verb(
        &self,
        id: &str,
        field: &str,
        verb: u8,
        arg: Vec<u8>,
    ) -> Result<WriteResult, Error> {
        let field_name = field.to_string();
        let build = move |meta: &BucketMeta, enc_id: &[u8]| {
            let field_info = require_field(meta, &field_name)?;
            Ok(keyed::RingKeyedRequest {
                prologue: keyed::Prologue::default(),
                read: None,
                op: Some(keyed::Op {
                    class: keyed::OP_STORE_VERB,
                    bucket_id: meta.info.bucket_id,
                    decl_version: meta.info.decl_version,
                    schema_version_seen: meta.info.schema_version_seen,
                    enc_id: enc_id.to_vec(),
                    fields: vec![keyed::FieldOp {
                        field_id: field_info.id,
                        op_code: 0,
                        verb,
                        value: arg.clone(),
                    }],
                    ..keyed::Op::default()
                }),
            })
        };
        let r = self
            .client
            .keyed(&self.database, &self.name, id, self.request_id, build)?;
        Ok(write_result(&r))
    }

    pub fn batch<'b>(&'b self, batch: &'b mut Batch<'a>) -> BucketBatch<'b, 'a>
    where
        'a: 'b,
    {
        BucketBatch {
            bucket: self,
            batch,
        }
    }
}

impl<'a> Entity<'a> {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn bucket(&self) -> &Bucket<'a> {
        self.bucket
    }
    pub fn store(&self, field: &str) -> Store<'_> {
        Store {
            bucket: self.bucket,
            id: self.id.clone(),
            field: field.to_string(),
        }
    }
    pub fn insert(&self, doc: &Document) -> Result<WriteResult, Error> {
        self.bucket.insert(&self.id, doc)
    }
    pub fn upsert(&self, doc: &Document) -> Result<WriteResult, Error> {
        self.bucket.upsert(&self.id, doc)
    }
    pub fn update(&self, update: &Update) -> Result<WriteResult, Error> {
        self.bucket.update(&self.id, update)
    }
    pub fn delete(&self) -> Result<WriteResult, Error> {
        self.bucket.delete(&self.id)
    }
    pub fn get(&self) -> Result<Document, Error> {
        self.bucket.get(&self.id)
    }
    pub fn get_fields(&self, fields: &[String]) -> Result<Document, Error> {
        self.bucket.get_fields(&self.id, fields)
    }
}

pub struct Store<'a> {
    bucket: &'a Bucket<'a>,
    id: String,
    field: String,
}

impl<'a> Store<'a> {
    pub fn push(&self, element: &Document) -> Result<WriteResult, Error> {
        self.bucket.push(&self.id, &self.field, element)
    }
    pub fn pop(&self) -> Result<Document, Error> {
        self.bucket.pop(&self.id, &self.field)
    }
    pub fn pop_n(&self, n: usize) -> Result<Vec<Document>, Error> {
        self.bucket.pop_n(&self.id, &self.field, n)
    }
    pub fn put(&self, key: &str, element: &Document) -> Result<WriteResult, Error> {
        self.bucket.put(&self.id, &self.field, key, element)
    }
    pub fn take(&self, key: &str) -> Result<Document, Error> {
        self.bucket.take(&self.id, &self.field, key)
    }
    pub fn store_get(&self, key: &str) -> Result<Document, Error> {
        self.bucket.store_get(&self.id, &self.field, key)
    }
    pub fn inc(&self, key: &str, increments: &Document) -> Result<WriteResult, Error> {
        self.bucket.inc(&self.id, &self.field, key, increments)
    }
    pub fn inc_after(
        &self,
        key: &str,
        increments: &Document,
    ) -> Result<(Document, WriteResult), Error> {
        self.bucket
            .inc_after(&self.id, &self.field, key, increments)
    }
    pub fn push_heap(
        &self,
        entry_id: &str,
        priority: i64,
        element: &Document,
    ) -> Result<WriteResult, Error> {
        self.bucket
            .push_heap(&self.id, &self.field, entry_id, priority, element)
    }
    pub fn peek(&self, count: u16) -> Result<ElementPage, Error> {
        self.bucket.peek(&self.id, &self.field, count)
    }
    pub fn list(&self, limit: u16, after: &[u8]) -> Result<ElementPage, Error> {
        self.bucket.store_list(&self.id, &self.field, limit, after)
    }
    pub fn count(&self) -> Result<i64, Error> {
        self.bucket.store_count(&self.id, &self.field)
    }
    pub fn claim(&self, count: u16) -> Result<Lease, Error> {
        self.bucket.claim(&self.id, &self.field, count)
    }
    pub fn ack(&self, lease: [u8; 16]) -> Result<LeaseChange, Error> {
        self.bucket.ack(&self.id, &self.field, lease)
    }
    pub fn release(&self, lease: [u8; 16]) -> Result<LeaseChange, Error> {
        self.bucket.release(&self.id, &self.field, lease)
    }
    pub fn extend(&self, lease: [u8; 16], lease_ms: i64) -> Result<LeaseChange, Error> {
        self.bucket.extend(&self.id, &self.field, lease, lease_ms)
    }
    pub fn lease_get(&self, lease: [u8; 16]) -> Result<Lease, Error> {
        self.bucket.lease_get(&self.id, &self.field, lease)
    }
}

// ---------------------------------------------------------------------------
// Updates, batches, get-many
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Update {
    pub set: Vec<(String, Value)>,
    pub unset: Vec<String>,
    pub inc: Vec<(String, Value)>,
    pub mul: Vec<(String, Value)>,
    pub min: Vec<(String, Value)>,
    pub max: Vec<(String, Value)>,
    pub push: Vec<(String, Value)>,
    pub add_to_set: Vec<(String, Value)>,
    pub rename: Vec<(String, String)>,
}

impl Update {
    pub fn set(mut self, field: &str, value: impl Into<Value>) -> Self {
        self.set.push((field.into(), value.into()));
        self
    }
    pub fn unset(mut self, field: &str) -> Self {
        self.unset.push(field.into());
        self
    }
    pub fn inc(mut self, field: &str, value: impl Into<Value>) -> Self {
        self.inc.push((field.into(), value.into()));
        self
    }
}

pub struct Batch<'a> {
    client: &'a Client,
    ops: Vec<keyed::Op>,
    /// The (database, bucket) of each operation, in the order of `ops`.
    buckets: Vec<(String, String)>,
}

impl<'a> Batch<'a> {
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub fn send(&self) -> Result<Vec<BatchAnswer>, Error> {
        self.send_with(None)
    }
    pub fn send_with(&self, request_id: Option<[u8; 16]>) -> Result<Vec<BatchAnswer>, Error> {
        if self.ops.is_empty() {
            return Ok(Vec::new());
        }
        if self.ops.len() > MAX_BATCH_OPS {
            return Err(Error::Protocol(format!(
                "a batch carries at most {MAX_BATCH_OPS} operations; split it into batches of {MAX_BATCH_OPS} or fewer"
            )));
        }
        let req = batch::RingBatchRequest {
            prologue: keyed::Prologue::default(),
            ops: self.ops.clone(),
        };
        let payload = batch::encode_ring_batch(&req).map_err(Error::Protocol)?;
        let sent = self.ops.len();
        let request_id = request_id.unwrap_or_else(frame::new_request_id);
        let deadline = self.client.deadline();
        let mut backoff = Duration::from_millis(50);
        // The answers of the last send the server answered, kept while the frame is
        // sent again: what they say was applied stays applied whatever comes next.
        let mut answered: Option<Vec<reply::RingAnswer>> = None;
        loop {
            let sent_again = self.client.call_by(
                deadline,
                op::RING_BATCH,
                &payload,
                Some(request_id),
                Kind::DedupedWrite,
                |frame| {
                    let r = ring_reply("RING_BATCH", &frame)?;
                    if r.answers.len() != sent {
                        return Err(Error::Decode(format!(
                            "the server sent {} answer{} for a batch of {sent} operations",
                            r.answers.len(),
                            if r.answers.len() == 1 { "" } else { "s" }
                        )));
                    }
                    Ok(r.answers)
                },
            );
            let answers = match (sent_again, answered.take()) {
                (Ok(answers), _) => answers,
                (Err(failure), None) => return Err(failure),
                (Err(failure), Some(earlier)) => {
                    return Ok(self.finish(after_a_failed_resend(earlier, &failure, request_id)))
                }
            };
            // The frame is resent whole, under its ID, only when every UNAVAILABLE
            // answer in it says the operation was not applied.
            let mut unavailable = answers.iter().filter_map(|a| match a {
                reply::RingAnswer::Error(e) if e.code == UNAVAILABLE => Some(e),
                _ => None,
            });
            let resend = unavailable.clone().next().is_some()
                && unavailable.all(|e| e.write_outcome.as_deref() == Some("not_applied"));
            if resend && exchange::pause(&mut backoff, deadline) {
                answered = Some(answers);
                continue;
            }
            return Ok(self.finish(answers));
        }
    }

    fn finish(&self, answers: Vec<reply::RingAnswer>) -> Vec<BatchAnswer> {
        // The operations were built when they were queued. One refused for an old
        // declaration is not rebuilt here; the declaration is dropped so that the
        // next batch or call reads the one in force.
        for (answer, bucket) in answers.iter().zip(&self.buckets) {
            if matches!(answer, reply::RingAnswer::Error(e) if answered_for_an_old_declaration(e)) {
                self.client.forget_bucket(&bucket.0, &bucket.1);
            }
        }
        answers
            .into_iter()
            .map(|a| match a {
                reply::RingAnswer::Reply(rr) => BatchAnswer {
                    result: Some(write_result(&rr)),
                    error: None,
                },
                reply::RingAnswer::Error(e) => BatchAnswer {
                    result: None,
                    error: Some(e),
                },
            })
            .collect()
    }
}

/// The answers of a batch whose frame was answered, sent again and then failed.
/// The frame went out whole both times, so an operation the first answer called
/// not applied was carried by the send that failed. When that send may have reached
/// the server, the operation's outcome is unknown; when it did not, the first
/// answer still holds. Operations the first answer settled keep that answer.
fn after_a_failed_resend(
    mut earlier: Vec<reply::RingAnswer>,
    failure: &Error,
    request_id: [u8; 16],
) -> Vec<reply::RingAnswer> {
    if !failure.is_unknown_outcome() {
        return earlier;
    }
    let cause = failure.cause().unwrap_or(failure);
    let note = format!(
        "the batch was sent again under request ID {} and that send was not answered ({cause}), so this operation may or may not be applied. Send the batch again under the same ID (Batch::send_with) and it is applied at most once, or read the state back",
        frame::hex_id(&request_id)
    );
    for answer in &mut earlier {
        if let reply::RingAnswer::Error(e) = answer {
            if e.code == UNAVAILABLE {
                e.write_outcome = Some("unknown".into());
                e.message = format!("{}; {note}", e.message);
                e.display = format!("{}; {note}", e.display);
            }
        }
    }
    earlier
}

#[derive(Debug, Clone)]
pub struct BatchAnswer {
    pub result: Option<WriteResult>,
    pub error: Option<error::RingError>,
}

pub struct BucketBatch<'b, 'a> {
    bucket: &'b Bucket<'a>,
    batch: &'b mut Batch<'a>,
}

fn make_op(
    meta: &BucketMeta,
    id: &str,
    class: u8,
    doc: Option<&Document>,
) -> Result<keyed::Op, Unbuilt> {
    let fields = match doc {
        Some(d) => build_scalar_fields(meta, d)?,
        None => Vec::new(),
    };
    let id_value = if class == keyed::OP_INSERT || class == keyed::OP_UPSERT {
        value_bytes(&Value::String(id.to_string()))?
    } else {
        Vec::new()
    };
    Ok(keyed::Op {
        class,
        bucket_id: meta.info.bucket_id,
        decl_version: meta.info.decl_version,
        schema_version_seen: meta.info.schema_version_seen,
        enc_id: keyed::encode_string_id(id),
        id_value,
        fields,
        ..keyed::Op::default()
    })
}

impl<'b, 'a> BucketBatch<'b, 'a> {
    pub fn insert(&mut self, id: &str, doc: &Document) -> Result<(), Error> {
        self.queue(id, keyed::OP_INSERT, Some(doc))
    }
    pub fn upsert(&mut self, id: &str, doc: &Document) -> Result<(), Error> {
        self.queue(id, keyed::OP_UPSERT, Some(doc))
    }
    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        self.queue(id, keyed::OP_DELETE, None)
    }
    /// Build one operation from the bucket's declaration, read again once when the
    /// operation names a field the cached one does not have.
    fn queue(&mut self, id: &str, class: u8, doc: Option<&Document>) -> Result<(), Error> {
        let client = self.batch.client;
        let (database, name) = (&self.bucket.database, &self.bucket.name);
        let deadline = client.deadline();
        let described = || client.refresh_meta(database, name, deadline);
        let built = match client.cached_meta(database, name) {
            None => make_op(&described()?, id, class, doc),
            Some(meta) => match make_op(&meta, id, class, doc) {
                Err(Unbuilt::Undeclared(_)) => make_op(&described()?, id, class, doc),
                built => built,
            },
        };
        self.push_op(built?)
    }
    fn push_op(&mut self, op: keyed::Op) -> Result<(), Error> {
        if self.batch.ops.len() >= MAX_BATCH_OPS {
            return Err(Error::Protocol(format!(
                "a batch carries at most {MAX_BATCH_OPS} operations; split it into batches of {MAX_BATCH_OPS} or fewer"
            )));
        }
        self.batch.ops.push(op);
        self.batch
            .buckets
            .push((self.bucket.database.clone(), self.bucket.name.clone()));
        Ok(())
    }
}

impl Client {
    fn get_many_reads(
        &self,
        reads: &[keyed::RingRead],
        deadline: Instant,
    ) -> Result<Vec<GetAnswer>, Error> {
        if reads.is_empty() {
            return Ok(Vec::new());
        }
        if reads.len() > 255 {
            return Err(Error::Protocol(
                "at most 255 keys go in one get-many frame".into(),
            ));
        }
        let req = batch::RingGetManyRequest {
            prologue: keyed::Prologue::default(),
            reads: reads.to_vec(),
        };
        let payload = batch::encode_ring_get_many(&req).map_err(Error::Protocol)?;
        let read = |frame: Frame| {
            let r = ring_reply("RING_GET_MANY", &frame)?;
            if r.answers.len() != reads.len() {
                return Err(Error::Decode(format!(
                    "the server sent {} answers for {} keys",
                    r.answers.len(),
                    reads.len()
                )));
            }
            Ok(r)
        };
        let r = self.call_by(
            deadline,
            op::RING_GET_MANY,
            &payload,
            None,
            Kind::Read,
            read,
        )?;
        let mut out = Vec::new();
        for a in r.answers {
            match a {
                reply::RingAnswer::Reply(rr) => {
                    let doc = if rr.found == Some(true) {
                        match rr.elements.first() {
                            Some(b) => Some(
                                bson::decode_document(b)
                                    .map_err(|e| Error::Decode(e.to_string()))?,
                            ),
                            None => None,
                        }
                    } else {
                        None
                    };
                    out.push(GetAnswer {
                        found: rr.found == Some(true),
                        document: doc,
                        error: None,
                    });
                }
                reply::RingAnswer::Error(e) => out.push(GetAnswer {
                    found: false,
                    document: None,
                    error: Some(e),
                }),
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Helpers: BSON values and argument documents
// ---------------------------------------------------------------------------

pub fn value_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut d = Document::new();
    d.push("v".into(), value.clone());
    let encoded = bson::encode_document(&d).map_err(|e| e.to_string())?;
    // 4 length + 1 type + 1 key 'v' + 1 NUL + value + 1 terminator
    if encoded.len() < 8 {
        return Err("encoded value is too short".into());
    }
    let mut out = vec![encoded[4]];
    out.extend_from_slice(&encoded[7..encoded.len() - 1]);
    Ok(out)
}

fn build_scalar_fields(meta: &BucketMeta, doc: &Document) -> Result<Vec<keyed::FieldOp>, Unbuilt> {
    let mut fields = Vec::new();
    for (name, value) in &doc.entries {
        if name == "_id_" {
            continue;
        }
        let info = require_field(meta, name)?;
        if is_store_type(&info.ty) {
            return Err(Unbuilt::Invalid(format!(
                "field {name:?} is a {}; write it through its store methods",
                info.ty
            )));
        }
        fields.push(keyed::FieldOp {
            field_id: info.id,
            op_code: 0,
            verb: 0,
            value: value_bytes(value)?,
        });
    }
    Ok(fields)
}

fn is_store_type(ty: &str) -> bool {
    matches!(
        ty,
        "fifoStore" | "lifoStore" | "hashStore" | "btreeStore" | "heapStore" | "blobStore"
    )
}

fn build_write_op<F>(
    meta: &BucketMeta,
    enc_id: &[u8],
    doc: &Document,
    make: F,
) -> Result<keyed::RingKeyedRequest, Unbuilt>
where
    F: FnOnce(&BucketMeta, &[u8], Vec<keyed::FieldOp>, Vec<u8>) -> keyed::Op,
{
    let fields = build_scalar_fields(meta, doc)?;
    let id = String::from_utf8_lossy(&decode_string_component(enc_id)?).to_string();
    let id_value = value_bytes(&Value::String(id))?;
    Ok(keyed::RingKeyedRequest {
        prologue: keyed::Prologue::default(),
        read: None,
        op: Some(make(meta, enc_id, fields, id_value)),
    })
}

fn decode_string_component(enc_id: &[u8]) -> Result<Vec<u8>, String> {
    if enc_id.first() != Some(&0x50) {
        return Err("only string document ids are supported".into());
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < enc_id.len() {
        if enc_id[i] == 0 {
            if i + 1 < enc_id.len() && enc_id[i + 1] == 0xFF {
                out.push(0);
                i += 2;
                continue;
            }
            break;
        }
        out.push(enc_id[i]);
        i += 1;
    }
    Ok(out)
}

fn build_update_fields(meta: &BucketMeta, update: &Update) -> Result<Vec<keyed::FieldOp>, Unbuilt> {
    let mut fields = Vec::new();
    let mut add = |name: &str, op_code: u8, value: Vec<u8>| -> Result<(), Unbuilt> {
        let info = require_field(meta, name)?;
        fields.push(keyed::FieldOp {
            field_id: info.id,
            op_code,
            verb: 0,
            value,
        });
        Ok(())
    };
    for (name, v) in &update.set {
        add(name, 1, value_bytes(v)?)?;
    }
    for name in &update.unset {
        add(name, 2, Vec::new())?;
    }
    for (name, v) in &update.inc {
        add(name, 3, value_bytes(v)?)?;
    }
    for (name, v) in &update.mul {
        add(name, 4, value_bytes(v)?)?;
    }
    for (name, v) in &update.push {
        add(name, 5, value_bytes(v)?)?;
    }
    for (name, v) in &update.add_to_set {
        add(name, 6, value_bytes(v)?)?;
    }
    for (name, v) in &update.min {
        add(name, 7, value_bytes(v)?)?;
    }
    for (name, v) in &update.max {
        add(name, 8, value_bytes(v)?)?;
    }
    for (from, to) in &update.rename {
        let target = require_field(meta, to)?;
        add(from, 9, target.id.to_be_bytes().to_vec())?;
    }
    Ok(fields)
}

/// The field as `meta` declares it. A request is built from the declaration it is
/// sent under, so one sent again after the declaration was read again names the
/// field by the ID it has now.
fn require_field(meta: &BucketMeta, field: &str) -> Result<FieldInfo, Unbuilt> {
    meta.fields.get(field).cloned().ok_or_else(|| {
        Unbuilt::Undeclared(format!(
            "field {field:?} is not declared in the bucket; run describe_bucket to list its fields, or alter_bucket to add it"
        ))
    })
}

fn element_arg(element: &Document) -> Result<Vec<u8>, Error> {
    let bytes = bson::encode_document(element).map_err(|e| Error::Decode(e.to_string()))?;
    Ok(RawDoc {
        entries: vec![RawEntry::binary("v", 0, &bytes)],
    }
    .encode())
}

fn pop_arg(n: usize) -> Result<Vec<u8>, Error> {
    if !(1..=100).contains(&n) {
        return Err(Error::Protocol(format!(
            "pop takes 1 to 100 elements, got {n}"
        )));
    }
    Ok(RawDoc {
        entries: vec![RawEntry::i32("n", n as i32)],
    }
    .encode())
}

fn put_arg(key: &str, element: &Document) -> Result<Vec<u8>, Error> {
    if key.is_empty() || key.len() > 1024 {
        return Err(Error::Protocol("a put key must be 1 to 1024 bytes".into()));
    }
    let bytes = bson::encode_document(element).map_err(|e| Error::Decode(e.to_string()))?;
    Ok(RawDoc {
        entries: vec![RawEntry::string("k", key), RawEntry::binary("v", 0, &bytes)],
    }
    .encode())
}

fn take_arg(key: &str) -> Result<Vec<u8>, Error> {
    if key.is_empty() || key.len() > 1024 {
        return Err(Error::Protocol("a take key must be 1 to 1024 bytes".into()));
    }
    Ok(RawDoc {
        entries: vec![RawEntry::string("k", key)],
    }
    .encode())
}

fn heap_push_arg(entry_id: &str, priority: i64, element: &Document) -> Result<Vec<u8>, Error> {
    if entry_id.is_empty() || entry_id.len() > 1024 {
        return Err(Error::Protocol(
            "a heap entry id must be 1 to 1024 bytes".into(),
        ));
    }
    let bytes = bson::encode_document(element).map_err(|e| Error::Decode(e.to_string()))?;
    Ok(RawDoc {
        entries: vec![
            RawEntry::i64("p", priority),
            RawEntry::string("e", entry_id),
            RawEntry::binary("v", 0, &bytes),
        ],
    }
    .encode())
}

fn decode_elements(elements: &[Vec<u8>]) -> Result<Vec<Document>, Error> {
    elements
        .iter()
        .map(|b| bson::decode_document(b).map_err(|e| Error::Decode(e.to_string())))
        .collect()
}

fn element_page(r: &reply::RingReply) -> Result<ElementPage, Error> {
    Ok(ElementPage {
        elements: decode_elements(&r.elements)?,
        keys: r.keys.clone(),
        priorities: r.priorities.clone(),
        more: r.more,
        cursor: r.cursor.clone(),
    })
}

fn write_result(r: &reply::RingReply) -> WriteResult {
    WriteResult {
        outcome: r.write_outcome.clone().unwrap_or_default(),
        copies: r.copies_confirmed.unwrap_or(0),
        position: r.position.clone(),
        deduped: r.deduped,
        not_applied: r.write_outcome.as_deref() == Some("not_applied"),
        reason: r.reason.clone(),
        guard_field: r.guard_field.clone(),
        document: r.document.clone(),
        id: r.id.as_ref().map(value_from_raw_entry),
        elements: r.elements.clone(),
    }
}

/// The encoded BSON value bytes (type byte + payload) of the reply `id`.
fn value_from_raw_entry(e: &RawEntry) -> Vec<u8> {
    let mut out = vec![e.kind];
    out.extend_from_slice(&e.value);
    out
}

fn fields_entries(
    fields: &[FieldDecl],
) -> Result<(RawEntry, Option<RawEntry>, Option<RawEntry>), Error> {
    let mut field_items = Vec::new();
    let mut agg_items = Vec::new();
    let mut expire_paths: Vec<(String, String)> = Vec::new();
    for f in fields {
        let mut e = vec![
            RawEntry::string("name", &f.name),
            RawEntry::string("type", &f.ty),
        ];
        if let Some(of) = &f.of {
            e.push(RawEntry::string("of", of));
        }
        field_items.push(RawEntry::document("item", &RawDoc { entries: e }.encode()));
        if let Some(path) = &f.expire_path {
            expire_paths.push((f.name.clone(), path.clone()));
        }
        for agg in &f.aggregates {
            let mut ae = vec![
                RawEntry::string("store", &agg.store),
                RawEntry::string("kind", &agg.kind),
            ];
            if let Some(fld) = &agg.field {
                ae.push(RawEntry::string("field", fld));
            }
            if let Some(by) = &agg.by {
                ae.push(RawEntry::string("by", by));
            }
            agg_items.push(RawEntry::document("item", &RawDoc { entries: ae }.encode()));
        }
    }
    let fields_entry = RawEntry::array("fields", field_items);
    let aggregates_entry = if agg_items.is_empty() {
        None
    } else {
        Some(RawEntry::array("aggregates", agg_items))
    };
    let expire_entry = if expire_paths.is_empty() {
        None
    } else {
        expire_paths.sort();
        let items = expire_paths
            .into_iter()
            .map(|(field, path)| {
                let d = RawDoc {
                    entries: vec![
                        RawEntry::string("field", &field),
                        RawEntry::string("path", &path),
                    ],
                };
                RawEntry::document("item", &d.encode())
            })
            .collect();
        Some(RawEntry::array("expire_paths", items))
    };
    Ok((fields_entry, aggregates_entry, expire_entry))
}

fn credential_entry(cred: &auth::Credential) -> RawEntry {
    let entries = vec![
        RawEntry::string("algo", &cred.algo),
        RawEntry::binary("salt", 0, &cred.salt),
        RawEntry::binary("stored_key", 0, &cred.stored_key),
        RawEntry::binary("server_key", 0, &cred.server_key),
        RawEntry::i64("memory", cred.memory),
        RawEntry::i64("iterations", cred.iterations),
        RawEntry::i32("parallelism", cred.parallelism),
    ];
    RawEntry::document("credential", &RawDoc { entries }.encode())
}

fn grants_entry(key: &str, grants: &[Grant]) -> RawEntry {
    let items = grants
        .iter()
        .map(|g| {
            let d = RawDoc {
                entries: vec![
                    RawEntry::string("role", &g.role),
                    RawEntry::string("db", &g.db),
                ],
            };
            RawEntry::document("item", &d.encode())
        })
        .collect();
    RawEntry::array(key, items)
}

fn reply_bool(doc: &RawDoc, key: &str) -> Result<bool, Error> {
    match doc.get(key) {
        None => Ok(false),
        Some(e) => e.as_bool().map_err(Error::Decode),
    }
}

fn reply_cursor(doc: &RawDoc) -> Result<Option<Vec<u8>>, Error> {
    match doc.get("cursor") {
        None => Ok(None),
        Some(e) => {
            let (_, b) = e.as_binary().map_err(Error::Decode)?;
            Ok(Some(b.to_vec()))
        }
    }
}

fn parse_bucket_id(hex_text: &str) -> Result<u64, Error> {
    u64::from_str_radix(hex_text, 16)
        .map_err(|e| Error::Decode(format!("bucket_id {hex_text:?}: {e}")))
}

fn parse_bucket_info(r: &RawDoc) -> Result<BucketInfo, Error> {
    let bucket_id = parse_bucket_id(
        r.get("bucket_id")
            .ok_or_else(|| Error::Decode("reply lacks bucket_id".into()))?
            .as_str()
            .map_err(Error::Decode)?,
    )?;
    let state = member(r, "state")?
        .as_str()
        .map_err(Error::Decode)?
        .to_string();
    let decl_version = member(r, "decl_version")?.as_i64().map_err(Error::Decode)?;
    let schema_version_seen = member(r, "schema_version_seen")?
        .as_i64()
        .map_err(Error::Decode)?;
    let mut fields = Vec::new();
    for item in r
        .get("fields")
        .ok_or_else(|| Error::Decode("reply lacks fields".into()))?
        .as_array_canonical()
        .map_err(Error::Decode)?
    {
        let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
            .map_err(|e| Error::Decode(e.to_string()))?;
        fields.push(FieldInfo {
            id: member(&d, "id")?.as_i32().map_err(Error::Decode)? as u16,
            name: member(&d, "name")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            ty: member(&d, "type")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            of: d
                .get("of")
                .and_then(|e| e.as_str().ok())
                .map(|s| s.to_string()),
        });
    }
    let mut aggregates = Vec::new();
    if let Some(e) = r.get("aggregates") {
        for item in e.as_array_canonical().map_err(Error::Decode)? {
            let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
                .map_err(|e| Error::Decode(e.to_string()))?;
            aggregates.push(AggregateInfo {
                store: member(&d, "store")?
                    .as_str()
                    .map_err(Error::Decode)?
                    .to_string(),
                id: member(&d, "id")?.as_i32().map_err(Error::Decode)?,
                kind: member(&d, "kind")?
                    .as_str()
                    .map_err(Error::Decode)?
                    .to_string(),
                field: d
                    .get("field")
                    .and_then(|e| e.as_str().ok())
                    .map(|s| s.to_string()),
                by: d
                    .get("by")
                    .and_then(|e| e.as_str().ok())
                    .map(|s| s.to_string()),
                state: member(&d, "state")?
                    .as_str()
                    .map_err(Error::Decode)?
                    .to_string(),
            });
        }
    }
    Ok(BucketInfo {
        bucket_id,
        state,
        decl_version,
        schema_version_seen,
        fields,
        aggregates,
    })
}

fn parse_database_info(r: &RawDoc) -> Result<DatabaseInfo, Error> {
    Ok(DatabaseInfo {
        database_id: member(r, "database_id")?.as_i64().map_err(Error::Decode)?,
        rf: member(r, "rf")?.as_i32().map_err(Error::Decode)?,
        storage: member(r, "storage")?
            .as_str()
            .map_err(Error::Decode)?
            .to_string(),
        durability: r
            .get("durability")
            .map(|e| e.as_str().map(|s| s.to_string()))
            .transpose()
            .map_err(Error::Decode)?,
    })
}

fn parse_alter_database_reply(r: &RawDoc) -> Result<DatabaseInfo, Error> {
    Ok(DatabaseInfo {
        database_id: member(r, "database_id")?.as_i64().map_err(Error::Decode)?,
        rf: member(r, "rf")?.as_i32().map_err(Error::Decode)?,
        storage: String::new(),
        durability: r
            .get("durability")
            .map(|e| e.as_str().map(|s| s.to_string()))
            .transpose()
            .map_err(Error::Decode)?,
    })
}

fn parse_listed_buckets(r: &RawDoc) -> Result<Vec<ListedBucket>, Error> {
    let mut buckets = Vec::new();
    for item in r
        .get("buckets")
        .ok_or_else(|| Error::Decode("reply lacks buckets".into()))?
        .as_array_canonical()
        .map_err(Error::Decode)?
    {
        let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
            .map_err(|e| Error::Decode(e.to_string()))?;
        buckets.push(ListedBucket {
            name: member(&d, "name")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            bucket_id: parse_bucket_id(member(&d, "bucket_id")?.as_str().map_err(Error::Decode)?)?,
            state: member(&d, "state")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
        });
    }
    Ok(buckets)
}

fn parse_grants(e: &RawEntry) -> Result<Vec<Grant>, Error> {
    let mut grants = Vec::new();
    for item in e.as_array_canonical().map_err(Error::Decode)? {
        let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
            .map_err(|e| Error::Decode(e.to_string()))?;
        grants.push(Grant {
            role: member(&d, "role")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
            db: member(&d, "db")?
                .as_str()
                .map_err(Error::Decode)?
                .to_string(),
        });
    }
    Ok(grants)
}

fn parse_user_row(item: &RawEntry) -> Result<UserRow, Error> {
    let d = rawdoc::parse(item.as_document_bytes().map_err(Error::Decode)?)
        .map_err(|e| Error::Decode(e.to_string()))?;
    Ok(UserRow {
        name: member(&d, "name")?
            .as_str()
            .map_err(Error::Decode)?
            .to_string(),
        roles: parse_grants(member(&d, "roles")?)?,
        enabled: member(&d, "enabled")?.as_bool().map_err(Error::Decode)?,
        login_generation: member(&d, "login_generation")?
            .as_i64()
            .map_err(Error::Decode)?,
        created_ms: member(&d, "created_ms")?.as_i64().map_err(Error::Decode)?,
        password_changed_ms: member(&d, "password_changed_ms")?
            .as_i64()
            .map_err(Error::Decode)?,
        revision: member(&d, "revision")?.as_i64().map_err(Error::Decode)?,
    })
}

fn parse_user_change(r: &RawDoc) -> Result<UserChange, Error> {
    Ok(UserChange {
        name: member(r, "name")?
            .as_str()
            .map_err(Error::Decode)?
            .to_string(),
        revision: member(r, "revision")?.as_i64().map_err(Error::Decode)?,
        result: member(r, "result")?
            .as_str()
            .map_err(Error::Decode)?
            .to_string(),
    })
}
