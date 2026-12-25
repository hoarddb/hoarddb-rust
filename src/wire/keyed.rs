// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_KEYED request bodies: prologue, class form, reads, writes, read options.

use crate::bson;
use crate::rawdoc::{self, RawDoc, RawEntry};

pub const PROLOGUE_LEN: usize = 20;
pub const HEADER_LEN: usize = 40;
pub const MAX_ENCODED_ID: usize = 1024;
pub const MAX_PEEK: u16 = 100;
pub const MAX_PAGE: u16 = 1000;
pub const MAX_AFTER: usize = 2059;
pub const MAX_FIELDS: usize = 64;
pub const MAX_FIELD_NAME: usize = 255;
pub const MAX_EXPAND: usize = 8;
pub const MAX_OPTIONS_TRAILER: usize = 4096;
pub const MAX_VERB_ARG: usize = 1 << 20;
pub const MAX_VERB_KEY: usize = 1024;
pub const MAX_GUARD_TERMS: usize = 16;
pub const MAX_MANY: usize = 1000;
pub const MAX_NEAREST_VECTOR: usize = 16384;
pub const MAX_NEAREST_NAME: usize = 255;
pub const MAX_AGG_LIMIT: u16 = 10000;

pub const OP_INSERT: u8 = 0x01;
pub const OP_UPDATE: u8 = 0x02;
pub const OP_UPSERT: u8 = 0x03;
pub const OP_DELETE: u8 = 0x04;
pub const OP_STORE_VERB: u8 = 0x05;
pub const OP_CLAIM: u8 = 0x06;
pub const OP_ACK: u8 = 0x07;
pub const OP_RELEASE: u8 = 0x08;
pub const OP_EXTEND: u8 = 0x09;

pub const CLASS_GET: u8 = 0x81;
pub const CLASS_PEEK: u8 = 0x82;
pub const CLASS_STORE_LIST: u8 = 0x83;
pub const CLASS_STORE_COUNT: u8 = 0x84;
pub const CLASS_LEASE_GET: u8 = 0x87;
pub const CLASS_STORE_GET: u8 = 0x88;
pub const CLASS_GET_FIELDS: u8 = 0x89;
pub const CLASS_NEAREST: u8 = 0x8A;
pub const CLASS_AGGREGATE: u8 = 0x8B;

pub const VERB_PUSH: u8 = 1;
pub const VERB_POP: u8 = 2;
pub const VERB_TAKE: u8 = 3;
pub const VERB_PUT: u8 = 4;
pub const VERB_INC: u8 = 5;
pub const VERB_PUSH_MANY: u8 = 6;
pub const VERB_PUT_MANY: u8 = 7;

pub type WResult<T> = Result<T, String>;

pub fn err<T>(m: impl Into<String>) -> WResult<T> {
    Err(m.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Prologue {
    pub epoch: u64,
    pub state_seq: u64,
    pub deadline_ms: u32,
}

impl Prologue {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.state_seq.to_be_bytes());
        out.extend_from_slice(&self.deadline_ms.to_be_bytes());
    }
    pub fn decode(raw: &[u8]) -> WResult<Self> {
        if raw.len() < PROLOGUE_LEN {
            return err(format!(
                "a keyed request starts with a 20-byte client prologue and this one is {} bytes",
                raw.len()
            ));
        }
        Ok(Prologue {
            epoch: u64::from_be_bytes(raw[0..8].try_into().unwrap()),
            state_seq: u64::from_be_bytes(raw[8..16].try_into().unwrap()),
            deadline_ms: u32::from_be_bytes(raw[16..20].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ExpandSpec {
    pub field: Option<String>,
    pub database: Option<String>,
    pub bucket: Option<String>,
    pub fields: Option<Vec<String>>,
    pub where_raw: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ReadOptions {
    pub local: bool,
    pub expand: Vec<ExpandSpec>,
    pub snapshot: Option<[u8; 16]>,
}

impl ReadOptions {
    pub fn is_empty(&self) -> bool {
        !self.local && self.expand.is_empty() && self.snapshot.is_none()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingNearest {
    pub metric: u8,
    pub k: u8,
    pub field: String,
    pub vector: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingAggregate {
    pub kind: u8,
    pub field: String,
    pub by: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ReadForm {
    Get,
    GetFields(Vec<String>),
    Peek {
        limit: u16,
    },
    StoreList {
        limit: u16,
        after: Vec<u8>,
    },
    StoreCount,
    LeaseGet {
        lease: [u8; 16],
    },
    StoreGet {
        key: String,
    },
    Nearest(RingNearest),
    Aggregate {
        aggregate: RingAggregate,
        limit: u16,
        after: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingRead {
    pub class: u8,
    pub bucket_id: u64,
    pub decl_version: i64,
    pub schema_version_seen: i64,
    pub enc_id: Vec<u8>,
    pub field_id: u16,
    pub form: ReadForm,
    pub options: ReadOptions,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GuardTerm {
    pub field_id: u16,
    /// Type byte then the BSON value bytes.
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldOp {
    pub field_id: u16,
    pub op_code: u8,
    pub verb: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Op {
    pub class: u8,
    pub bucket_id: u64,
    pub decl_version: i64,
    pub schema_version_seen: i64,
    pub enc_id: Vec<u8>,
    pub id_value: Vec<u8>,
    pub fields: Vec<FieldOp>,
    pub count: u16,
    pub now: i64,
    pub until: i64,
    pub nonce: [u8; 16],
    pub lease_id: [u8; 16],
    pub guard: Vec<GuardTerm>,
    pub return_mode: u8,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingKeyedRequest {
    pub prologue: Prologue,
    pub read: Option<RingRead>,
    pub op: Option<Op>,
}

pub fn is_read_class(class: u8) -> bool {
    matches!(
        class,
        CLASS_GET
            | CLASS_PEEK
            | CLASS_STORE_LIST
            | CLASS_STORE_COUNT
            | CLASS_LEASE_GET
            | CLASS_STORE_GET
            | CLASS_GET_FIELDS
            | CLASS_NEAREST
            | CLASS_AGGREGATE
    )
}

/// EncodedComponentLen (ringwire keycomponent.go).
pub fn encoded_component_len(body: &[u8]) -> WResult<usize> {
    if body.is_empty() {
        return err("an empty key component");
    }
    match body[0] {
        0x50 | 0x60 => escaped_component_len(body),
        0x10 => Ok(1),
        0x20 => Ok(2),
        0x40 => Ok(9),
        0x30 => Ok(18),
        0x70 => Ok(13),
        other => err(format!("unknown key component tag 0x{other:02x}")),
    }
}

fn escaped_component_len(body: &[u8]) -> WResult<usize> {
    let mut i = 1;
    while i < body.len() {
        if body[i] != 0x00 {
            i += 1;
            continue;
        }
        if i + 1 == body.len() {
            break;
        }
        match body[i + 1] {
            0x00 => return Ok(i + 2),
            0xFF => i += 2,
            other => return err(format!("a key component of tag 0x{:02x} has a 0x00 followed by 0x{other:02x}, which no encoder writes", body[0])),
        }
    }
    err(format!(
        "a key component of tag 0x{:02x} has no terminator",
        body[0]
    ))
}

fn check_enc_id(enc_id: &[u8]) -> WResult<()> {
    if enc_id.is_empty() || enc_id.len() > MAX_ENCODED_ID {
        return err(format!(
            "document id encoding is {} bytes, want 1 to {}",
            enc_id.len(),
            MAX_ENCODED_ID
        ));
    }
    let width = encoded_component_len(enc_id)?;
    if width != enc_id.len() {
        return err(format!(
            "document id encoding is {} bytes but its component is {width}",
            enc_id.len()
        ));
    }
    Ok(())
}

/// Encode a string document id as an EncodeComponent (tag 0x50, escaped NULs, 00 00).
pub fn encode_string_id(id: &str) -> Vec<u8> {
    let mut out = vec![0x50];
    for &b in id.as_bytes() {
        if b == 0 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
    out
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &str) -> WResult<&'a [u8]> {
        if n > self.rest.len() {
            return err(format!(
                "operation body is truncated: {what} needs {n} bytes, {} remain",
                self.rest.len()
            ));
        }
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        Ok(a)
    }
    fn byte(&mut self, what: &str) -> WResult<u8> {
        Ok(self.take(1, what)?[0])
    }
    fn u16(&mut self, what: &str) -> WResult<u16> {
        let b = self.take(2, what)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self, what: &str) -> WResult<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self, what: &str) -> WResult<u64> {
        let b = self.take(8, what)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn bytes(&mut self, what: &str) -> WResult<Vec<u8>> {
        let len = self.u32(&format!("{what} length"))? as usize;
        let raw = self.take(len, what)?;
        Ok(raw.to_vec())
    }
}

// ---------------------------------------------------------------------------
// Read options trailer
// ---------------------------------------------------------------------------

fn check_snapshot_member(raw: &[u8], what: &str) -> WResult<()> {
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("the read options trailer is not a valid BSON document: {e}"))?;
    if let Some(e) = doc.get("snapshot") {
        let (subtype, bytes) = e
            .as_binary()
            .map_err(|_| format!("the snapshot member of {what} is not binary"))?;
        if subtype != 0 {
            return err(format!(
                "the snapshot member of {what} is binary subtype {subtype} and must be subtype 0"
            ));
        }
        if bytes.len() != 16 {
            return err(format!(
                "the snapshot member of {what} is {} bytes and a session id is 16",
                bytes.len()
            ));
        }
        if bytes.iter().all(|&b| b == 0) {
            return err(format!("the snapshot member of {what} is all zeros"));
        }
    }
    Ok(())
}

pub fn encode_read_options(o: &ReadOptions) -> WResult<Vec<u8>> {
    if o.is_empty() {
        return Ok(Vec::new());
    }
    check_read_options(o)?;
    let mut entries = Vec::new();
    if o.local {
        entries.push(RawEntry::bool("local", true));
    }
    if !o.expand.is_empty() {
        let mut items = Vec::new();
        for spec in &o.expand {
            let mut e = Vec::new();
            if let Some(f) = &spec.field {
                e.push(RawEntry::string("field", f));
            }
            if let Some(d) = &spec.database {
                e.push(RawEntry::string("database", d));
            }
            if let Some(b) = &spec.bucket {
                e.push(RawEntry::string("bucket", b));
            }
            if let Some(fs) = &spec.fields {
                let arr = fs.iter().map(|s| RawEntry::string("item", s)).collect();
                e.push(RawEntry::array("fields", arr));
            }
            if let Some(w) = &spec.where_raw {
                e.push(RawEntry::document("where", w));
            }
            items.push(RawEntry::document("item", &RawDoc { entries: e }.encode()));
        }
        entries.push(RawEntry::array("expand", items));
    }
    if let Some(id) = &o.snapshot {
        entries.push(RawEntry::binary("snapshot", 0, id));
    }
    let raw = RawDoc { entries }.encode();
    if 2 + raw.len() > MAX_OPTIONS_TRAILER {
        return err(format!(
            "the read options trailer is {} bytes and at most {MAX_OPTIONS_TRAILER} are taken",
            2 + raw.len()
        ));
    }
    let mut out = Vec::with_capacity(2 + raw.len());
    out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    out.extend_from_slice(&raw);
    Ok(out)
}

pub fn decode_read_options(tail: &[u8]) -> WResult<(ReadOptions, usize)> {
    if tail.is_empty() {
        return Ok((ReadOptions::default(), 0));
    }
    if tail.len() < 2 {
        return err(format!("a read options trailer after the last field is a 2-byte length and a BSON document, and {} bytes remain", tail.len()));
    }
    let size = u16::from_be_bytes([tail[0], tail[1]]) as usize;
    if 2 + size > MAX_OPTIONS_TRAILER {
        return err(format!(
            "the read options trailer claims {size} bytes and at most {} are taken",
            MAX_OPTIONS_TRAILER - 2
        ));
    }
    if size > tail.len() - 2 {
        return err(format!(
            "the read options trailer claims {size} bytes and {} follow its length",
            tail.len() - 2
        ));
    }
    let raw = &tail[2..2 + size];
    check_snapshot_member(raw, "the read options trailer")?;
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("the read options trailer is not a valid BSON document: {e}"))?;
    rawdoc::check_member_order(&doc, &["local", "expand", "snapshot"])?;
    let mut o = ReadOptions::default();
    for e in &doc.entries {
        match e.key.as_str() {
            "local" => {
                if !e.as_bool()? {
                    return err(
                        "the read options trailer writes local as false; it is absent unless true",
                    );
                }
                o.local = true;
            }
            "expand" => {
                let mut specs = Vec::new();
                for item in e.as_array_canonical()? {
                    let idoc =
                        rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                    rawdoc::check_member_order(
                        &idoc,
                        &["field", "database", "bucket", "fields", "where"],
                    )?;
                    let mut spec = ExpandSpec::default();
                    for f in &idoc.entries {
                        match f.key.as_str() {
                            "field" => spec.field = Some(f.as_str()?.to_string()),
                            "database" => spec.database = Some(f.as_str()?.to_string()),
                            "bucket" => spec.bucket = Some(f.as_str()?.to_string()),
                            "fields" => {
                                let arr = f.as_array_canonical()?;
                                if arr.is_empty() {
                                    return err("expand[].fields is empty, and an empty list has no encoding");
                                }
                                let mut names = Vec::new();
                                for n in arr {
                                    names.push(n.as_str()?.to_string());
                                }
                                check_field_names("expand[].fields", &names)?;
                                spec.fields = Some(names);
                            }
                            "where" => {
                                let w = f.as_document_bytes()?.to_vec();
                                validate_bson_doc(&w, 4, "filter")?;
                                spec.where_raw = Some(w);
                            }
                            _ => unreachable!(),
                        }
                    }
                    specs.push(spec);
                }
                o.expand = specs;
            }
            "snapshot" => {
                let (_, bytes) = e.as_binary()?;
                let mut id = [0u8; 16];
                id.copy_from_slice(bytes);
                o.snapshot = Some(id);
            }
            _ => unreachable!(),
        }
    }
    if o.is_empty() {
        return err("the read options trailer is present and names none of local, expand and snapshot; leave the trailer off");
    }
    check_read_options(&o)?;
    Ok((o, 2 + size))
}

pub fn check_read_options(o: &ReadOptions) -> WResult<()> {
    if o.snapshot.is_some() && (o.local || !o.expand.is_empty()) {
        return err("a read through a dump snapshot cannot also ask for local or expand");
    }
    if o.expand.len() > MAX_EXPAND {
        return err(format!(
            "expand names {} fields and a call takes at most {MAX_EXPAND}",
            o.expand.len()
        ));
    }
    for (i, spec) in o.expand.iter().enumerate() {
        if spec.database.is_some() && spec.bucket.is_none() {
            return err(format!("expand[{i}] names database and no bucket"));
        }
        if let (Some(d), Some(b)) = (&spec.database, &spec.bucket) {
            check_name("database", d)?;
            check_name("bucket", b)?;
        } else if let Some(b) = &spec.bucket {
            if b.len() > 1021 {
                return err(format!("expand[{i}] names a bucket over 1021 bytes"));
            }
        }
        if let Some(f) = &spec.field {
            check_field_names(&format!("expand[{i}].field"), std::slice::from_ref(f))?;
        }
        if let Some(fs) = &spec.fields {
            if fs.is_empty() {
                return err("expand[].fields is empty");
            }
            check_field_names(&format!("expand[{i}].fields"), fs)?;
        }
        if let Some(w) = &spec.where_raw {
            validate_bson_doc(w, 4, "filter")?;
        }
    }
    Ok(())
}

pub fn validate_bson_doc(raw: &[u8], depth: usize, what: &str) -> WResult<()> {
    if raw.is_empty() {
        return err(format!("the {what} is not a valid BSON document: empty"));
    }
    if raw.len() > MAX_VERB_ARG {
        return err(format!(
            "the {what} is {} bytes and at most {MAX_VERB_ARG} are taken",
            raw.len()
        ));
    }
    bson::decode_document(raw)
        .map_err(|e| format!("the {what} is not a valid BSON document: {e}"))?;
    check_bson_depth(raw, 1, depth, what)
}

fn check_bson_depth(raw: &[u8], level: usize, limit: usize, what: &str) -> WResult<()> {
    if level > limit {
        return err(format!("the {what} nests deeper than {limit} levels"));
    }
    // Re-encode the decoded document: canonical writer keeps raw depth.
    // Walk raw elements with RawDoc to find nested documents/arrays.
    let doc =
        rawdoc::parse(raw).map_err(|e| format!("the {what} is not a valid BSON document: {e}"))?;
    for e in &doc.entries {
        match e.kind {
            0x03 | 0x04 => check_bson_depth(&e.value, level + 1, limit, what)?,
            0x0F => {
                // code with scope: last part is scope doc; find it after code string
                let len = rawdoc::le_i32(&e.value) as usize;
                if len < 14 || len > e.value.len() {
                    return err(format!("the {what} has a malformed code-with-scope"));
                }
                let code_len = rawdoc::le_i32(&e.value[4..8]) as usize;
                let scope_at = 8 + code_len;
                if scope_at + 5 > len {
                    return err(format!("the {what} has a malformed code-with-scope"));
                }
                check_bson_depth(&e.value[scope_at..len], level + 1, limit, what)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn check_name(what: &str, name: &str) -> WResult<()> {
    if name.is_empty() || name.len() > 1021 {
        return err(format!(
            "the {what} name is {} bytes and must be 1 to 1021",
            name.len()
        ));
    }
    if std::str::from_utf8(name.as_bytes()).is_err() {
        return err(format!("the {what} name is not valid UTF-8"));
    }
    Ok(())
}

pub fn check_field_names(member: &str, names: &[String]) -> WResult<()> {
    if names.is_empty() {
        return err(format!("{member} is empty"));
    }
    if names.len() > MAX_FIELDS {
        return err(format!(
            "{member} has {} names and at most {MAX_FIELDS} are taken",
            names.len()
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if name.is_empty() || name.len() > MAX_FIELD_NAME {
            return err(format!(
                "a name in {member} is {} bytes and a field name is 1 to {MAX_FIELD_NAME}",
                name.len()
            ));
        }
        if !seen.insert(name) {
            return err(format!("{member} names {name:?} twice"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Read decode / encode
// ---------------------------------------------------------------------------

pub fn decode_read_body(body: &[u8]) -> WResult<RingRead> {
    if body.len() < 1 + HEADER_LEN {
        return err(format!("read class 0x{:02x} needs a {HEADER_LEN}-byte header and the request has {} bytes after the class", body[0], body.len() - 1));
    }
    let class = body[0];
    let header = &body[1..1 + HEADER_LEN];
    let bucket_id = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let decl_version = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let schema_seen = u64::from_be_bytes(header[16..24].try_into().unwrap());
    if decl_version > i64::MAX as u64 || schema_seen > i64::MAX as u64 {
        return err("read header carries a version above the int64 range");
    }
    if header[24..40].iter().any(|&b| b != 0) {
        return err("a client request carries prevEnd; send 0:0");
    }
    let mut r = Reader {
        rest: &body[1 + HEADER_LEN..],
    };
    let width = encoded_component_len(r.rest)
        .map_err(|e| format!("document id encoding does not parse: {e}"))?;
    let enc_id = r.take(width, "document id encoding")?.to_vec();
    let mut field_id = 0u16;
    let mut fields: Option<Vec<String>> = None;
    let mut lease = [0u8; 16];
    let mut key = String::new();
    let mut limit = 0u16;
    let mut after = Vec::new();
    let mut nearest = None;
    let mut aggregate = None;
    if class == CLASS_GET_FIELDS {
        let count = r.byte("fields count")? as usize;
        let mut names = Vec::with_capacity(count.min(MAX_FIELDS + 1));
        for _ in 0..count {
            let n = r.byte("field name length")? as usize;
            let raw = r.take(n, "field name")?;
            let s =
                std::str::from_utf8(raw).map_err(|_| "a field name is not UTF-8".to_string())?;
            names.push(s.to_string());
        }
        fields = Some(names);
    }
    let uses_field = class != CLASS_GET && class != CLASS_GET_FIELDS;
    if uses_field {
        field_id = r.u16("field id")?;
    }
    match class {
        CLASS_LEASE_GET => {
            let raw = r.take(16, "lease id")?;
            lease.copy_from_slice(raw);
        }
        CLASS_STORE_GET => {
            let klen = r.u16("key length")? as usize;
            let raw = r.take(klen, "store key")?;
            key = std::str::from_utf8(raw)
                .map_err(|_| "the store_get key is not valid UTF-8".to_string())?
                .to_string();
        }
        CLASS_PEEK | CLASS_STORE_LIST => {
            limit = r.u16("limit")?;
        }
        CLASS_NEAREST => {
            let metric = r.byte("metric")?;
            let k = r.byte("k")?;
            let nlen = r.byte("name length")? as usize;
            let name = std::str::from_utf8(r.take(nlen, "nearest name")?)
                .map_err(|_| "a nearest name is not UTF-8".to_string())?
                .to_string();
            let vlen = r.u16("vector length")? as usize;
            let vector = r.take(vlen, "nearest vector")?.to_vec();
            nearest = Some(RingNearest {
                metric,
                k,
                field: name,
                vector,
            });
        }
        CLASS_AGGREGATE => {
            let kind = r.byte("aggregate kind")?;
            let flen = r.byte("aggregate field length")? as usize;
            let field = std::str::from_utf8(r.take(flen, "aggregate field")?)
                .map_err(|_| "an aggregate path is not UTF-8".to_string())?
                .to_string();
            let blen = r.byte("aggregate by length")? as usize;
            let by = std::str::from_utf8(r.take(blen, "aggregate by")?)
                .map_err(|_| "an aggregate path is not UTF-8".to_string())?
                .to_string();
            limit = r.u16("aggregate limit")?;
            let alen = r.u16("aggregate after length")? as usize;
            after = r.take(alen, "aggregate after")?.to_vec();
            aggregate = Some(RingAggregate { kind, field, by });
        }
        _ => {}
    }
    if class == CLASS_STORE_LIST {
        let alen = r.u16("cursor length")? as usize;
        after = r.take(alen, "store list cursor")?.to_vec();
    }
    // Options trailer.
    let mut options = ReadOptions::default();
    let takes_options = matches!(class, CLASS_GET | CLASS_STORE_LIST | CLASS_GET_FIELDS);
    let takes_snapshot = takes_options || class == CLASS_STORE_COUNT;
    if takes_snapshot {
        let (o, used) = decode_read_options(r.rest)?;
        options = o;
        r.rest = &r.rest[used..];
    } else if !r.rest.is_empty() {
        if let Ok((o, used)) = decode_read_options(r.rest) {
            if o.snapshot.is_some() {
                options = o;
                r.rest = &r.rest[used..];
            }
        }
    }
    if !r.rest.is_empty() {
        if class == CLASS_LEASE_GET {
            return err(format!(
                "a lease_get ends with the 16-byte lease id and {} bytes follow it",
                r.rest.len()
            ));
        }
        return err(format!(
            "read class 0x{class:02x} has {} bytes after its last field",
            r.rest.len()
        ));
    }
    // Semantic checks.
    if decl_version > i64::MAX as u64 || schema_seen > i64::MAX as u64 {
        return err("negative version");
    }
    check_enc_id(&enc_id)?;
    if class == CLASS_GET_FIELDS {
        let names = fields.clone().unwrap();
        check_field_names("fields", &names)?;
        if field_id != 0 {
            return err("a get_fields names scalar fields and no store field");
        }
    } else if fields.is_some() {
        return err("only a get_fields carries field names");
    }
    let form = match class {
        CLASS_GET => {
            if field_id != 0 {
                return err("a document get names no store field");
            }
            ReadForm::Get
        }
        CLASS_GET_FIELDS => {
            let names = fields.clone().unwrap();
            ReadForm::GetFields(names)
        }
        CLASS_PEEK => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            if !(1..=MAX_PEEK).contains(&limit) {
                return err(format!(
                    "read class 0x82 asks for count {limit} and it must be 1 to {MAX_PEEK}"
                ));
            }
            ReadForm::Peek { limit }
        }
        CLASS_STORE_LIST => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            if !(1..=MAX_PAGE).contains(&limit) {
                return err(format!(
                    "read class 0x83 asks for limit {limit} and it must be 1 to {MAX_PAGE}"
                ));
            }
            if after.len() > MAX_AFTER {
                return err("the store list cursor is above 2059 bytes");
            }
            ReadForm::StoreList { limit, after }
        }
        CLASS_STORE_COUNT => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            ReadForm::StoreCount
        }
        CLASS_LEASE_GET => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            if lease == [0u8; 16] {
                return err("a lease_get names the lease id of a claim and this one is all zeros");
            }
            ReadForm::LeaseGet { lease }
        }
        CLASS_STORE_GET => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            if key.is_empty() || key.len() > MAX_VERB_KEY {
                return err(format!(
                    "a store_get key is {} bytes; it must be 1 to {MAX_VERB_KEY}",
                    key.len()
                ));
            }
            ReadForm::StoreGet { key }
        }
        CLASS_NEAREST => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            let n = nearest.unwrap();
            if n.metric < 1 || n.metric > 3 {
                return err(format!(
                    "a nearest names metric 0x{:02x}; send 0x01, 0x02 or 0x03",
                    n.metric
                ));
            }
            if n.k < 1 || n.k > MAX_PEEK as u8 {
                return err(format!(
                    "a nearest asks for k {} and it must be 1 to {MAX_PEEK}",
                    n.k
                ));
            }
            if n.field.is_empty() || n.field.len() > MAX_NEAREST_NAME {
                return err("a nearest names its vector field in 1 to 255 bytes");
            }
            if n.vector.len() < 4 || n.vector.len() > MAX_NEAREST_VECTOR || n.vector.len() % 4 != 0
            {
                return err(format!("a nearest vector is {} bytes; send 4 to {MAX_NEAREST_VECTOR} bytes, a multiple of 4", n.vector.len()));
            }
            for (i, chunk) in n.vector.chunks_exact(4).enumerate() {
                let f = f32::from_le_bytes(chunk.try_into().unwrap());
                if !f.is_finite() {
                    return err(format!(
                        "a nearest vector holds a NaN or infinite value at element {i}"
                    ));
                }
            }
            ReadForm::Nearest(n)
        }
        CLASS_AGGREGATE => {
            if field_id == 0 {
                return err("read class names a store field and field id 0 is never allocated");
            }
            let a = aggregate.unwrap();
            if a.kind > 3 {
                return err(format!(
                    "an aggregate read names kind {}; send 0, 1, 2 or 3",
                    a.kind
                ));
            }
            if a.field.len() > 255 || a.by.len() > 255 {
                return err("an aggregate path is at most 255 bytes");
            }
            match a.kind {
                0 => {
                    if !a.field.is_empty() || !a.by.is_empty() {
                        return err("a describe names no field or by");
                    }
                }
                1 => {
                    if a.field.is_empty() {
                        return err("a sum names the element field to sum");
                    }
                    if !a.by.is_empty() {
                        return err("a sum takes no by");
                    }
                }
                2 => {
                    if a.field.is_empty() || a.by.is_empty() {
                        return err("a sum by names field and by");
                    }
                }
                3 => {
                    if a.by.is_empty() {
                        return err("a count by names the element field to group by");
                    }
                    if !a.field.is_empty() {
                        return err("a count by takes no field");
                    }
                }
                _ => unreachable!(),
            }
            if limit > MAX_AGG_LIMIT {
                return err(format!(
                    "an aggregate read asks for limit {limit} and it must be 0 to {MAX_AGG_LIMIT}"
                ));
            }
            if after.len() > MAX_AFTER {
                return err("the aggregate cursor is above 2059 bytes");
            }
            ReadForm::Aggregate {
                aggregate: a,
                limit,
                after,
            }
        }
        _ => return err(format!("class 0x{class:02x} is not a read class")),
    };
    // Options rules.
    if options.snapshot.is_some() && !takes_snapshot {
        return err("this read class cannot read through a dump snapshot");
    }
    if !takes_options && (options.local || !options.expand.is_empty()) {
        return err("this read class takes no local or expand options");
    }
    if options.snapshot.is_some() && (options.local || !options.expand.is_empty()) {
        return err("a read through a dump snapshot cannot also ask for local or expand");
    }
    Ok(RingRead {
        class,
        bucket_id,
        decl_version: decl_version as i64,
        schema_version_seen: schema_seen as i64,
        enc_id,
        field_id,
        form,
        options,
    })
}

pub fn encode_read_public(read: &RingRead) -> WResult<Vec<u8>> {
    check_read_semantics(read)?;
    let mut out = Vec::new();
    out.push(read.class);
    out.extend_from_slice(&read.bucket_id.to_be_bytes());
    out.extend_from_slice(&(read.decl_version as u64).to_be_bytes());
    out.extend_from_slice(&(read.schema_version_seen as u64).to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&read.enc_id);
    match &read.form {
        ReadForm::Get => {}
        ReadForm::GetFields(names) => {
            out.push(names.len() as u8);
            for n in names {
                out.push(n.len() as u8);
                out.extend_from_slice(n.as_bytes());
            }
        }
        ReadForm::Peek { limit } => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.extend_from_slice(&limit.to_be_bytes());
        }
        ReadForm::StoreList { limit, after } => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.extend_from_slice(&limit.to_be_bytes());
            out.extend_from_slice(&(after.len() as u16).to_be_bytes());
            out.extend_from_slice(after);
        }
        ReadForm::StoreCount => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
        }
        ReadForm::LeaseGet { lease } => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.extend_from_slice(lease);
        }
        ReadForm::StoreGet { key } => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.extend_from_slice(&(key.len() as u16).to_be_bytes());
            out.extend_from_slice(key.as_bytes());
        }
        ReadForm::Nearest(n) => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.push(n.metric);
            out.push(n.k);
            out.push(n.field.len() as u8);
            out.extend_from_slice(n.field.as_bytes());
            out.extend_from_slice(&(n.vector.len() as u16).to_be_bytes());
            out.extend_from_slice(&n.vector);
        }
        ReadForm::Aggregate {
            aggregate,
            limit,
            after,
        } => {
            out.extend_from_slice(&read.field_id.to_be_bytes());
            out.push(aggregate.kind);
            out.push(aggregate.field.len() as u8);
            out.extend_from_slice(aggregate.field.as_bytes());
            out.push(aggregate.by.len() as u8);
            out.extend_from_slice(aggregate.by.as_bytes());
            out.extend_from_slice(&limit.to_be_bytes());
            out.extend_from_slice(&(after.len() as u16).to_be_bytes());
            out.extend_from_slice(after);
        }
    }
    out.extend_from_slice(&encode_read_options(&read.options)?);
    Ok(out)
}

fn check_read_semantics(r: &RingRead) -> WResult<()> {
    check_enc_id(&r.enc_id)?;
    if r.decl_version < 0 || r.schema_version_seen < 0 {
        return err("read carries a negative version");
    }
    check_read_options(&r.options)?;
    match &r.form {
        ReadForm::Get => {}
        ReadForm::GetFields(names) => check_field_names("fields", names)?,
        ReadForm::Peek { limit } => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if *limit < 1 || *limit > MAX_PEEK {
                return err("peek count out of range");
            }
        }
        ReadForm::StoreList { limit, after } => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if *limit < 1 || *limit > MAX_PAGE {
                return err("store list limit out of range");
            }
            if after.len() > MAX_AFTER {
                return err("cursor too long");
            }
        }
        ReadForm::StoreCount => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
        }
        ReadForm::LeaseGet { lease } => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if lease == &[0u8; 16] {
                return err("lease id is all zeros");
            }
        }
        ReadForm::StoreGet { key } => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if key.is_empty() || key.len() > MAX_VERB_KEY {
                return err("store_get key length");
            }
            if !key.is_ascii() && std::str::from_utf8(key.as_bytes()).is_err() {
                return err("store_get key UTF-8");
            }
        }
        ReadForm::Nearest(n) => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if n.metric < 1 || n.metric > 3 {
                return err("nearest metric");
            }
            if n.k < 1 || n.k > MAX_PEEK as u8 {
                return err("nearest k");
            }
            if n.field.is_empty() || n.field.len() > MAX_NEAREST_NAME {
                return err("nearest field");
            }
            if n.vector.len() < 4 || n.vector.len() > MAX_NEAREST_VECTOR || n.vector.len() % 4 != 0
            {
                return err("nearest vector length");
            }
        }
        ReadForm::Aggregate {
            aggregate,
            limit,
            after,
        } => {
            if r.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if aggregate.kind > 3 {
                return err("aggregate kind");
            }
            if *limit > MAX_AGG_LIMIT {
                return err("aggregate limit");
            }
            if after.len() > MAX_AFTER {
                return err("aggregate cursor");
            }
        }
    }
    Ok(())
}

fn ring_class_is_read(class: u8) -> bool {
    (CLASS_GET..=CLASS_STORE_COUNT).contains(&class)
        || (CLASS_LEASE_GET..=CLASS_NEAREST).contains(&class)
        || class == CLASS_AGGREGATE
}

// ---------------------------------------------------------------------------
// Write op decode / encode (client body)
// ---------------------------------------------------------------------------

pub fn decode_client_op_prefix_public(body: &[u8]) -> WResult<(Op, usize)> {
    let mut r = Reader { rest: body };
    let class = r.byte("class")?;
    if !(OP_INSERT..=OP_EXTEND).contains(&class) {
        return err(format!("request class 0x{class:02x} is not a write class"));
    }
    let mut op = Op {
        class,
        ..Op::default()
    };
    let header = r.take(HEADER_LEN, "operation header")?;
    op.bucket_id = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let decl = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let seen = u64::from_be_bytes(header[16..24].try_into().unwrap());
    if decl > i64::MAX as u64 || seen > i64::MAX as u64 {
        return err("operation header carries a version above the int64 range");
    }
    op.decl_version = decl as i64;
    op.schema_version_seen = seen as i64;
    if header[24..40].iter().any(|&b| b != 0) {
        return err("a client request carries prevEnd; send 0:0");
    }
    let width = encoded_component_len(r.rest)
        .map_err(|e| format!("operation document id encoding does not parse: {e}"))?;
    op.enc_id = r.take(width, "document id encoding")?.to_vec();
    check_enc_id(&op.enc_id)?;
    match class {
        OP_INSERT | OP_UPSERT => {
            let id_len = r.u32("id value length")? as usize;
            if id_len == 0 {
                return err("INSERT/UPSERT needs a non-empty id value");
            }
            op.id_value = r.take(id_len, "id value")?.to_vec();
            let count = r.u16("field count")? as usize;
            for _ in 0..count {
                let field_id = r.u16("field id")?;
                let len = r.u32("field value length")? as usize;
                let value = if len == 0 {
                    Vec::new()
                } else {
                    r.take(len, "field value")?.to_vec()
                };
                op.fields.push(FieldOp {
                    field_id,
                    op_code: 0,
                    verb: 0,
                    value,
                });
            }
            validate_op(&op)?;
        }
        OP_UPDATE => {
            let count = r.u16("operation count")? as usize;
            for _ in 0..count {
                let op_code = r.byte("update code")?;
                let field_id = r.u16("field id")?;
                let len = r.u32("field value length")? as usize;
                let value = if len == 0 {
                    Vec::new()
                } else {
                    r.take(len, "field value")?.to_vec()
                };
                op.fields.push(FieldOp {
                    field_id,
                    op_code,
                    verb: 0,
                    value,
                });
            }
            decode_trailer(&mut r, &mut op)?;
            validate_op(&op)?;
        }
        OP_DELETE => {
            decode_trailer(&mut r, &mut op)?;
            validate_op(&op)?;
        }
        OP_STORE_VERB => {
            let field_id = r.u16("field id")?;
            let verb = r.byte("verb")?;
            let arg = r.bytes("verb argument")?;
            op.fields.push(FieldOp {
                field_id,
                op_code: 0,
                verb,
                value: arg,
            });
            validate_op(&op)?;
        }
        OP_CLAIM => {
            let field_id = r.u16("field id")?;
            op.fields.push(FieldOp {
                field_id,
                op_code: 0,
                verb: 0,
                value: Vec::new(),
            });
            op.count = r.u16("count")?;
            op.now = r.u64("now")? as i64;
            op.nonce.copy_from_slice(r.take(16, "nonce")?);
            validate_op(&op)?;
        }
        OP_ACK | OP_RELEASE | OP_EXTEND => {
            let field_id = r.u16("field id")?;
            op.fields.push(FieldOp {
                field_id,
                op_code: 0,
                verb: 0,
                value: Vec::new(),
            });
            op.lease_id.copy_from_slice(r.take(16, "lease id")?);
            op.now = r.u64("now")? as i64;
            if class == OP_EXTEND {
                op.until = r.u64("until")? as i64;
            }
            validate_op(&op)?;
        }
        _ => unreachable!(),
    }
    let used = body.len() - r.rest.len();
    Ok((op, used))
}

fn decode_trailer(r: &mut Reader, op: &mut Op) -> WResult<()> {
    let trailer = r.byte("trailer")?;
    if trailer & !0x07 != 0 {
        return err(format!(
            "operation trailer 0x{trailer:02x} sets a bit this build does not know"
        ));
    }
    op.return_mode = (trailer & 0x06) >> 1;
    if trailer & 0x01 == 0 {
        return Ok(());
    }
    let count = r.byte("guard count")? as usize;
    if count == 0 || count > MAX_GUARD_TERMS {
        return err(format!(
            "guard has {count} terms, want 1 to {MAX_GUARD_TERMS}"
        ));
    }
    for _ in 0..count {
        let field_id = r.u16("guard field id")?;
        let value = r.bytes("guard value")?;
        op.guard.push(GuardTerm { field_id, value });
    }
    Ok(())
}

fn validate_op(op: &Op) -> WResult<()> {
    if op.class < OP_INSERT || op.class > OP_EXTEND {
        return err("unknown operation class");
    }
    if op.decl_version < 0 || op.schema_version_seen < 0 {
        return err("negative version");
    }
    check_enc_id(&op.enc_id)?;
    match op.class {
        OP_INSERT | OP_UPSERT => {
            if op.id_value.is_empty() {
                return err("id value is empty");
            }
        }
        _ => {
            if !op.id_value.is_empty() {
                return err("this class does not carry id value");
            }
        }
    }
    if op.class != OP_UPDATE && !op.guard.is_empty() {
        return err("only UPDATE and DELETE take a guard");
    }
    if op.class != OP_UPDATE && op.return_mode != 0 {
        return err("only UPDATE and DELETE take a return mode");
    }
    if op.return_mode > 2 {
        return err(format!("return mode {} is not 0, 1 or 2", op.return_mode));
    }
    if op.class == OP_DELETE && op.return_mode == 1 {
        return err("DELETE cannot return after; use before");
    }
    if op.guard.len() > MAX_GUARD_TERMS {
        return err("too many guard terms");
    }
    let mut prev = 0u16;
    for (i, term) in op.guard.iter().enumerate() {
        if term.field_id < 2 || term.field_id == 0 {
            return err(format!(
                "guard names field id {}; ids 0 and 1 are reserved",
                term.field_id
            ));
        }
        if i > 0 && term.field_id <= prev {
            return err("guard field ids ascend with no repeats");
        }
        if term.value.is_empty() {
            return err("guard value is empty");
        }
        prev = term.field_id;
    }
    match op.class {
        OP_DELETE => {
            if !op.fields.is_empty() {
                return err("DELETE carries no fields");
            }
        }
        OP_STORE_VERB | OP_CLAIM | OP_ACK | OP_RELEASE | OP_EXTEND if op.fields.len() != 1 => {
            return err("operation names exactly one store field");
        }
        _ => {}
    }
    match op.class {
        OP_CLAIM => {
            if op.until != 0 {
                return err("CLAIM carries no until");
            }
        }
        OP_ACK | OP_RELEASE => {
            if op.until != 0 {
                return err("ACK/RELEASE carries no until");
            }
            if op.count != 0 || op.nonce != [0u8; 16] {
                return err("ACK/RELEASE carries no count or nonce");
            }
        }
        OP_EXTEND => {
            if op.count != 0 || op.nonce != [0u8; 16] {
                return err("EXTEND carries no count or nonce");
            }
        }
        _ => {
            if op.count != 0 || op.nonce != [0u8; 16] {
                return err("only CLAIM uses count and nonce");
            }
            if op.now != 0 {
                return err("only CLAIM, ACK, RELEASE and EXTEND carry now");
            }
            if op.until != 0 {
                return err("only EXTEND carries until");
            }
            if op.lease_id != [0u8; 16] {
                return err("only ACK, RELEASE and EXTEND carry a lease id");
            }
        }
    }
    if op.class == OP_STORE_VERB && op.return_mode != 0 {
        return err("STORE_VERB takes no return");
    }
    if op.class == OP_STORE_VERB
        || op.class == OP_INSERT
        || op.class == OP_UPSERT
        || op.class == OP_UPDATE
    {
        let mut seen = std::collections::HashSet::new();
        for f in &op.fields {
            if f.field_id == 0 {
                return err("field id 0 is never allocated");
            }
            if !seen.insert(f.field_id) {
                return err(format!("field id {} appears twice", f.field_id));
            }
            if (op.class == OP_INSERT || op.class == OP_UPSERT) && f.value.is_empty() {
                return err("field value is empty; a value is its type byte then BSON bytes");
            }
            if op.class == OP_UPDATE {
                if f.op_code < 1 || f.op_code > 9 {
                    return err(format!(
                        "field {} has update code 0x{:02x}, want 0x01 to 0x09",
                        f.field_id, f.op_code
                    ));
                }
                if f.op_code == 9 && f.value.len() != 2 {
                    return err(format!(
                        "field {} renames to a 2-byte field id, got {} bytes",
                        f.field_id,
                        f.value.len()
                    ));
                }
            }
            if op.class == OP_STORE_VERB && (f.verb < 1 || f.verb > 7) {
                return err(format!("store verb {} is not 1 to 7", f.verb));
            }
        }
    }
    if op.class == OP_STORE_VERB {
        let f = &op.fields[0];
        check_verb_arg(f.verb, &f.value)?;
    }
    Ok(())
}

fn check_verb_arg(verb: u8, arg: &[u8]) -> WResult<()> {
    if verb == VERB_POP && arg.is_empty() {
        return Ok(());
    }
    if arg.is_empty() {
        return err(format!(
            "store verb {verb} needs a BSON arg and this one is empty"
        ));
    }
    if arg.len() > MAX_VERB_ARG {
        return err(format!(
            "the arg is {} bytes and at most {MAX_VERB_ARG} are taken",
            arg.len()
        ));
    }
    validate_bson_doc(arg, 8, "verb arg")?;
    let doc = rawdoc::parse(arg).map_err(|e| format!("the arg is not one BSON document: {e}"))?;
    if doc.encode() != arg {
        return err("the arg is not one canonical BSON document");
    }
    if (verb == VERB_PUSH_MANY || verb == VERB_PUT_MANY)
        && doc.entries.len() == 1
        && doc.entries[0].kind == 0x04
    {
        let count = doc.entries[0].as_array()?.len();
        if count == 0 || count > MAX_MANY {
            return err(format!(
                "push/put many takes 1 to {MAX_MANY} elements and this one has {count}"
            ));
        }
    }
    Ok(())
}

pub fn encode_client_op(op: &Op) -> WResult<Vec<u8>> {
    validate_op(op)?;
    let mut out = Vec::new();
    out.push(op.class);
    out.extend_from_slice(&op.bucket_id.to_be_bytes());
    out.extend_from_slice(&(op.decl_version as u64).to_be_bytes());
    out.extend_from_slice(&(op.schema_version_seen as u64).to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&op.enc_id);
    match op.class {
        OP_INSERT | OP_UPSERT => {
            out.extend_from_slice(&(op.id_value.len() as u32).to_be_bytes());
            out.extend_from_slice(&op.id_value);
            out.extend_from_slice(&(op.fields.len() as u16).to_be_bytes());
            for f in &op.fields {
                out.extend_from_slice(&f.field_id.to_be_bytes());
                out.extend_from_slice(&(f.value.len() as u32).to_be_bytes());
                out.extend_from_slice(&f.value);
            }
        }
        OP_UPDATE => {
            out.extend_from_slice(&(op.fields.len() as u16).to_be_bytes());
            for f in &op.fields {
                out.push(f.op_code);
                out.extend_from_slice(&f.field_id.to_be_bytes());
                out.extend_from_slice(&(f.value.len() as u32).to_be_bytes());
                out.extend_from_slice(&f.value);
            }
            append_trailer(&mut out, op);
        }
        OP_DELETE => append_trailer(&mut out, op),
        OP_STORE_VERB => {
            let f = &op.fields[0];
            out.extend_from_slice(&f.field_id.to_be_bytes());
            out.push(f.verb);
            out.extend_from_slice(&(f.value.len() as u32).to_be_bytes());
            out.extend_from_slice(&f.value);
        }
        OP_CLAIM => {
            out.extend_from_slice(&op.fields[0].field_id.to_be_bytes());
            out.extend_from_slice(&op.count.to_be_bytes());
            out.extend_from_slice(&(op.now as u64).to_be_bytes());
            out.extend_from_slice(&op.nonce);
        }
        OP_ACK | OP_RELEASE => {
            out.extend_from_slice(&op.fields[0].field_id.to_be_bytes());
            out.extend_from_slice(&op.lease_id);
            out.extend_from_slice(&(op.now as u64).to_be_bytes());
        }
        OP_EXTEND => {
            out.extend_from_slice(&op.fields[0].field_id.to_be_bytes());
            out.extend_from_slice(&op.lease_id);
            out.extend_from_slice(&(op.now as u64).to_be_bytes());
            out.extend_from_slice(&(op.until as u64).to_be_bytes());
        }
        _ => unreachable!(),
    }
    Ok(out)
}

fn append_trailer(out: &mut Vec<u8>, op: &Op) {
    let mut trailer = op.return_mode << 1;
    if !op.guard.is_empty() {
        trailer |= 0x01;
    }
    out.push(trailer);
    if !op.guard.is_empty() {
        out.push(op.guard.len() as u8);
        for t in &op.guard {
            out.extend_from_slice(&t.field_id.to_be_bytes());
            out.extend_from_slice(&(t.value.len() as u32).to_be_bytes());
            out.extend_from_slice(&t.value);
        }
    }
}

// ---------------------------------------------------------------------------
// RING_KEYED whole request
// ---------------------------------------------------------------------------

pub fn decode_ring_keyed(payload: &[u8]) -> WResult<RingKeyedRequest> {
    if payload.len() > 32 * 1024 * 1024 {
        return err("a keyed request exceeds the frame ceiling");
    }
    if payload.len() < PROLOGUE_LEN {
        return err(format!(
            "a keyed request starts with a 20-byte client prologue and this one is {} bytes",
            payload.len()
        ));
    }
    let prologue = Prologue::decode(payload)?;
    let body = &payload[PROLOGUE_LEN..];
    if body.is_empty() {
        return err("a keyed request has a prologue and no class byte");
    }
    if ring_class_is_read(body[0]) {
        let read = decode_read_body(body)?;
        Ok(RingKeyedRequest {
            prologue,
            read: Some(read),
            op: None,
        })
    } else if body[0] >= OP_INSERT && body[0] <= OP_EXTEND {
        let (op, used) = decode_client_op_prefix_public(body)?;
        if used != body.len() {
            return err(format!(
                "operation body has {} bytes after its last field",
                body.len() - used
            ));
        }
        Ok(RingKeyedRequest {
            prologue,
            read: None,
            op: Some(op),
        })
    } else {
        err(format!("request class 0x{:02x} is neither a write (0x01 to 0x09) nor a read (0x81 to 0x84, 0x87 to 0x8B)", body[0]))
    }
}

pub fn encode_ring_keyed(req: &RingKeyedRequest) -> WResult<Vec<u8>> {
    let body = match (&req.read, &req.op) {
        (Some(_), Some(_)) => return err("a request is a read or a write, not both"),
        (Some(read), None) => encode_read_public(read)?,
        (None, Some(op)) => encode_client_op(op)?,
        (None, None) => return err("a keyed request needs a read or a write"),
    };
    let mut out = Vec::with_capacity(PROLOGUE_LEN + body.len());
    req.prologue.encode(&mut out);
    out.extend_from_slice(&body);
    if out.len() > 32 * 1024 * 1024 - 1 - 16 {
        return err("a keyed request exceeds the frame ceiling");
    }
    Ok(out)
}

/// Shared helper to decode a strict canonical document entry into a typed reference for tests.
#[allow(dead_code)]
pub fn debug_doc(raw: &[u8]) -> WResult<RawDoc> {
    rawdoc::parse(raw).map_err(|e| e.to_string())
}

#[allow(dead_code)]
pub fn debug_entry(raw: &[u8], key: &str) -> WResult<RawEntry> {
    let d = debug_doc(raw)?;
    d.get(key).cloned().ok_or_else(|| format!("missing {key}"))
}

pub fn check_read_options_public(o: &ReadOptions) -> WResult<()> {
    check_read_options(o)
}
