// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_ADMIN request and reply documents.

use crate::rawdoc::{self, RawDoc, RawEntry};

#[derive(Debug, Clone, PartialEq)]
pub struct RingAdminRequest {
    pub raw: RawDoc,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingAdminReply {
    pub raw: RawDoc,
}

impl RingAdminRequest {
    pub fn encode(&self) -> Vec<u8> {
        self.raw.encode()
    }
    pub fn cmd(&self) -> &str {
        self.raw
            .get("cmd")
            .and_then(|e| e.as_str().ok())
            .unwrap_or("")
    }
}
impl RingAdminReply {
    pub fn encode(&self) -> Vec<u8> {
        self.raw.encode()
    }
    pub fn cmd(&self) -> &str {
        self.raw
            .get("cmd")
            .and_then(|e| e.as_str().ok())
            .unwrap_or("")
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, String> {
    Err(m.into())
}

fn check_user_text(what: &str, s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 1021 {
        return err(format!("{what} is {} bytes and must be 1 to 1021", s.len()));
    }
    if s.chars().any(|c| c.is_control()) {
        return err(format!("{what} has a control character"));
    }
    Ok(())
}

fn check_admin_name(what: &str, s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 1021 {
        return err(format!("{what} is {} bytes and must be 1 to 1021", s.len()));
    }
    if s.chars().any(|c| c.is_control()) {
        return err(format!("{what} has a control character"));
    }
    Ok(())
}

fn check_field_name(idx: usize, s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 255 {
        return err(format!(
            "field {idx} has a name of {} bytes and a field name is 1 to 255",
            s.len()
        ));
    }
    if s.chars().any(|c| c.is_control()) {
        return err(format!(
            "field {idx} has a name that is not printable UTF-8"
        ));
    }
    Ok(())
}

const SCALAR_WORDS: &[&str] = &[
    "string",
    "int32",
    "int",
    "double",
    "decimal",
    "number",
    "bool",
    "datetime",
    "bsontimestamp",
    "binary",
    "uuid",
    "objectid",
    "object",
    "array",
    "regex",
    "null",
    "any",
];
const STORE_WORDS: &[&str] = &[
    "fifoStore",
    "lifoStore",
    "hashStore",
    "btreeStore",
    "heapStore",
    "blobStore",
];

fn check_type_word(idx: usize, ty: &str) -> Result<(), String> {
    if SCALAR_WORDS.contains(&ty) || STORE_WORDS.contains(&ty) {
        return Ok(());
    }
    let lower = ty.to_ascii_lowercase();
    for w in SCALAR_WORDS.iter().chain(STORE_WORDS.iter()) {
        if w.to_ascii_lowercase() == lower {
            return err(format!(
                "field {idx} has type {ty:?}, spelled wrongly; send {w:?} exactly"
            ));
        }
    }
    err(format!(
        "field {idx} has type {ty:?}, which is not a type word"
    ))
}

fn check_field_doc(entry: &RawEntry) -> Result<(), String> {
    let doc = rawdoc::parse(entry.as_document_bytes()?).map_err(|e| e.to_string())?;
    rawdoc::check_member_order(&doc, &["name", "type", "of"])?;
    let name = doc.get("name").ok_or("a field needs name")?.as_str()?;
    let ty = doc.get("type").ok_or("a field needs type")?.as_str()?;
    let _ = check_field_name(0, name);
    check_type_word(0, ty)?;
    if let Some(of) = doc.get("of") {
        let s = of.as_str()?;
        if s.is_empty() || s.len() > 2043 {
            return err("field of must name one bucket or database.bucket");
        }
    }
    Ok(())
}

fn check_fields(e: &RawEntry, require_nonempty: bool) -> Result<(), String> {
    let items = e.as_array_canonical()?;
    if require_nonempty && items.is_empty() {
        return err("fields is empty");
    }
    if items.len() > 999 {
        return err(format!(
            "fields holds {} entries and a bucket declares at most 999",
            items.len()
        ));
    }
    for item in items {
        check_field_doc(&item)?;
    }
    Ok(())
}

fn check_grants(entry: &RawEntry) -> Result<(), String> {
    let items = entry.as_array_canonical()?;
    if items.len() > 64 {
        return err("more than 64 grants");
    }
    for item in items {
        let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
        rawdoc::check_member_order(&d, &["role", "db"])?;
        let role = d.get("role").ok_or("grant needs role")?.as_str()?;
        let db = d.get("db").ok_or("grant needs db")?.as_str()?;
        check_user_text("role", role)?;
        check_user_text("db", db)?;
    }
    Ok(())
}

fn check_credential(entry: &RawEntry) -> Result<(), String> {
    let d = rawdoc::parse(entry.as_document_bytes()?).map_err(|e| e.to_string())?;
    rawdoc::check_member_order(
        &d,
        &[
            "algo",
            "salt",
            "stored_key",
            "server_key",
            "memory",
            "iterations",
            "parallelism",
        ],
    )?;
    for required in [
        "algo",
        "salt",
        "stored_key",
        "server_key",
        "memory",
        "iterations",
        "parallelism",
    ] {
        if d.get(required).is_none() {
            return err(format!("credential lacks {required}"));
        }
    }
    if d.get("algo").unwrap().as_str()? != "scram-argon2id" {
        return err("credential algo is not scram-argon2id");
    }
    let (_, salt) = d.get("salt").unwrap().as_binary()?;
    if !(16..=64).contains(&salt.len()) {
        return err(format!(
            "credential salt is {} bytes and it is 16 to 64",
            salt.len()
        ));
    }
    let (_, sk) = d.get("stored_key").unwrap().as_binary()?;
    if sk.len() != 32 {
        return err("credential stored_key is not 32 bytes");
    }
    let (_, vk) = d.get("server_key").unwrap().as_binary()?;
    if vk.len() != 32 {
        return err("credential server_key is not 32 bytes");
    }
    let memory = d.get("memory").unwrap().as_i64()?;
    if memory < 1 || memory > u32::MAX as i64 {
        return err("credential memory is out of range");
    }
    let iterations = d.get("iterations").unwrap().as_i64()?;
    if iterations < 1 || iterations > u32::MAX as i64 {
        return err("credential iterations is out of range");
    }
    let parallelism = d.get("parallelism").unwrap().as_i32()?;
    if !(1..=255).contains(&parallelism) {
        return err("credential parallelism is out of range");
    }
    Ok(())
}

fn check_role_node_text(member: &str, s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control()) {
        return err(format!("{member} is not 1 to 256 bytes of printable UTF-8"));
    }
    Ok(())
}

fn check_data_addr(s: &str) -> Result<(), String> {
    check_role_node_text("data_addr", s)?;
    let (host, port) = s.rsplit_once(':').ok_or("data_addr is not host:port")?;
    if host.is_empty() {
        return err("data_addr has no host");
    }
    let p: u32 = port.parse().map_err(|_| "data_addr port is not a number")?;
    if p == 0 || p > 65535 {
        return err(format!("data_addr port {p} is outside 1 to 65535"));
    }
    Ok(())
}

fn required<'a>(doc: &'a RawDoc, key: &str) -> Result<&'a RawEntry, String> {
    doc.get(key)
        .ok_or_else(|| format!("missing required member {key}"))
}

pub fn decode_ring_admin(raw: &[u8]) -> Result<RingAdminRequest, String> {
    if raw.is_empty() || raw.len() > (1 << 20) {
        return err("an admin request is not a valid BSON document or is too large");
    }
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("an admin request is not a valid BSON document: {e}"))?;
    let first = doc
        .entries
        .first()
        .ok_or("an admin request starts with cmd")?;
    if first.key != "cmd" {
        return err("an admin request starts with cmd");
    }
    let cmd = first.as_str()?.to_string();
    // Every command takes cmd first. Order and allowed members per command:
    let allowed: &[&str] = match cmd.as_str() {
        "create_database" => &["cmd", "name", "rf", "storage", "durability"],
        "create_bucket" => &[
            "cmd",
            "database",
            "name",
            "fields",
            "aggregates",
            "expire_field",
            "expire_paths",
        ],
        "alter_bucket" => &[
            "cmd",
            "database",
            "bucket",
            "add",
            "drop",
            "expire_field",
            "drop_expire",
        ],
        "drop_bucket" => &["cmd", "database", "bucket", "confirm", "expect_bucket_id"],
        "describe_bucket" => &["cmd", "database", "bucket"],
        "show_buckets" => &["cmd", "database", "limit", "cursor"],
        "show_databases" => &["cmd", "limit", "cursor"],
        "describe_database" => &["cmd", "database", "limit", "cursor"],
        "describe_node" | "upgrade_status" => &["cmd"],
        "alter_database" => &["cmd", "database", "rf", "durability"],
        "sync_database" => &["cmd", "database"],
        "seeding_status" => &["cmd", "database", "slot", "limit", "cursor"],
        "seeding_retry" | "seeding_forget" => &["cmd", "database", "slot", "anyway"],
        "join" => &["cmd", "node_id", "data_addr", "witness", "key_id"],
        "promote" | "leave" => &["cmd", "node_id"],
        "remove_node" => &["cmd", "node_id", "accept_loss"],
        "replace_node" => &["cmd", "node_id", "data_addr", "accept_loss", "key_id"],
        "finalize" => &["cmd", "to"],
        "alter_cluster" => &["cmd", "set"],
        "dump_open" => &["cmd", "databases"],
        "dump_keepalive" | "dump_close" => &["cmd", "snapshot"],
        "create_user" => &["cmd", "name", "expect_drop_seq", "roles", "credential"],
        "alter_user" => &[
            "cmd",
            "name",
            "expect_seq",
            "credential",
            "enabled",
            "roles",
        ],
        "drop_user" => &["cmd", "name", "expect_seq"],
        "grant_role" | "revoke_role" => &["cmd", "name", "expect_seq", "role", "db"],
        "show_users" => &["cmd"],
        "describe_user" => &["cmd", "name"],
        other => return err(format!("cmd {other:?} is not an admin command")),
    };
    rawdoc::check_member_order(&doc, allowed)?;
    // Member checks per command.
    match cmd.as_str() {
        "create_database" => {
            let name = required(&doc, "name")?.as_str()?;
            check_admin_name("name", name)?;
            if let Some(rf) = doc.get("rf") {
                if rf.as_i32()? < 1 {
                    return err("create_database rf is 1 or more");
                }
            }
            if let Some(s) = doc.get("storage") {
                let s = s.as_str()?;
                if s != "disk" && s != "memory" {
                    return err("create_database storage is disk or memory");
                }
            }
            if let Some(d) = doc.get("durability") {
                let d = d.as_str()?;
                if d != "durable" && d != "buffered" {
                    return err("create_database durability is durable or buffered");
                }
            }
        }
        "create_bucket" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            check_admin_name("name", required(&doc, "name")?.as_str()?)?;
            let fields = required(&doc, "fields")?;
            check_fields(fields, false)?;
            if let Some(aggs) = doc.get("aggregates") {
                let items = aggs.as_array_canonical()?;
                for item in items {
                    let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                    rawdoc::check_member_order(&d, &["store", "kind", "field", "by"])?;
                    let store = d.get("store").ok_or("aggregate needs store")?.as_str()?;
                    let kind = d.get("kind").ok_or("aggregate needs kind")?.as_str()?;
                    if !matches!(kind, "sum" | "sum by" | "count by") {
                        return err("aggregate kind is sum, sum by or count by");
                    }
                    if store.is_empty() {
                        return err("aggregate store is empty");
                    }
                    let field = d.get("field").map(|e| e.as_str()).transpose()?;
                    let by = d.get("by").map(|e| e.as_str()).transpose()?;
                    match kind {
                        "sum" => {
                            if field.map(|f| f.is_empty()).unwrap_or(true) || by.is_some() {
                                return err("sum takes field and no by");
                            }
                        }
                        "sum by" => {
                            if field.map(|f| f.is_empty()).unwrap_or(true)
                                || by.map(|b| b.is_empty()).unwrap_or(true)
                            {
                                return err("sum by takes field and by");
                            }
                        }
                        "count by"
                            if (field.is_some() || by.map(|b| b.is_empty()).unwrap_or(true)) =>
                        {
                            return err("count by takes by and no field");
                        }
                        _ => {}
                    }
                }
            }
            if let Some(ef) = doc.get("expire_field") {
                let s = ef.as_str()?;
                check_admin_name("expire_field", s)?;
            }
            if let Some(ep) = doc.get("expire_paths") {
                for item in ep.as_array_canonical()? {
                    let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                    rawdoc::check_member_order(&d, &["field", "path"])?;
                    if d.entries.len() != 2 {
                        return err("expire path is field and path");
                    }
                    let _ = d.get("field").unwrap().as_str()?;
                    let path = d.get("path").unwrap().as_str()?;
                    if path.is_empty() {
                        return err("expire path is empty");
                    }
                }
            }
        }
        "alter_bucket" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            check_admin_name("bucket", required(&doc, "bucket")?.as_str()?)?;
            let add = required(&doc, "add")?;
            let drop = required(&doc, "drop")?;
            check_fields(add, false)?;
            let dropped = drop.as_string_array()?;
            if dropped.len() > 999 {
                return err("drop holds more than 999 names");
            }
            for name in &dropped {
                check_field_name(0, name)?;
            }
            let expire_field = doc.get("expire_field").map(|e| e.as_str()).transpose()?;
            let drop_expire = match doc.get("drop_expire") {
                None => false,
                Some(e) => {
                    let b = e.as_bool()?;
                    if !b {
                        return err("drop_expire is written as false; it is absent unless true");
                    }
                    true
                }
            };
            if let Some(field) = expire_field {
                check_admin_name("expire_field", field)?;
            }
            if expire_field.is_some() && drop_expire {
                return err(
                    "EXPIRE_TWICE: alter_bucket sets expire_field and drop_expire together",
                );
            }
            if add.as_array_canonical()?.is_empty()
                && dropped.is_empty()
                && expire_field.is_none()
                && !drop_expire
            {
                return err(
                    "alter_bucket: add and drop are both empty, so there is nothing to change",
                );
            }
        }
        "drop_bucket" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            let bucket = required(&doc, "bucket")?.as_str()?;
            check_admin_name("bucket", bucket)?;
            let confirm = required(&doc, "confirm")?.as_str()?;
            if confirm.is_empty() {
                return err("drop_bucket: confirm is missing");
            }
            if confirm != bucket {
                return err(format!(
                    "drop_bucket: confirm does not match the bucket {bucket:?}"
                ));
            }
            if let Some(e) = doc.get("expect_bucket_id") {
                let s = e.as_str()?;
                if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return err("drop_bucket expect_bucket_id is 16 hex digits");
                }
            }
        }
        "describe_bucket" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            check_admin_name("bucket", required(&doc, "bucket")?.as_str()?)?;
        }
        "show_buckets" | "describe_database" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            if let Some(l) = doc.get("limit") {
                if l.as_i32()? < 0 {
                    return err("limit is negative");
                }
            }
            if let Some(c) = doc.get("cursor") {
                let (_, bytes) = c.as_binary()?;
                if bytes.len() > 2059 {
                    return err("cursor is above 2059 bytes");
                }
            }
        }
        "show_databases" => {
            if let Some(l) = doc.get("limit") {
                if l.as_i32()? < 0 {
                    return err("limit is negative");
                }
            }
            if let Some(c) = doc.get("cursor") {
                let (_, bytes) = c.as_binary()?;
                if bytes.len() > 1021 {
                    return err("cursor is above 1021 bytes");
                }
            }
        }
        "describe_node" | "upgrade_status" | "show_users" => {}
        "alter_database" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            let rf = doc.get("rf");
            let dur = doc.get("durability");
            if rf.is_some() && dur.is_some() {
                return err("alter_database sets both rf and durability");
            }
            if rf.is_none() && dur.is_none() {
                return err("alter_database needs rf or durability");
            }
            if let Some(r) = rf {
                if r.as_i32()? < 1 {
                    return err("alter_database rf is 1 or more");
                }
            }
            if let Some(d) = dur {
                let d = d.as_str()?;
                if d != "durable" && d != "buffered" {
                    return err("alter_database durability is durable or buffered");
                }
            }
        }
        "sync_database" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
        }
        "seeding_status" => {
            if let Some(d) = doc.get("database") {
                check_admin_name("database", d.as_str()?)?;
            }
            if let Some(s) = doc.get("slot") {
                let slot = s.as_i32()?;
                if !(0..8192).contains(&slot) {
                    return err("slot is out of range");
                }
                if doc.get("database").is_none() {
                    return err("seeding_status: a slot needs the database it belongs to");
                }
            }
            if let Some(l) = doc.get("limit") {
                let lim = l.as_i32()?;
                if !(0..=1000).contains(&lim) {
                    return err("seeding_status limit is 0 to 1000");
                }
            }
            if let Some(c) = doc.get("cursor") {
                let (_, bytes) = c.as_binary()?;
                if bytes.len() > 1023 {
                    return err("cursor is above 1023 bytes");
                }
            }
        }
        "seeding_retry" | "seeding_forget" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            let slot = required(&doc, "slot")?.as_i32()?;
            if !(0..8192).contains(&slot) {
                return err("slot is out of range");
            }
            if let Some(a) = doc.get("anyway") {
                let b = a.as_bool()?;
                if !b {
                    return err("anyway is written as false; it is absent unless true");
                }
                if cmd != "seeding_forget" {
                    return err("only seeding_forget takes anyway");
                }
            }
        }
        "join" | "promote" | "leave" | "remove_node" | "replace_node" => {
            check_role_node_text("node_id", required(&doc, "node_id")?.as_str()?)?;
            let takes_addr = cmd == "join" || cmd == "replace_node";
            if takes_addr {
                check_data_addr(required(&doc, "data_addr")?.as_str()?)?;
            } else if doc.get("data_addr").is_some() {
                return err(format!("{cmd} takes no data_addr"));
            }
            if let Some(w) = doc.get("witness") {
                let b = w.as_bool()?;
                if !b {
                    return err("witness is written as false; it is absent unless true");
                }
                if cmd != "join" {
                    return err(format!("{cmd} takes no witness"));
                }
            }
            if let Some(a) = doc.get("accept_loss") {
                let b = a.as_bool()?;
                if !b {
                    return err("accept_loss is written as false; it is absent unless true");
                }
                if cmd != "remove_node" && cmd != "replace_node" {
                    return err(format!("{cmd} takes no accept_loss"));
                }
            }
            if let Some(k) = doc.get("key_id") {
                let _ = k.as_str()?;
                if !takes_addr {
                    return err(format!("{cmd} takes no key_id"));
                }
            }
        }
        "finalize" => {
            let to = required(&doc, "to")?.as_i32()?;
            if !(1..=255).contains(&to) {
                return err(format!(
                    "finalize: to is {to} and a cluster version is 1 to 255"
                ));
            }
        }
        "alter_cluster" => {
            let set = required(&doc, "set")?;
            let d = rawdoc::parse(set.as_document_bytes()?).map_err(|e| e.to_string())?;
            rawdoc::check_member_order(&d, &["stale_reads"])?;
            if d.entries.is_empty() {
                return err("alter cluster: name the setting to change");
            }
            let e = d
                .get("stale_reads")
                .ok_or("alter cluster takes only stale_reads")?;
            let _ = e.as_bool()?;
        }
        "dump_open" => {
            if let Some(dbs) = doc.get("databases") {
                let names = dbs.as_string_array()?;
                if names.is_empty() || names.len() > 256 {
                    return err("dump_open: databases holds 1 to 256 names");
                }
                let mut seen = std::collections::HashSet::new();
                for n in &names {
                    check_admin_name("database", n)?;
                    if !seen.insert(n.clone()) {
                        return err(format!("dump_open: databases names {n:?} twice"));
                    }
                }
            }
        }
        "dump_keepalive" | "dump_close" => {
            let (sub, bytes) = required(&doc, "snapshot")?.as_binary()?;
            if sub != 0 || bytes.len() != 16 {
                return err(format!(
                    "{cmd}: snapshot is not 16 bytes of binary subtype 0"
                ));
            }
        }
        "create_user" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
            let sep = required(&doc, "expect_drop_seq")?.as_i64()?;
            if sep < 0 {
                return err("expect_drop_seq is negative");
            }
            let roles = required(&doc, "roles")?;
            check_grants(roles)?;
            check_credential(required(&doc, "credential")?)?;
        }
        "alter_user" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
            if let Some(es) = doc.get("expect_seq") {
                if es.as_i64()? < 0 {
                    return err("expect_seq is negative");
                }
            }
            let has_cred = doc.get("credential").is_some();
            let has_en = doc.get("enabled").is_some();
            let has_roles = doc.get("roles").is_some();
            if !has_cred && !has_en && !has_roles {
                return err(
                    "alter_user changes nothing: send at least one of credential, enabled or roles",
                );
            }
            if let Some(c) = doc.get("credential") {
                check_credential(c)?;
            }
            if let Some(e) = doc.get("enabled") {
                let _ = e.as_bool()?;
            }
            if let Some(r) = doc.get("roles") {
                check_grants(r)?;
            }
        }
        "drop_user" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
            if let Some(es) = doc.get("expect_seq") {
                if es.as_i64()? < 0 {
                    return err("expect_seq is negative");
                }
            }
        }
        "grant_role" | "revoke_role" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
            if let Some(es) = doc.get("expect_seq") {
                if es.as_i64()? < 0 {
                    return err("expect_seq is negative");
                }
            }
            check_user_text("role", required(&doc, "role")?.as_str()?)?;
            check_user_text("db", required(&doc, "db")?.as_str()?)?;
        }
        "describe_user" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
        }
        _ => {}
    }
    Ok(RingAdminRequest { raw: doc })
}

pub fn encode_ring_admin(req: &RingAdminRequest) -> Result<Vec<u8>, String> {
    // Re-validate the stored canonical document.
    let bytes = req.raw.encode();
    decode_ring_admin(&bytes)?;
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Replies
// ---------------------------------------------------------------------------

pub fn decode_ring_admin_reply(raw: &[u8]) -> Result<RingAdminReply, String> {
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("an admin reply is not a valid BSON document: {e}"))?;
    let cmd = doc
        .entries
        .first()
        .filter(|e| e.key == "cmd")
        .ok_or("an admin reply starts with cmd")?
        .as_str()?
        .to_string();
    let allowed: &[&str] = match cmd.as_str() {
        "create_database" => &["cmd", "database_id", "rf", "storage", "durability"],
        "create_bucket" | "alter_bucket" | "describe_bucket" => &[
            "cmd",
            "bucket_id",
            "state",
            "decl_version",
            "schema_version_seen",
            "fields",
            "aggregates",
            "expire_field",
            "expire_stores",
            "expire_pending",
            "expire_pending_more",
        ],
        "drop_bucket" => &["cmd", "bucket_id", "state"],
        "show_buckets" => &["cmd", "buckets", "more", "cursor"],
        "show_databases" => &["cmd", "databases", "more", "cursor"],
        "describe_database" => &[
            "cmd",
            "name",
            "database_id",
            "rf",
            "storage",
            "durability",
            "buckets",
            "more",
            "cursor",
            "memory_bytes",
            "memory_cap_bytes",
            "copies_ready",
            "copies_total",
        ],
        "alter_database" => &[
            "cmd",
            "database_id",
            "rf",
            "was_rf",
            "copies_ready",
            "copies_total",
            "durability",
            "synced_nodes",
        ],
        "sync_database" => &["cmd", "database_id", "synced_nodes"],
        "describe_node" => &[
            "cmd",
            "node_id",
            "version",
            "uptime_ms",
            "member_state",
            "members",
            "voters",
            "epoch",
            "leader",
            "default_rf",
            "serving",
            "state_range",
            "refused_peers",
            "key_id",
            "cluster_identity",
            "cluster_version",
            "password_key",
            "catch_up",
            "stale_reads",
            "waiting",
            "waiting_for",
            "waiting_left_ms",
            "waiting_members",
            "host",
        ],
        "join" | "promote" | "leave" | "remove_node" | "replace_node" | "finalize" => {
            &["cmd", "epoch", "state_seq", "result"]
        }
        "seeding_status" => &["cmd", "rows", "more", "cursor"],
        "seeding_retry" | "seeding_forget" => &["cmd", "database", "slot"],
        "upgrade_status" => &[
            "cmd",
            "cluster_version",
            "next_version",
            "common_version",
            "omitted",
            "ready",
            "total",
            "members",
        ],
        "alter_cluster" => &["cmd", "node_id", "state_seq", "settings"],
        "dump_open" => &[
            "cmd",
            "snapshot",
            "snapshot_epoch",
            "nodes",
            "expires_ms",
            "idle_ms",
        ],
        "dump_keepalive" => &["cmd", "nodes", "expires_ms"],
        "dump_close" => &["cmd", "nodes"],
        "create_user" | "alter_user" | "drop_user" | "grant_role" | "revoke_role" => {
            &["cmd", "name", "revision", "result"]
        }
        "show_users" => &["cmd", "revision", "user_drop_seq", "users"],
        "describe_user" => &["cmd", "user_drop_seq", "user"],
        other => return err(format!("reply cmd {other:?} is not an admin command")),
    };
    rawdoc::check_member_order(&doc, allowed)?;
    match cmd.as_str() {
        "create_database" => {
            if required(&doc, "database_id")?.as_i64()? < 1 {
                return err("database_id is 1 or more");
            }
            if required(&doc, "rf")?.as_i32()? < 1 {
                return err("rf is 1 or more");
            }
            let storage = required(&doc, "storage")?.as_str()?;
            if storage != "disk" && storage != "memory" {
                return err("storage is disk or memory");
            }
            if let Some(d) = doc.get("durability") {
                if d.as_str()? != "buffered" {
                    return err("durability is only sent as buffered");
                }
            }
        }
        "create_bucket" | "alter_bucket" | "describe_bucket" => {
            let bid = required(&doc, "bucket_id")?.as_str()?;
            if bid.len() != 16 || !bid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return err("bucket_id is 16 hex digits");
            }
            let state = required(&doc, "state")?.as_str()?;
            if state.is_empty() || state.len() > 32 {
                return err("state is 1 to 32 bytes");
            }
            if required(&doc, "decl_version")?.as_i64()? < 0 {
                return err("decl_version is negative");
            }
            if required(&doc, "schema_version_seen")?.as_i64()? < 0 {
                return err("schema_version_seen is negative");
            }
            for item in required(&doc, "fields")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(&d, &["id", "name", "type", "of"])?;
                if d.get("id").ok_or("field needs id")?.as_i32()? < 0 {
                    return err("field id is negative");
                }
                check_field_name(0, d.get("name").ok_or("field needs name")?.as_str()?)?;
                if d.get("type")
                    .ok_or("field needs type")?
                    .as_str()?
                    .is_empty()
                {
                    return err("field type is empty");
                }
            }
            if let Some(aggs) = doc.get("aggregates") {
                for item in aggs.as_array_canonical()? {
                    let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                    rawdoc::check_member_order(
                        &d,
                        &["store", "id", "kind", "field", "by", "state"],
                    )?;
                    if d.get("id").ok_or("aggregate needs id")?.as_i32()? < 0 {
                        return err("aggregate id");
                    }
                    let kind = d.get("kind").ok_or("aggregate needs kind")?.as_str()?;
                    if !matches!(kind, "sum" | "sum by" | "count by") {
                        return err("aggregate kind");
                    }
                    let _ = d.get("state").ok_or("aggregate needs state")?.as_str()?;
                }
            }
        }
        "drop_bucket" => {
            let bid = required(&doc, "bucket_id")?.as_str()?;
            if bid.len() != 16 || !bid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return err("bucket_id is 16 hex digits");
            }
            if required(&doc, "state")?.as_str()? != "dropping" {
                return err("drop_bucket reply state is dropping");
            }
        }
        "show_buckets" => {
            for item in required(&doc, "buckets")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(&d, &["name", "bucket_id", "state"])?;
                check_admin_name("name", d.get("name").ok_or("bucket needs name")?.as_str()?)?;
                let bid = d
                    .get("bucket_id")
                    .ok_or("bucket needs bucket_id")?
                    .as_str()?;
                if bid.len() != 16 || !bid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return err("bucket_id is 16 hex digits");
                }
                let _ = d.get("state").ok_or("bucket needs state")?.as_str()?;
            }
            check_more_cursor(&doc)?;
        }
        "show_databases" => {
            for item in required(&doc, "databases")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(&d, &["name", "database_id", "rf"])?;
                check_admin_name(
                    "name",
                    d.get("name").ok_or("database needs name")?.as_str()?,
                )?;
                if d.get("database_id").ok_or("database needs id")?.as_i64()? < 1 {
                    return err("database id");
                }
                if d.get("rf").ok_or("database needs rf")?.as_i32()? < 1 {
                    return err("database rf");
                }
            }
            check_more_cursor(&doc)?;
        }
        "describe_database" => {
            check_admin_name("name", required(&doc, "name")?.as_str()?)?;
            if required(&doc, "database_id")?.as_i64()? < 1 {
                return err("database_id");
            }
            if required(&doc, "rf")?.as_i32()? < 1 {
                return err("rf");
            }
            let storage = required(&doc, "storage")?.as_str()?;
            if storage != "disk" && storage != "memory" {
                return err("storage");
            }
            if let Some(d) = doc.get("durability") {
                if d.as_str()? != "buffered" {
                    return err("durability");
                }
            }
            for item in required(&doc, "buckets")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(&d, &["name", "bucket_id", "state"])?;
                let _ = d.get("name").ok_or("bucket needs name")?.as_str()?;
                let bid = d.get("bucket_id").ok_or("bucket needs id")?.as_str()?;
                if bid.len() != 16 || !bid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return err("bucket_id");
                }
                let _ = d.get("state").ok_or("bucket needs state")?.as_str()?;
            }
            check_more_cursor(&doc)?;
            if let Some(c) = doc.get("copies_ready") {
                if c.as_i32()? < 0 {
                    return err("copies_ready negative");
                }
            }
            if let Some(c) = doc.get("copies_total") {
                if c.as_i32()? < 0 {
                    return err("copies_total negative");
                }
            }
        }
        "alter_database" => {
            if required(&doc, "database_id")?.as_i64()? < 1 {
                return err("database_id");
            }
            let rf = required(&doc, "rf")?.as_i32()?;
            let was = required(&doc, "was_rf")?.as_i32()?;
            if rf < 1 || was < 1 || was > rf {
                return err("alter_database reply rf/was_rf");
            }
            let ready = required(&doc, "copies_ready")?.as_i32()?;
            let total = required(&doc, "copies_total")?.as_i32()?;
            if total < 1 || ready < 0 || ready > total {
                return err("alter_database copies are invalid");
            }
            if doc.get("durability").is_some() != doc.get("synced_nodes").is_some() {
                return err("alter_database durability and synced_nodes go together");
            }
            if let Some(d) = doc.get("durability") {
                if d.as_str()? != "durable" {
                    return err("durability");
                }
            }
            if let Some(s) = doc.get("synced_nodes") {
                if s.as_i32()? < 0 {
                    return err("synced_nodes");
                }
            }
        }
        "sync_database" => {
            if required(&doc, "database_id")?.as_i64()? < 1 {
                return err("database_id");
            }
            if required(&doc, "synced_nodes")?.as_i32()? < 1 {
                return err("synced_nodes");
            }
        }
        "describe_node" => check_node_reply(&doc)?,
        "join" | "promote" | "leave" | "remove_node" | "replace_node" | "finalize" => {
            let epoch = required(&doc, "epoch")?.as_i64()?;
            let seq = required(&doc, "state_seq")?.as_i64()?;
            if epoch < 0 || seq < 0 {
                return err("epoch and state_seq are 0 or more");
            }
            let result = required(&doc, "result")?.as_str()?;
            if result.is_empty() || result.len() > 512 || result.chars().any(|c| c.is_control()) {
                return err("result is one line of 1 to 512 bytes");
            }
        }
        "seeding_status" => {
            for item in required(&doc, "rows")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(
                    &d,
                    &[
                        "database",
                        "slot",
                        "state",
                        "source",
                        "bytes_done",
                        "bytes_known",
                        "entries",
                        "idle_ms",
                        "refusal",
                    ],
                )?;
                let db = d.get("database").ok_or("row needs database")?.as_str()?;
                if db.is_empty() || db.len() > 1021 {
                    return err("row database");
                }
                let slot = d.get("slot").ok_or("row needs slot")?.as_i32()?;
                if !(0..8192).contains(&slot) {
                    return err("row slot out of range");
                }
                let state = d.get("state").ok_or("row needs state")?.as_str()?;
                if !matches!(
                    state,
                    "placing" | "seeding" | "stalled" | "ready" | "retired" | "retiring"
                ) {
                    return err(format!("row state {state:?} is not a known seeding state"));
                }
                for k in ["bytes_done", "bytes_known", "entries", "idle_ms"] {
                    if let Some(e) = d.get(k) {
                        if e.as_i64()? < 0 {
                            return err("row counter is negative");
                        }
                    }
                }
            }
            check_more_cursor(&doc)?;
        }
        "seeding_retry" | "seeding_forget" => {
            check_admin_name("database", required(&doc, "database")?.as_str()?)?;
            let slot = required(&doc, "slot")?.as_i32()?;
            if !(0..8192).contains(&slot) {
                return err("slot out of range");
            }
        }
        "upgrade_status" => {
            let cv = required(&doc, "cluster_version")?.as_i32()?;
            if !(1..=255).contains(&cv) {
                return err("cluster_version is 1 to 255");
            }
            let nv = doc
                .get("next_version")
                .map(|e| e.as_i32())
                .transpose()?
                .unwrap_or(0);
            if nv != 0 && (nv <= cv || nv > 255) {
                return err(format!(
                    "next_version {nv} is not above cluster_version {cv}"
                ));
            }
            let common = doc
                .get("common_version")
                .map(|e| e.as_i32())
                .transpose()?
                .unwrap_or(0);
            if common != 0 && (common < cv || (nv != 0 && common > nv)) {
                return err("common_version is outside cluster_version..next_version");
            }
            let omitted = required(&doc, "omitted")?.as_i32()?;
            let ready = required(&doc, "ready")?.as_i32()?;
            let total = required(&doc, "total")?.as_i32()?;
            if omitted < 0
                || ready < 0
                || ready > total
                || total as i64
                    != (required(&doc, "members")?.as_array()?.len() as i64 + omitted as i64)
            {
                return err("upgrade_status counts do not add up");
            }
            let mut seen = std::collections::HashSet::new();
            for item in required(&doc, "members")?.as_array_canonical()? {
                let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                rawdoc::check_member_order(
                    &d,
                    &["node_id", "build", "min", "max", "ready", "reason"],
                )?;
                let id = d.get("node_id").ok_or("member needs node_id")?.as_str()?;
                check_role_node_text("node_id", id)?;
                if !seen.insert(id.to_string()) {
                    return err("upgrade_status lists a node twice");
                }
                let min = d.get("min").ok_or("member needs min")?.as_i32()?;
                let max = d.get("max").ok_or("member needs max")?.as_i32()?;
                if !(0..=255).contains(&min) || !(0..=255).contains(&max) {
                    return err("member versions out of range");
                }
                let _ = d.get("build").ok_or("member needs build")?.as_str()?;
                let _ = d.get("ready").ok_or("member needs ready")?.as_bool()?;
                let _ = d.get("reason").ok_or("member needs reason")?.as_str()?;
            }
        }
        "alter_cluster" => {
            let _ = required(&doc, "node_id")?.as_str()?;
            if required(&doc, "state_seq")?.as_i64()? < 1 {
                return err("state_seq is 1 or more");
            }
            let settings = required(&doc, "settings")?.as_array_canonical()?;
            if settings.len() != 1 {
                return err("alter_cluster reply holds one settings row, stale_reads");
            }
            let d = rawdoc::parse(settings[0].as_document_bytes()?).map_err(|e| e.to_string())?;
            rawdoc::check_member_order(&d, &["key", "value", "was", "default", "source"])?;
            if d.get("key").ok_or("row needs key")?.as_str()? != "stale_reads" {
                return err("settings row key is stale_reads");
            }
            let value = d.get("value").ok_or("row needs value")?.as_bool()?;
            let _ = d.get("was").ok_or("row needs was")?.as_bool()?;
            let default = d.get("default").ok_or("row needs default")?.as_bool()?;
            let source = d.get("source").ok_or("row needs source")?.as_str()?;
            let want = if value != default { "set" } else { "default" };
            if source != want {
                return err("settings row source does not match value/default");
            }
        }
        "dump_open" => {
            let (sub, bytes) = required(&doc, "snapshot")?.as_binary()?;
            if sub != 0 || bytes.len() != 16 || bytes.iter().all(|&b| b == 0) {
                return err("dump_open snapshot is 16 non-zero bytes");
            }
            if required(&doc, "snapshot_epoch")?.as_i64()? < 0 {
                return err("snapshot_epoch is negative");
            }
            if required(&doc, "nodes")?.as_i32()? < 1 {
                return err("nodes is 1 or more");
            }
            if required(&doc, "expires_ms")?.as_i64()? < 0 {
                return err("expires_ms is negative");
            }
            if required(&doc, "idle_ms")?.as_i32()? < 1 {
                return err("idle_ms is 1 or more");
            }
        }
        "dump_keepalive" => {
            if required(&doc, "nodes")?.as_i32()? < 1 {
                return err("nodes is 1 or more");
            }
            if required(&doc, "expires_ms")?.as_i64()? < 0 {
                return err("expires_ms is negative");
            }
        }
        "dump_close" => {
            if required(&doc, "nodes")?.as_i32()? < 0 {
                return err("nodes is 0 or more");
            }
        }
        "create_user" | "alter_user" | "drop_user" | "grant_role" | "revoke_role" => {
            check_user_text("name", required(&doc, "name")?.as_str()?)?;
            if required(&doc, "revision")?.as_i64()? < 0 {
                return err("revision is negative");
            }
            let result = required(&doc, "result")?.as_str()?;
            if result.is_empty() || result.len() > 512 || result.chars().any(|c| c.is_control()) {
                return err("result is one line of 1 to 512 bytes");
            }
        }
        "show_users" => {
            if required(&doc, "revision")?.as_i64()? < 0 {
                return err("revision is negative");
            }
            if required(&doc, "user_drop_seq")?.as_i64()? < 0 {
                return err("user_drop_seq is negative");
            }
            for item in required(&doc, "users")?.as_array_canonical()? {
                check_user_row(&item)?;
            }
        }
        "describe_user" => {
            if required(&doc, "user_drop_seq")?.as_i64()? < 0 {
                return err("user_drop_seq is negative");
            }
            check_user_row(required(&doc, "user")?)?;
        }
        _ => {}
    }
    Ok(RingAdminReply { raw: doc })
}

fn check_user_row(item: &RawEntry) -> Result<(), String> {
    let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
    rawdoc::check_member_order(
        &d,
        &[
            "name",
            "roles",
            "enabled",
            "login_generation",
            "created_ms",
            "password_changed_ms",
            "revision",
        ],
    )?;
    check_user_text("name", required(&d, "name")?.as_str()?)?;
    check_grants(required(&d, "roles")?)?;
    let _ = required(&d, "enabled")?.as_bool()?;
    for k in [
        "login_generation",
        "created_ms",
        "password_changed_ms",
        "revision",
    ] {
        if required(&d, k)?.as_i64()? < 0 {
            return err(format!("user {k} is negative"));
        }
    }
    Ok(())
}

fn check_more_cursor(doc: &RawDoc) -> Result<(), String> {
    let more = match doc.get("more") {
        None => false,
        Some(e) => {
            let b = e.as_bool()?;
            if !b {
                return err("more is written as false; it is absent unless true");
            }
            true
        }
    };
    let cursor = doc
        .get("cursor")
        .map(|e| -> Result<&[u8], String> {
            let (sub, b) = e.as_binary()?;
            if sub != 0 {
                return err("cursor is binary subtype 0");
            }
            Ok(b)
        })
        .transpose()?;
    if more != cursor.is_some() {
        return err("cursor is present exactly when more is true");
    }
    Ok(())
}

fn check_node_reply(doc: &RawDoc) -> Result<(), String> {
    let req = [
        "node_id",
        "version",
        "uptime_ms",
        "member_state",
        "members",
        "voters",
        "epoch",
        "leader",
        "default_rf",
        "serving",
        "state_range",
    ];
    for k in req {
        if doc.get(k).is_none() {
            return err(format!("describe_node reply lacks {k}"));
        }
    }
    let _ = required(doc, "node_id")?.as_str()?;
    let _ = required(doc, "version")?.as_str()?;
    if required(doc, "uptime_ms")?.as_i64()? < 0 {
        return err("uptime_ms is negative");
    }
    let _ = required(doc, "member_state")?.as_str()?;
    if required(doc, "members")?.as_i32()? < 0 {
        return err("members is negative");
    }
    if required(doc, "voters")?.as_i32()? < 0 {
        return err("voters is negative");
    }
    if required(doc, "epoch")?.as_i64()? < 0 {
        return err("epoch is negative");
    }
    let _ = required(doc, "leader")?.as_str()?;
    if required(doc, "default_rf")?.as_i32()? < 1 {
        return err("default_rf is 1 or more");
    }
    let serving = required(doc, "serving")?.as_str()?;
    if !matches!(
        serving,
        "ok" | "no_quorum"
            | "lease_lapsed"
            | "epoch_behind"
            | "replaying"
            | "diverged"
            | "stopping"
    ) {
        return err("serving is not a known state");
    }
    let _ = required(doc, "state_range")?.as_str()?;
    if let Some(cu) = doc.get("catch_up") {
        let d = rawdoc::parse(cu.as_document_bytes()?).map_err(|e| e.to_string())?;
        rawdoc::check_member_order(&d, &["pairs_behind", "held", "seeding", "checked"])?;
        for k in ["pairs_behind", "held", "seeding"] {
            let v = required(&d, k)?.as_i64()?;
            if v < 0 {
                return err("catch_up count is negative");
            }
        }
        let _ = required(&d, "checked")?.as_bool()?;
    }
    if let Some(st) = doc.get("stale_reads") {
        if !st.as_bool()? {
            return err("stale_reads is written as false; it is absent unless true");
        }
    }
    if let Some(cv) = doc.get("cluster_version") {
        let v = cv.as_i32()?;
        if !(0..=255).contains(&v) {
            return err("cluster_version is 0 to 255");
        }
    }
    if let Some(h) = doc.get("host") {
        let d = rawdoc::parse(h.as_document_bytes()?).map_err(|e| e.to_string())?;
        rawdoc::check_member_order(
            &d,
            &[
                "cpus",
                "host_cpus",
                "load_1",
                "load_5",
                "load_15",
                "mem_used",
                "mem_total",
                "mem_source",
                "process_used",
                "process_limit",
            ],
        )?;
        let _ = required(&d, "cpus")?.as_i32()?;
    }
    Ok(())
}

pub fn encode_ring_admin_reply(reply: &RingAdminReply) -> Result<Vec<u8>, String> {
    let bytes = reply.raw.encode();
    decode_ring_admin_reply(&bytes)?;
    Ok(bytes)
}
