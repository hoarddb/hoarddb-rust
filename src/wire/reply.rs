// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_REPLY payloads and RING_BATCH answers.

use super::error::{decode_ring_error, encode_ring_error, RingError};
use crate::rawdoc::{self, RawDoc, RawEntry};

#[derive(Debug, Clone, PartialEq)]
pub enum RingAnswer {
    Reply(Box<RingReply>),
    Error(RingError),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RingReply {
    pub write_outcome: Option<String>,
    pub copies_confirmed: Option<i32>,
    pub served_by: Option<String>,
    pub position: Option<String>,
    pub id: Option<RawEntry>,
    pub found: Option<bool>,
    pub elements: Vec<Vec<u8>>,
    pub keys: Vec<String>,
    pub priorities: Vec<i64>,
    pub scores: Vec<f64>,
    pub scanned: Option<i32>,
    pub skipped: Option<i32>,
    pub entries: Option<Vec<u8>>,
    pub lease: Option<Vec<u8>>,
    pub count: Option<i64>,
    pub more: bool,
    pub cursor: Option<Vec<u8>>,
    pub deduped: bool,
    pub reason: Option<String>,
    pub guard_field: Option<String>,
    pub document: Option<Vec<u8>>,
    pub document_truncated: bool,
    pub epoch: Option<i64>,
    pub state_seq: Option<i64>,
    pub outcome: Option<String>,
    pub answers: Vec<RingAnswer>,
    pub expanded: Vec<Vec<u8>>,
    pub expand_filtered: Option<i32>,
    pub served_from: Option<String>,
    pub aggregate: Option<Vec<u8>>,
}

pub const REPLY_MEMBERS: &[&str] = &[
    "write_outcome",
    "copies_confirmed",
    "served_by",
    "position",
    "id",
    "found",
    "elements",
    "keys",
    "priorities",
    "scores",
    "scanned",
    "skipped",
    "entries",
    "lease",
    "count",
    "more",
    "cursor",
    "deduped",
    "reason",
    "guard_field",
    "document",
    "document_truncated",
    "epoch",
    "state_seq",
    "outcome",
    "answers",
    "expanded",
    "expand_filtered",
    "served_from",
    "aggregate",
];

fn refuse<T>(msg: impl Into<String>) -> Result<T, RingError> {
    Err(RingError {
        code: 4,
        message: msg.into(),
        write_outcome: None,
        detail_raw: None,
        display: String::new(),
    })
}
fn bad(msg: &str) -> RingError {
    RingError {
        code: 4,
        message: msg.to_string(),
        write_outcome: None,
        detail_raw: None,
        display: String::new(),
    }
}

fn read_bin(entry: &RawEntry) -> Result<Vec<u8>, RingError> {
    let (subtype, bytes) = entry.as_binary().map_err(|m: String| bad(&m))?;
    if subtype != 0 {
        return refuse(format!(
            "{} is binary subtype {subtype}, want subtype 0",
            entry.key
        ));
    }
    Ok(bytes.to_vec())
}

fn read_bin_array(entry: &RawEntry) -> Result<Vec<Vec<u8>>, RingError> {
    let mut out = Vec::new();
    for item in entry.as_array_canonical().map_err(|m: String| bad(&m))? {
        out.push(read_bin(&item)?);
    }
    Ok(out)
}

/// Strict decode of one RING_REPLY document.
pub fn decode_ring_reply(raw: &[u8]) -> Result<RingReply, RingError> {
    decode_reply(raw, false)
}

/// `inside_batch` is true for the reply of one batch answer. Such a reply is refused
/// for carrying `outcome` or `answers` before any of its members is decoded, so a
/// reply nested a thousand levels deep costs one level of stack, not a thousand.
fn decode_reply(raw: &[u8], inside_batch: bool) -> Result<RingReply, RingError> {
    if raw.is_empty() {
        // An empty reply document? BSON empty doc is 5 bytes 05 00 00 00 00.
        return refuse("a ring reply is not a valid BSON document");
    }
    let doc = rawdoc::parse(raw)
        .map_err(|e| bad(&format!("a ring reply is not a valid BSON document: {e}")))?;
    let ordered = rawdoc::check_member_order(&doc, REPLY_MEMBERS)
        .map_err(|e| bad(&format!("a ring reply: {e}")))?;
    if inside_batch
        && ordered
            .iter()
            .any(|(key, _)| key == "outcome" || key == "answers")
    {
        return refuse("a batch answer is itself a batch reply; a batch does not nest");
    }
    let mut reply = RingReply::default();
    for (key, entry) in ordered {
        match key.as_str() {
            "write_outcome" => {
                let s = entry.as_str().map_err(|m: String| bad(&m))?.to_string();
                if !matches!(
                    s.as_str(),
                    "applied" | "applied_degraded" | "not_applied" | "unknown"
                ) {
                    return refuse(format!("write_outcome {s:?} is not a valid outcome"));
                }
                reply.write_outcome = Some(s);
            }
            "copies_confirmed" => {
                reply.copies_confirmed = Some(entry.as_i32().map_err(|m: String| bad(&m))?)
            }
            "served_by" => {
                reply.served_by = Some(entry.as_str().map_err(|m: String| bad(&m))?.to_string())
            }
            "position" => {
                let s = entry.as_str().map_err(|m: String| bad(&m))?.to_string();
                check_position(&s)?;
                reply.position = Some(s);
            }
            "id" => {
                if entry.kind == 0 || entry.value.is_empty() {
                    return refuse("id has no value bytes");
                }
                reply.id = Some(entry.clone());
            }
            "found" => reply.found = Some(entry.as_bool().map_err(|m: String| bad(&m))?),
            "elements" => reply.elements = read_bin_array(entry)?,
            "keys" => reply.keys = entry.as_string_array().map_err(|m: String| bad(&m))?,
            "priorities" => {
                let mut out = Vec::new();
                for item in entry.as_array_canonical().map_err(|m: String| bad(&m))? {
                    out.push(item.as_i64().map_err(|m: String| bad(&m))?);
                }
                reply.priorities = out;
            }
            "scores" => {
                let mut out = Vec::new();
                for item in entry.as_array_canonical().map_err(|m: String| bad(&m))? {
                    out.push(item.as_f64().map_err(|m: String| bad(&m))?);
                }
                reply.scores = out;
            }
            "scanned" => reply.scanned = Some(entry.as_i32().map_err(|m: String| bad(&m))?),
            "skipped" => reply.skipped = Some(entry.as_i32().map_err(|m: String| bad(&m))?),
            "entries" => {
                let bytes = read_bin(entry)?;
                super::entries::decode_entries(&bytes).map_err(|e| bad(&e))?;
                reply.entries = Some(bytes);
            }
            "lease" => {
                let bytes = read_bin(entry)?;
                if bytes.len() != 16 {
                    return refuse(format!(
                        "lease is {} bytes and a lease id is 16",
                        bytes.len()
                    ));
                }
                reply.lease = Some(bytes);
            }
            "count" => reply.count = Some(entry.as_i64().map_err(|m: String| bad(&m))?),
            "more" => {
                let b = entry.as_bool().map_err(|m: String| bad(&m))?;
                if !b {
                    return refuse("more is written as false; it is absent unless true");
                }
                reply.more = true;
            }
            "cursor" => reply.cursor = Some(read_bin(entry)?),
            "deduped" => {
                let b = entry.as_bool().map_err(|m: String| bad(&m))?;
                if !b {
                    return refuse("deduped is written as false; it is absent unless true");
                }
                reply.deduped = true;
            }
            "reason" => {
                reply.reason = Some(entry.as_str().map_err(|m: String| bad(&m))?.to_string())
            }
            "guard_field" => {
                reply.guard_field = Some(entry.as_str().map_err(|m: String| bad(&m))?.to_string())
            }
            "document" => reply.document = Some(read_bin(entry)?),
            "document_truncated" => {
                let b = entry.as_bool().map_err(|m: String| bad(&m))?;
                if !b {
                    return refuse(
                        "document_truncated is written as false; it is absent unless true",
                    );
                }
                reply.document_truncated = true;
            }
            "epoch" => reply.epoch = Some(entry.as_i64().map_err(|m: String| bad(&m))?),
            "state_seq" => reply.state_seq = Some(entry.as_i64().map_err(|m: String| bad(&m))?),
            "outcome" => {
                let s = entry.as_str().map_err(|m: String| bad(&m))?.to_string();
                if !matches!(s.as_str(), "ok" | "partial") {
                    return refuse(format!("batch outcome {s:?} is not ok or partial"));
                }
                reply.outcome = Some(s);
            }
            "answers" => {
                let mut answers = Vec::new();
                for item in entry.as_array_canonical().map_err(|m: String| bad(&m))? {
                    if item.kind != 0x03 {
                        return refuse("a batch answer is a document");
                    }
                    let adoc = rawdoc::parse(&item.value).map_err(|e| bad(&e.to_string()))?;
                    let ordered = rawdoc::check_member_order(&adoc, &["reply", "error"])
                        .map_err(|_| bad("a batch answer has exactly one of reply and error"))?;
                    if ordered.len() != 1 {
                        return refuse("a batch answer is a reply or an error, exactly one");
                    }
                    let (k, e) = &ordered[0];
                    let bytes = read_bin(e)?;
                    if k == "reply" {
                        let inner = decode_reply(&bytes, true)?;
                        answers.push(RingAnswer::Reply(Box::new(inner)));
                    } else {
                        answers.push(RingAnswer::Error(decode_ring_error(&bytes)?));
                    }
                }
                reply.answers = answers;
            }
            "expanded" => {
                let mut out = Vec::new();
                for item in entry.as_array_canonical().map_err(|m: String| bad(&m))? {
                    let bytes = read_bin(&item)?;
                    crate::bson::decode_document(&bytes)
                        .map_err(|e| bad(&format!("expanded document is not valid BSON: {e}")))?;
                    out.push(bytes);
                }
                reply.expanded = out;
            }
            "expand_filtered" => {
                reply.expand_filtered = Some(entry.as_i32().map_err(|m: String| bad(&m))?)
            }
            "served_from" => {
                let s = entry.as_str().map_err(|m: String| bad(&m))?.to_string();
                if !matches!(s.as_str(), "local" | "owner") {
                    return refuse(format!("served_from {s:?} is not local or owner"));
                }
                reply.served_from = Some(s);
            }
            "aggregate" => {
                let bytes = read_bin(entry)?;
                crate::bson::decode_document(&bytes)
                    .map_err(|e| bad(&format!("aggregate is not valid BSON: {e}")))?;
                reply.aggregate = Some(bytes);
            }
            _ => unreachable!(),
        }
    }
    check_reply(&reply)?;
    Ok(reply)
}

fn check_position(s: &str) -> Result<(), RingError> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| bad(&format!("position {s:?} is not epoch:seq")))?;
    let parse = |x: &str| -> bool {
        !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()) && (!x.starts_with('0') || x == "0")
    };
    if !parse(a) || !parse(b) {
        return refuse(format!("position {s:?} is not epoch:seq in plain decimal"));
    }
    Ok(())
}

fn check_reply(reply: &RingReply) -> Result<(), RingError> {
    // Batch members.
    let has_outcome = reply.outcome.is_some();
    let has_answers = !reply.answers.is_empty();
    if has_outcome || has_answers {
        if !has_answers || !has_outcome {
            return refuse("a batch reply carries both outcome and 1 to 255 answers");
        }
        if reply.answers.len() > 255 {
            return refuse("a batch reply carries at most 255 answers");
        }
        let refused = reply
            .answers
            .iter()
            .any(|a| matches!(a, RingAnswer::Error(_)));
        let want = if refused { "partial" } else { "ok" };
        if reply.outcome.as_deref() != Some(want) {
            return refuse(format!(
                "a batch reply with refused answers has outcome {want:?}"
            ));
        }
        let only_batch = reply.write_outcome.is_none()
            && reply.copies_confirmed.is_none()
            && reply.served_by.is_none()
            && reply.position.is_none()
            && reply.id.is_none()
            && reply.found.is_none()
            && reply.elements.is_empty()
            && reply.keys.is_empty()
            && reply.priorities.is_empty()
            && reply.scores.is_empty()
            && reply.scanned.is_none()
            && reply.skipped.is_none()
            && reply.entries.is_none()
            && reply.lease.is_none()
            && reply.count.is_none()
            && !reply.more
            && reply.cursor.is_none()
            && !reply.deduped
            && reply.reason.is_none()
            && reply.guard_field.is_none()
            && reply.document.is_none()
            && !reply.document_truncated
            && reply.expanded.is_empty()
            && reply.expand_filtered.is_none()
            && reply.served_from.is_none()
            && reply.aggregate.is_none();
        if !only_batch {
            return refuse(
                "a batch reply carries answers, epoch and state_seq and no member of a lone reply",
            );
        }
        return Ok(());
    }
    if reply.write_outcome.as_deref() == Some("not_applied") {
        if reply.reason.is_none() {
            return refuse("write_outcome not_applied carries no reason");
        }
        if reply.position.is_some() || reply.copies_confirmed.is_some() {
            return refuse("write_outcome not_applied carries a position or copies_confirmed");
        }
    } else if reply.reason.is_some() {
        return refuse("reason is set only with write_outcome not_applied");
    }
    if let Some(g) = &reply.guard_field {
        if reply.reason.is_none() {
            return refuse("guard_field is set with no reason");
        }
        if g.len() > 256 {
            return refuse("guard_field is above 256 bytes");
        }
    }
    if let Some(c) = reply.copies_confirmed {
        if c < 0 {
            return refuse("copies_confirmed is negative");
        }
    }
    if let Some(s) = &reply.served_by {
        if s.len() > 256 {
            return refuse("served_by is above 256 bytes");
        }
    }
    if let Some(d) = &reply.document {
        match reply.write_outcome.as_deref() {
            Some("applied") | Some("applied_degraded") | Some("not_applied") | Some("unknown") => {}
            _ => return refuse("document is set on a reply that is not a write outcome"),
        }
        crate::bson::decode_document(d)
            .map_err(|e| bad(&format!("document is not valid BSON: {e}")))?;
    }
    if reply.document_truncated {
        if !reply.deduped {
            return refuse("document_truncated is set without deduped");
        }
        if reply.document.is_some() {
            return refuse("document_truncated is set with a document");
        }
    }
    if !reply.keys.is_empty() {
        if reply.keys.len() != reply.elements.len() {
            return refuse("keys is not parallel to elements");
        }
        for k in &reply.keys {
            if k.is_empty() || k.len() > 1024 {
                return refuse("a key is 1 to 1024 bytes");
            }
        }
    }
    if !reply.priorities.is_empty() && reply.priorities.len() != reply.keys.len() {
        return refuse("priorities is not parallel to keys");
    }
    if !reply.scores.is_empty() && reply.scores.len() != reply.elements.len() {
        return refuse("scores is not parallel to elements");
    }
    if reply.scanned.is_some() != reply.skipped.is_some() {
        return refuse("scanned and skipped go together");
    }
    if let Some(s) = reply.scanned {
        if s < 0 {
            return refuse("scanned is negative");
        }
    }
    if let Some(s) = reply.skipped {
        if s < 0 {
            return refuse("skipped is negative");
        }
    }
    if !reply.scores.is_empty() && reply.scanned.is_none() {
        return refuse("scores without scanned and skipped are not a nearest reply");
    }
    if reply.scanned.is_some() && reply.scores.len() != reply.elements.len() {
        return refuse("a nearest reply sends one score per element");
    }
    if let Some(c) = reply.count {
        if c < 0 {
            return refuse("count is negative");
        }
    }
    if let Some(c) = &reply.cursor {
        if c.len() > 2059 {
            return refuse("cursor is above 2059 bytes");
        }
    }
    if let Some(e) = reply.epoch {
        if e < 0 {
            return refuse("epoch is negative");
        }
    }
    if let Some(e) = reply.state_seq {
        if e < 0 {
            return refuse("state_seq is negative");
        }
    }
    if let Some(f) = reply.expand_filtered {
        if f < 0 {
            return refuse("expand_filtered is negative");
        }
    }
    Ok(())
}

fn push_double_array(entries: &mut Vec<RawEntry>, key: &str, values: &[f64]) {
    let items = values
        .iter()
        .map(|v| RawEntry::new(0x01, "item", v.to_bits().to_le_bytes().to_vec()))
        .collect();
    entries.push(RawEntry::array(key, items));
}

fn push_i64_array(entries: &mut Vec<RawEntry>, key: &str, values: &[i64]) {
    let items = values.iter().map(|v| RawEntry::i64("item", *v)).collect();
    entries.push(RawEntry::array(key, items));
}

fn push_string_array(entries: &mut Vec<RawEntry>, key: &str, values: &[String]) {
    let items = values.iter().map(|v| RawEntry::string("item", v)).collect();
    entries.push(RawEntry::array(key, items));
}

/// Encode a RING_REPLY in its canonical member order.
pub fn encode_ring_reply(reply: &RingReply) -> Result<Vec<u8>, RingError> {
    check_reply(reply)?;
    let mut e: Vec<RawEntry> = Vec::new();
    if let Some(v) = &reply.write_outcome {
        e.push(RawEntry::string("write_outcome", v));
    }
    if let Some(v) = reply.copies_confirmed {
        e.push(RawEntry::i32("copies_confirmed", v));
    }
    if let Some(v) = &reply.served_by {
        e.push(RawEntry::string("served_by", v));
    }
    if let Some(v) = &reply.position {
        e.push(RawEntry::string("position", v));
    }
    if let Some(v) = &reply.id {
        e.push(RawEntry::new(v.kind, "id", v.value.clone()));
    }
    if let Some(v) = reply.found {
        e.push(RawEntry::bool("found", v));
    }
    if !reply.elements.is_empty() {
        let items = reply
            .elements
            .iter()
            .map(|b| RawEntry::binary("item", 0, b))
            .collect();
        e.push(RawEntry::array("elements", items));
    }
    if !reply.keys.is_empty() {
        push_string_array(&mut e, "keys", &reply.keys);
    }
    if !reply.priorities.is_empty() {
        push_i64_array(&mut e, "priorities", &reply.priorities);
    }
    if !reply.scores.is_empty() {
        push_double_array(&mut e, "scores", &reply.scores);
    }
    if let Some(v) = reply.scanned {
        e.push(RawEntry::i32("scanned", v));
    }
    if let Some(v) = reply.skipped {
        e.push(RawEntry::i32("skipped", v));
    }
    if let Some(v) = &reply.entries {
        e.push(RawEntry::binary("entries", 0, v));
    }
    if let Some(v) = &reply.lease {
        e.push(RawEntry::binary("lease", 0, v));
    }
    if let Some(v) = reply.count {
        e.push(RawEntry::i64("count", v));
    }
    if reply.more {
        e.push(RawEntry::bool("more", true));
    }
    if let Some(v) = &reply.cursor {
        e.push(RawEntry::binary("cursor", 0, v));
    }
    if reply.deduped {
        e.push(RawEntry::bool("deduped", true));
    }
    if let Some(v) = &reply.reason {
        e.push(RawEntry::string("reason", v));
    }
    if let Some(v) = &reply.guard_field {
        e.push(RawEntry::string("guard_field", v));
    }
    if let Some(v) = &reply.document {
        e.push(RawEntry::binary("document", 0, v));
    }
    if reply.document_truncated {
        e.push(RawEntry::bool("document_truncated", true));
    }
    if let Some(v) = reply.epoch {
        e.push(RawEntry::i64("epoch", v));
    }
    if let Some(v) = reply.state_seq {
        e.push(RawEntry::i64("state_seq", v));
    }
    if let Some(v) = &reply.outcome {
        e.push(RawEntry::string("outcome", v));
    }
    if !reply.answers.is_empty() {
        let mut items = Vec::new();
        for a in &reply.answers {
            let doc = match a {
                RingAnswer::Reply(r) => {
                    let bytes = encode_ring_reply(r)?;
                    RawDoc {
                        entries: vec![RawEntry::binary("reply", 0, &bytes)],
                    }
                }
                RingAnswer::Error(err) => {
                    let bytes = encode_ring_error(err);
                    RawDoc {
                        entries: vec![RawEntry::binary("error", 0, &bytes)],
                    }
                }
            };
            items.push(RawEntry::document("item", &doc.encode()));
        }
        e.push(RawEntry::array("answers", items));
    }
    if !reply.expanded.is_empty() {
        let items = reply
            .expanded
            .iter()
            .map(|b| RawEntry::binary("item", 0, b))
            .collect();
        e.push(RawEntry::array("expanded", items));
    }
    if let Some(v) = reply.expand_filtered {
        e.push(RawEntry::i32("expand_filtered", v));
    }
    if let Some(v) = &reply.served_from {
        e.push(RawEntry::string("served_from", v));
    }
    if let Some(v) = &reply.aggregate {
        e.push(RawEntry::binary("aggregate", 0, v));
    }
    let bytes = RawDoc { entries: e }.encode();
    if bytes.len() > crate::frame::MAX_PAYLOAD {
        return refuse("a ring reply would exceed the frame limit");
    }
    Ok(bytes)
}
