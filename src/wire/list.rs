// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_LIST and RING_COUNT request documents.

use super::keyed::{self, ExpandSpec, ReadOptions};
use crate::rawdoc::{self, RawDoc, RawEntry};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RingListRequest {
    pub database: String,
    pub bucket: String,
    pub filter: Option<Vec<u8>>,
    pub fields: Option<Vec<String>>,
    pub limit: Option<i32>,
    pub cursor: Option<Vec<u8>>,
    pub epoch: Option<i64>,
    pub options: ReadOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RingCountRequest {
    pub database: String,
    pub bucket: String,
    pub filter: Option<Vec<u8>>,
}

pub fn decode_ring_list(raw: &[u8]) -> Result<RingListRequest, String> {
    if raw.len() > (1 << 20) + 2 * 1021 + 2059 + 64 * 263 + 4096 {
        return Err("a list request is too large".into());
    }
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("a list request is not a valid BSON document: {e}"))?;
    rawdoc::check_member_order(
        &doc,
        &[
            "database", "bucket", "filter", "fields", "limit", "cursor", "epoch", "local",
            "expand", "snapshot",
        ],
    )?;
    let mut req = RingListRequest::default();
    for e in &doc.entries {
        match e.key.as_str() {
            "database" => req.database = e.as_str()?.to_string(),
            "bucket" => req.bucket = e.as_str()?.to_string(),
            "filter" => {
                let f = e.as_document_bytes()?.to_vec();
                keyed::validate_bson_doc(&f, 4, "filter")?;
                req.filter = Some(f);
            }
            "fields" => {
                let items = e.as_array_canonical()?;
                if items.is_empty() {
                    return Err("fields is empty".into());
                }
                let mut names = Vec::new();
                for item in items {
                    if item.kind != 0x02 {
                        return Err(format!(
                            "fields must hold strings and element is a type 0x{:02x}",
                            item.kind
                        ));
                    }
                    names.push(item.as_str()?.to_string());
                }
                keyed::check_field_names("fields", &names)?;
                req.fields = Some(names);
            }
            "limit" => req.limit = Some(e.as_i32()?),
            "cursor" => {
                let (subtype, bytes) = e.as_binary()?;
                if subtype != 0 {
                    return Err("cursor is binary subtype 0".into());
                }
                if bytes.len() > keyed::MAX_AFTER {
                    return Err("the list cursor is above 2059 bytes".into());
                }
                req.cursor = Some(bytes.to_vec());
            }
            "epoch" => {
                let v = e.as_i64()?;
                if v < 0 {
                    return Err("epoch is negative".into());
                }
                if v != 0 {
                    req.epoch = Some(v);
                } else {
                    return Err("a list request writes epoch 0; omit it".into());
                }
            }
            "local" => {
                if !e.as_bool()? {
                    return Err("local is written as false; it is absent unless true".into());
                }
                req.options.local = true;
            }
            "expand" => req.options.expand = decode_expand(e)?,
            "snapshot" => {
                let opts = super::keyed::decode_read_options(&{
                    let mut t = Vec::new();
                    let mut single = RawDoc {
                        entries: vec![e.clone()],
                    }
                    .encode();
                    t.extend_from_slice(&(single.len() as u16).to_be_bytes());
                    t.append(&mut single);
                    t
                })?;
                req.options.snapshot = opts.0.snapshot;
            }
            _ => unreachable!(),
        }
    }
    keyed::check_name("database", &req.database)?;
    keyed::check_name("bucket", &req.bucket)?;
    check_options(&req.options)?;
    Ok(req)
}

pub fn decode_expand(e: &RawEntry) -> Result<Vec<ExpandSpec>, String> {
    let mut specs = Vec::new();
    for item in e.as_array_canonical()? {
        let idoc = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
        rawdoc::check_member_order(&idoc, &["field", "database", "bucket", "fields", "where"])?;
        let mut spec = ExpandSpec::default();
        for f in &idoc.entries {
            match f.key.as_str() {
                "field" => spec.field = Some(f.as_str()?.to_string()),
                "database" => spec.database = Some(f.as_str()?.to_string()),
                "bucket" => spec.bucket = Some(f.as_str()?.to_string()),
                "fields" => {
                    let arr = f.as_array_canonical()?;
                    if arr.is_empty() {
                        return Err("expand[].fields is empty".into());
                    }
                    let mut names = Vec::new();
                    for n in arr {
                        names.push(n.as_str()?.to_string());
                    }
                    keyed::check_field_names("expand[].fields", &names)?;
                    spec.fields = Some(names);
                }
                "where" => {
                    let w = f.as_document_bytes()?.to_vec();
                    keyed::validate_bson_doc(&w, 4, "filter")?;
                    spec.where_raw = Some(w);
                }
                _ => unreachable!(),
            }
        }
        specs.push(spec);
    }
    Ok(specs)
}

fn check_options(o: &ReadOptions) -> Result<(), String> {
    // Reuse the same rules as the keyed trailer by encoding and validating through it.
    let bytes = keyed::encode_read_options(o)?;
    let _ = bytes;
    Ok(())
}

pub fn encode_ring_list(req: &RingListRequest) -> Result<Vec<u8>, String> {
    keyed::check_name("database", &req.database)?;
    keyed::check_name("bucket", &req.bucket)?;
    if let Some(f) = &req.filter {
        keyed::validate_bson_doc(f, 4, "filter")?;
    }
    if let Some(fs) = &req.fields {
        keyed::check_field_names("fields", fs)?;
    }
    if let Some(c) = &req.cursor {
        if c.len() > keyed::MAX_AFTER {
            return Err("the list cursor is above 2059 bytes".into());
        }
    }
    if let Some(e) = req.epoch {
        if e < 0 {
            return Err("epoch is negative".into());
        }
    }
    keyed::check_read_options_public(&req.options)?;
    let mut entries = vec![
        RawEntry::string("database", &req.database),
        RawEntry::string("bucket", &req.bucket),
    ];
    if let Some(f) = &req.filter {
        entries.push(RawEntry::document("filter", f));
    }
    if let Some(fs) = &req.fields {
        let items = fs.iter().map(|s| RawEntry::string("item", s)).collect();
        entries.push(RawEntry::array("fields", items));
    }
    if let Some(l) = req.limit {
        entries.push(RawEntry::i32("limit", l));
    }
    if let Some(c) = &req.cursor {
        entries.push(RawEntry::binary("cursor", 0, c));
    }
    if let Some(e) = req.epoch {
        if e != 0 {
            entries.push(RawEntry::i64("epoch", e));
        }
    }
    append_options_entries(&mut entries, &req.options);
    Ok(RawDoc { entries }.encode())
}

fn append_options_entries(entries: &mut Vec<RawEntry>, o: &ReadOptions) {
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
}

pub fn decode_ring_count(raw: &[u8]) -> Result<RingCountRequest, String> {
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("a count request is not a valid BSON document: {e}"))?;
    rawdoc::check_member_order(&doc, &["database", "bucket", "filter"])
        .map_err(|e| format!("a count request: {e} (a count takes no limit)"))?;
    let mut req = RingCountRequest::default();
    for e in &doc.entries {
        match e.key.as_str() {
            "database" => req.database = e.as_str()?.to_string(),
            "bucket" => req.bucket = e.as_str()?.to_string(),
            "filter" => {
                let f = e.as_document_bytes()?.to_vec();
                keyed::validate_bson_doc(&f, 4, "filter")?;
                req.filter = Some(f);
            }
            _ => unreachable!(),
        }
    }
    keyed::check_name("database", &req.database)?;
    keyed::check_name("bucket", &req.bucket)?;
    Ok(req)
}

pub fn encode_ring_count(req: &RingCountRequest) -> Result<Vec<u8>, String> {
    keyed::check_name("database", &req.database)?;
    keyed::check_name("bucket", &req.bucket)?;
    if let Some(f) = &req.filter {
        keyed::validate_bson_doc(f, 4, "filter")?;
    }
    let mut entries = vec![
        RawEntry::string("database", &req.database),
        RawEntry::string("bucket", &req.bucket),
    ];
    if let Some(f) = &req.filter {
        entries.push(RawEntry::document("filter", f));
    }
    Ok(RawDoc { entries }.encode())
}
