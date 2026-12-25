// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Raw BSON document scanning and writing: keeps member order and exact value bytes so
//! strict ring codecs can re-encode a payload and compare byte for byte.

use crate::bson::{self, BsonError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    pub kind: u8,
    pub key: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawDoc {
    pub entries: Vec<RawEntry>,
}

pub fn le_i32(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
pub fn le_i64(b: &[u8]) -> i64 {
    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
pub fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
pub fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
pub fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Validate and parse a BSON document into ordered raw entries.
pub fn parse(bytes: &[u8]) -> Result<RawDoc, BsonError> {
    bson::decode_document(bytes)?;
    let len = le_i32(&bytes[..4]) as usize;
    scan_doc(&bytes[..len])
}

/// Parse a document whose top-level string `lenient_key` may hold bytes that are not
/// UTF-8. Every other member is validated as `parse` validates it. For an ERROR
/// payload, whose message the server builds from names it does not check.
pub fn parse_with_unchecked_string(bytes: &[u8], lenient_key: &str) -> Result<RawDoc, BsonError> {
    let cut = || BsonError::Decode("document_truncated".into());
    if bytes.len() < 5 || bytes[bytes.len() - 1] != 0 {
        return Err(cut());
    }
    if le_i32(&bytes[..4]) as i64 != bytes.len() as i64 {
        return Err(cut());
    }
    let doc = scan_doc(bytes)?;
    for entry in &doc.entries {
        if entry.key == lenient_key && entry.kind == 0x02 {
            entry.string_bytes().map_err(BsonError::Decode)?;
            continue;
        }
        let alone = RawDoc {
            entries: vec![entry.clone()],
        };
        bson::decode_document(&alone.encode())?;
    }
    Ok(doc)
}

fn scan_doc(bytes: &[u8]) -> Result<RawDoc, BsonError> {
    let mut entries = Vec::new();
    let mut pos = 4usize;
    let end = bytes.len() - 1;
    while pos < end {
        let kind = bytes[pos];
        pos += 1;
        let nul = bytes[pos..end]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| BsonError::Decode("key_unterminated".into()))?;
        let key = std::str::from_utf8(&bytes[pos..pos + nul])
            .map_err(|_| BsonError::Decode("invalid_utf8".into()))?
            .to_string();
        pos += nul + 1;
        let size = value_size(kind, &bytes[pos..end])?;
        entries.push(RawEntry {
            kind,
            key,
            value: bytes[pos..pos + size].to_vec(),
        });
        pos += size;
    }
    Ok(RawDoc { entries })
}

fn value_size(kind: u8, raw: &[u8]) -> Result<usize, BsonError> {
    let cut = || BsonError::Decode("element_truncated".into());
    let fixed = |n: usize| if raw.len() < n { Err(cut()) } else { Ok(n) };
    match kind {
        0x01 | 0x09 | 0x11 | 0x12 => fixed(8),
        0x10 => fixed(4),
        0x13 => fixed(16),
        0x07 => fixed(12),
        0x08 => fixed(1),
        0x06 | 0x0A | 0x7F | 0xFF => Ok(0),
        0x02 | 0x0D | 0x0E => {
            if raw.len() < 4 {
                return Err(cut());
            }
            let len = le_i32(raw);
            if len < 0 || (len as usize) + 4 > raw.len() {
                return Err(cut());
            }
            Ok(4 + len as usize)
        }
        0x05 => {
            if raw.len() < 5 {
                return Err(cut());
            }
            let len = le_i32(raw);
            if len < 0 || (len as usize) + 5 > raw.len() {
                return Err(cut());
            }
            Ok(5 + len as usize)
        }
        0x0C => {
            if raw.len() < 4 {
                return Err(cut());
            }
            let len = le_i32(raw);
            if len < 0 || (len as usize) + 16 > raw.len() {
                return Err(cut());
            }
            Ok(16 + len as usize)
        }
        0x0B => {
            let first = raw.iter().position(|&b| b == 0).ok_or_else(cut)?;
            let second = raw[first + 1..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(cut)?;
            Ok(first + 1 + second + 1)
        }
        0x03 | 0x04 => {
            if raw.len() < 4 {
                return Err(cut());
            }
            let len = le_i32(raw);
            if len < 5 || len as usize > raw.len() {
                return Err(cut());
            }
            Ok(len as usize)
        }
        0x0F => {
            if raw.len() < 4 {
                return Err(cut());
            }
            let len = le_i32(raw);
            if len < 14 || len as usize > raw.len() {
                return Err(cut());
            }
            Ok(len as usize)
        }
        other => Err(BsonError::Decode(format!("unknown_type 0x{other:02x}"))),
    }
}

impl RawDoc {
    pub fn get(&self, key: &str) -> Option<&RawEntry> {
        self.entries.iter().find(|e| e.key == key)
    }
    pub fn position(&self, key: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.key == key)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0, 0, 0, 0]);
        for e in &self.entries {
            out.push(e.kind);
            out.extend_from_slice(e.key.as_bytes());
            out.push(0);
            out.extend_from_slice(&e.value);
        }
        out.push(0);
        let len = out.len() as i32;
        out[..4].copy_from_slice(&len.to_le_bytes());
        out
    }
}

impl RawEntry {
    pub fn new(kind: u8, key: &str, value: Vec<u8>) -> Self {
        RawEntry {
            kind,
            key: key.to_string(),
            value,
        }
    }
    pub fn string(key: &str, s: &str) -> Self {
        let mut v = Vec::new();
        push_string(&mut v, s);
        RawEntry::new(0x02, key, v)
    }
    pub fn bool(key: &str, b: bool) -> Self {
        RawEntry::new(0x08, key, vec![if b { 1 } else { 0 }])
    }
    pub fn i32(key: &str, n: i32) -> Self {
        RawEntry::new(0x10, key, n.to_le_bytes().to_vec())
    }
    pub fn i64(key: &str, n: i64) -> Self {
        RawEntry::new(0x12, key, n.to_le_bytes().to_vec())
    }
    pub fn binary(key: &str, subtype: u8, bytes: &[u8]) -> Self {
        let mut v = Vec::with_capacity(5 + bytes.len());
        v.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
        v.push(subtype);
        v.extend_from_slice(bytes);
        RawEntry::new(0x05, key, v)
    }
    pub fn document(key: &str, raw: &[u8]) -> Self {
        RawEntry::new(0x03, key, raw.to_vec())
    }
    pub fn array(key: &str, items: Vec<RawEntry>) -> Self {
        let mut doc = RawDoc {
            entries: Vec::new(),
        };
        for (i, mut e) in items.into_iter().enumerate() {
            e.key = i.to_string();
            doc.entries.push(e);
        }
        RawEntry::new(0x04, key, doc.encode())
    }
    /// The bytes of a string member, which need not be UTF-8.
    pub fn string_bytes(&self) -> Result<&[u8], String> {
        if self.kind != 0x02 {
            return Err(format!("{} is not a string", self.key));
        }
        if self.value.len() < 5 {
            return Err(format!("{} is not a valid string", self.key));
        }
        let len = le_i32(&self.value);
        if len < 1 || self.value.len() as i64 != len as i64 + 4 || self.value.last() != Some(&0) {
            return Err(format!("{} is not a valid string", self.key));
        }
        Ok(&self.value[4..self.value.len() - 1])
    }
    pub fn as_str(&self) -> Result<&str, String> {
        if self.kind != 0x02 {
            return Err(format!("{} is not a string", self.key));
        }
        let len = le_i32(&self.value) as usize;
        if self.value.len() != len + 4 || self.value.last() != Some(&0) {
            return Err(format!("{} is not a valid string", self.key));
        }
        std::str::from_utf8(&self.value[4..self.value.len() - 1])
            .map_err(|_| format!("{} is not UTF-8", self.key))
    }
    pub fn as_i32(&self) -> Result<i32, String> {
        if self.kind != 0x10 || self.value.len() != 4 {
            return Err(format!("{} is not an int32", self.key));
        }
        Ok(le_i32(&self.value))
    }
    pub fn as_i64(&self) -> Result<i64, String> {
        if self.kind != 0x12 || self.value.len() != 8 {
            return Err(format!("{} is not an int64", self.key));
        }
        Ok(le_i64(&self.value))
    }
    pub fn any_i64(&self) -> Result<i64, String> {
        match self.kind {
            0x10 if self.value.len() == 4 => Ok(le_i32(&self.value) as i64),
            0x12 if self.value.len() == 8 => Ok(le_i64(&self.value)),
            _ => Err(format!("{} is not an integer", self.key)),
        }
    }
    pub fn as_bool(&self) -> Result<bool, String> {
        if self.kind != 0x08 || self.value.len() != 1 {
            return Err(format!("{} is not a boolean", self.key));
        }
        match self.value[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(format!("{} is not a boolean", self.key)),
        }
    }
    pub fn as_f64(&self) -> Result<f64, String> {
        if self.kind != 0x01 || self.value.len() != 8 {
            return Err(format!("{} is not a double", self.key));
        }
        let bits = u64::from_le_bytes(self.value[..8].try_into().unwrap());
        Ok(f64::from_bits(bits))
    }
    pub fn as_binary(&self) -> Result<(u8, &[u8]), String> {
        if self.kind != 0x05 || self.value.len() < 5 {
            return Err(format!("{} is not binary", self.key));
        }
        let len = le_i32(&self.value);
        if len < 0 || self.value.len() != 5 + len as usize {
            return Err(format!("{} is not valid binary", self.key));
        }
        let subtype = self.value[4];
        let bytes = &self.value[5..];
        if subtype == 2 {
            if bytes.len() < 4 || le_i32(bytes) != (bytes.len() - 4) as i32 {
                return Err(format!("{} is not valid binary subtype 2", self.key));
            }
            return Ok((subtype, &bytes[4..]));
        }
        Ok((subtype, bytes))
    }
    pub fn as_document_bytes(&self) -> Result<&[u8], String> {
        if self.kind != 0x03 {
            return Err(format!("{} is not a document", self.key));
        }
        Ok(&self.value)
    }
    pub fn as_array(&self) -> Result<Vec<RawEntry>, String> {
        if self.kind != 0x04 {
            return Err(format!("{} is not an array", self.key));
        }
        let doc =
            parse(&self.value).map_err(|e| format!("{} is not a valid array: {e}", self.key))?;
        Ok(doc.entries)
    }
    pub fn as_array_canonical(&self) -> Result<Vec<RawEntry>, String> {
        let items = self.as_array()?;
        for (i, item) in items.iter().enumerate() {
            if item.key != i.to_string() {
                return Err(format!(
                    "array {} has index key {:?} at position {i}",
                    self.key, item.key
                ));
            }
        }
        Ok(items)
    }
    pub fn as_string_array(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for e in self.as_array()? {
            out.push(e.as_str()?.to_string());
        }
        Ok(out)
    }
}

pub fn push_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

/// Check that a document's keys are exactly `allowed` in the given order, each at most
/// once, and no other key appears. Returns the positions of present keys in allowed order.
pub fn check_member_order<'a>(
    doc: &'a RawDoc,
    allowed: &[&str],
) -> Result<Vec<(String, &'a RawEntry)>, String> {
    let mut last = 0usize;
    let mut result = Vec::new();
    for e in &doc.entries {
        let pos = allowed
            .iter()
            .position(|a| *a == e.key)
            .ok_or_else(|| format!("unexpected member {:?}", e.key))?;
        if pos < last {
            return Err(format!("member {:?} is out of order", e.key));
        }
        last = pos + 1;
        result.push((e.key.clone(), e));
    }
    Ok(result)
}

/// Validate and parse an array of grant documents `{role, db}` in canonical order.
pub fn parse_grants(entry: &RawEntry) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for item in entry.as_array()? {
        let doc = parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
        check_member_order(&doc, &["role", "db"])?;
        let role = doc
            .get("role")
            .ok_or_else(|| "grant lacks role".to_string())?
            .as_str()?
            .to_string();
        let db = doc
            .get("db")
            .ok_or_else(|| "grant lacks db".to_string())?
            .as_str()?
            .to_string();
        out.push((role, db));
    }
    Ok(out)
}

pub fn grants_to_entry(key: &str, grants: &[(String, String)]) -> RawEntry {
    let items = grants
        .iter()
        .map(|(role, db)| {
            let d = RawDoc {
                entries: vec![RawEntry::string("role", role), RawEntry::string("db", db)],
            };
            RawEntry::document("item", &d.encode())
        })
        .collect();
    RawEntry::array(key, items)
}
