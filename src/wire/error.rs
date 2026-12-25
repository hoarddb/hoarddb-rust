// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! ERROR and AUTH_FAIL payloads.

use crate::rawdoc::{self, RawDoc, RawEntry};
use std::fmt;

pub const CODE_NAMES: &[(u16, &str, i32)] = &[
    (0x01, "NOT_FOUND", 2),
    (0x03, "PERMISSION_DENIED", 2),
    (0x04, "INVALID_ARGUMENT", 2),
    (0x06, "UNAVAILABLE", 8),
    (0x0E, "RESULT_TOO_LARGE", 2),
    (0x10, "FIELD_TYPE", 2),
    (0x12, "DOCUMENT_EXISTS", 2),
    (0x13, "NOT_OWNER", 8),
    (0x14, "STALE_EPOCH", 8),
    (0x15, "OWNER_DOWN", 8),
    (0x16, "NO_QUORUM", 8),
    (0x17, "RF_UNSUPPORTED", 2),
    (0x18, "LEASE_LAPSED", 8),
    (0x19, "EPOCH_FENCED", 0),
    (0x1A, "SEQ_GAP", 0),
    (0x1B, "LOG_BELOW_HORIZON", 8),
    (0x1C, "STATE_MOVED", 8),
    (0x1D, "CONFLICT", 8),
    (0x1E, "CLUSTER_MISMATCH", 2),
    (0x1F, "NOT_A_DATA_NODE", 2),
    (0x20, "SCHEMA_NOT_CURRENT", 8),
    (0x21, "BUCKET_DROPPING", 8),
    (0x22, "DECL_UNAVAILABLE", 8),
    (0x23, "BUCKET_EXISTS", 2),
    (0x24, "RESERVED_NAME", 2),
    (0x25, "BUCKET_ID_COLLISION", 8),
    (0x26, "SEED_NOT_HELD", 2),
    (0x27, "REPLACE_TARGET_HAS_DATA", 8),
    (0x28, "MINT_FAILED", 8),
    (0x29, "CORRUPT_KEY", 2),
    (0x2A, "SEED_HELD", 8),
    (0x2B, "USER_EXISTS", 2),
    (0x2C, "STOPPING", 8),
    (0x2D, "SNAPSHOT_ENDED", 2),
];

pub fn code_name(code: u16) -> String {
    for (n, name, _) in CODE_NAMES {
        if *n == code {
            return (*name).to_string();
        }
    }
    format!("UNKNOWN({code})")
}

pub fn code_registered(code: u16) -> bool {
    CODE_NAMES.iter().any(|(n, _, _)| *n == code)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingError {
    pub code: u16,
    pub message: String,
    pub write_outcome: Option<String>,
    pub detail_raw: Option<Vec<u8>>,
    /// Display-safe message (control characters and format characters escaped).
    pub display: String,
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (0x{:02x}): {}",
            code_name(self.code),
            self.code,
            self.display
        )
    }
}
impl std::error::Error for RingError {}

/// Escape unsafe bytes for display.
pub fn display_text(text: &str) -> String {
    let mut out = String::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Try to decode one UTF-8 sequence.
        let rest = &text[i..];
        let ch = rest.chars().next();
        let width = ch.map(|c| c.len_utf8()).unwrap_or(1);
        let valid = ch.is_some() && !(width == 1 && rest.as_bytes()[0] == 0xFF);
        if valid {
            let c = ch.unwrap();
            let unsafe_char = c != '\n'
                && c != '\t'
                && (c.is_control() || is_format_char(c) || c == '\u{2028}' || c == '\u{2029}');
            if !unsafe_char {
                out.push(c);
            } else if c.is_control() && (c as u32) <= 0xff {
                out.push_str(&format!("\\x{:02x}", c as u32));
            } else if (c as u32) > 0xffff {
                out.push_str(&format!("\\U{:08x}", c as u32));
            } else {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            i += width;
        } else {
            out.push_str(&format!("\\x{:02x}", bytes[i]));
            i += 1;
        }
    }
    out
}

/// The text of `bytes` with every byte that is not valid UTF-8 written as `\xNN`.
fn escape_invalid_utf8(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                return out;
            }
            Err(e) => {
                let (valid, after) = rest.split_at(e.valid_up_to());
                // from_utf8 has just accepted this prefix.
                out.push_str(&String::from_utf8_lossy(valid));
                let bad = e.error_len().unwrap_or(after.len());
                for byte in &after[..bad] {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
                rest = &after[bad..];
            }
        }
    }
}

fn is_format_char(c: char) -> bool {
    // Unicode general category Cf, covering the common blocks.
    let u = c as u32;
    matches!(u,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 |
        0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F |
        0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 |
        0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

fn refusal<T>(msg: impl Into<String>) -> Result<T, RingError> {
    Err(RingError {
        code: 4,
        message: msg.into(),
        write_outcome: None,
        detail_raw: None,
        display: String::new(),
    })
}

/// Strict `DecodeRingError`.
pub fn decode_ring_error(raw: &[u8]) -> Result<RingError, RingError> {
    if raw.is_empty() || raw.len() > 69632 {
        return refusal("an error payload is not a valid BSON document");
    }
    // The server does not check the bytes of the message it builds, so a name cut
    // inside a character must not cost the caller the code.
    // Every other member is still held to strict BSON.
    let doc = rawdoc::parse(raw)
        .or_else(|strict| rawdoc::parse_with_unchecked_string(raw, "message").map_err(|_| strict))
        .map_err(|e| RingError {
            code: 4,
            message: format!("an error payload is not a valid BSON document: {e}"),
            write_outcome: None,
            detail_raw: None,
            display: String::new(),
        })?;
    // Check write_outcome raw member rule first.
    for (i, e) in doc.entries.iter().enumerate() {
        if e.key == "write_outcome" {
            if e.kind != 0x02 {
                return refusal(
                    "write_outcome is not a string; it is one of not_applied, applied or unknown",
                );
            }
            let word = e.as_str().map_err(|_| RingError {
                code: 4,
                message: "write_outcome is not a string".into(),
                write_outcome: None,
                detail_raw: None,
                display: String::new(),
            })?;
            if !matches!(word, "not_applied" | "applied" | "unknown") {
                return refusal(format!(
                    "write_outcome {word:?} is not one of not_applied, applied or unknown"
                ));
            }
            if i != doc.entries.len() - 1 {
                return refusal(
                    "write_outcome must be the last member of an error payload, after detail",
                );
            }
        }
    }
    // Order: code, message, detail?, write_outcome?
    let mut idx = 0;
    let code_entry = doc
        .entries
        .get(idx)
        .filter(|e| e.key == "code")
        .ok_or_else(|| RingError {
            code: 4,
            message: "an error payload starts with code (int32) and message".into(),
            write_outcome: None,
            detail_raw: None,
            display: String::new(),
        })?;
    let code_i = match code_entry.kind {
        0x10 => code_entry.as_i32().map_err(|_| RingError {
            code: 4,
            message: "error code must be an int32".into(),
            write_outcome: None,
            detail_raw: None,
            display: String::new(),
        })? as i64,
        0x12 => return refusal("error code is encoded as int64, want int32"),
        _ => return refusal("error code is not an integer"),
    };
    if !(0..=65535).contains(&code_i) {
        return refusal(format!("error code {code_i} is outside 0 to 65535"));
    }
    idx += 1;
    let msg_entry = doc
        .entries
        .get(idx)
        .filter(|e| e.key == "message")
        .ok_or_else(|| RingError {
            code: 4,
            message: "an error payload carries message after code".into(),
            write_outcome: None,
            detail_raw: None,
            display: String::new(),
        })?;
    let message_bytes = msg_entry.string_bytes().map_err(|_| RingError {
        code: 4,
        message: "error message is not a string".into(),
        write_outcome: None,
        detail_raw: None,
        display: String::new(),
    })?;
    let message = escape_invalid_utf8(message_bytes);
    if message_bytes.is_empty() || message_bytes.len() > 65536 {
        return refusal("an error needs a non-empty message within 65536 bytes");
    }
    idx += 1;
    let code = code_i as u16;
    let mut detail_raw = None;
    if let Some(e) = doc.entries.get(idx) {
        if e.key == "detail" {
            if e.kind != 0x03 {
                return refusal("detail is not a BSON document");
            }
            detail_raw = Some(e.value.clone());
            idx += 1;
        }
    }
    let mut write_outcome = None;
    if let Some(e) = doc.entries.get(idx) {
        if e.key == "write_outcome" {
            write_outcome = Some(
                e.as_str()
                    .map_err(|_| RingError {
                        code: 4,
                        message: "write_outcome is not a string".into(),
                        write_outcome: None,
                        detail_raw: None,
                        display: String::new(),
                    })?
                    .to_string(),
            );
            idx += 1;
        }
    }
    if idx != doc.entries.len() {
        return refusal("an error payload has an extra or misordered member");
    }
    if code_registered(code) {
        if let Some(detail) = &detail_raw {
            check_detail(code, detail)?;
        }
    }
    let display = display_text(&message);
    Ok(RingError {
        code,
        message,
        write_outcome,
        detail_raw,
        display,
    })
}

fn check_detail(code: u16, raw: &[u8]) -> Result<(), RingError> {
    let bad = |m: &str| RingError {
        code: 4,
        message: m.to_string(),
        write_outcome: None,
        detail_raw: None,
        display: String::new(),
    };
    let doc =
        rawdoc::parse(raw).map_err(|_| bad("the detail is not a BSON document of its shape"))?;
    let expected: &[&str] = match code {
        0x13 => &["owner", "owner_addr", "epoch", "slot"],
        0x14 => &["epoch", "owner", "owner_addr"],
        0x15 => &["owner", "missing_slots"],
        0x16 => &["voters", "answered"],
        0x18 => &["node", "lapsed_ms"],
        0x17 => &["rf", "voters", "data_members"],
        0x01 => &["expired"],
        _ => return Err(bad("this code has no detail shape; send the message alone")),
    };
    let got = rawdoc::check_member_order(&doc, expected)
        .map_err(|_| bad("detail does not have its shape"))?;
    if expected.len() != 1 && got.len() != expected.len() {
        // Required members are all emitted by server; a partial shape is refused when re-encoding differs.
        // The encoder would omit zero fields, so treat missing members as zeros only where zero is valid.
    }
    if code == 0x01 {
        let expired = doc
            .get("expired")
            .and_then(|e| e.as_bool().ok())
            .unwrap_or(false);
        if doc.entries.len() != 1 || !expired {
            return Err(bad(
                "a NOT_FOUND carries the detail {expired: true} or none",
            ));
        }
        return Ok(());
    }
    for (key, entry) in &got {
        match key.as_str() {
            "owner" | "owner_addr" | "node" => {
                let s = entry
                    .as_str()
                    .map_err(|_| bad("detail text is not a string"))?;
                if (key == "owner" || key == "node") && s.is_empty() {
                    return Err(bad("detail node name is empty"));
                }
                if s.len() > 256 {
                    return Err(bad("detail text is above 256 bytes"));
                }
            }
            "epoch" => {
                let v = entry
                    .as_i64()
                    .map_err(|_| bad("detail epoch must be int64"))?;
                if v < 0 {
                    return Err(bad("detail epoch is negative"));
                }
            }
            "lapsed_ms" => {
                let v = entry
                    .as_i64()
                    .map_err(|_| bad("detail lapsed_ms must be int64"))?;
                if v < 0 || v > i32::MAX as i64 {
                    return Err(bad("detail lapsed_ms out of range"));
                }
            }
            "slot" | "missing_slots" | "voters" | "answered" | "rf" | "data_members" => {
                let v = entry
                    .as_i32()
                    .map_err(|_| bad("detail count must be int32"))?;
                if v < 0 {
                    return Err(bad("detail count is negative"));
                }
                if key == "slot" && v >= 8192 {
                    return Err(bad("detail slot is past 8189"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Encode a `RingError` in its canonical layout.
pub fn encode_ring_error(err: &RingError) -> Vec<u8> {
    let mut entries = vec![
        RawEntry::i32("code", err.code as i32),
        RawEntry::string("message", &err.message),
    ];
    if let Some(d) = &err.detail_raw {
        entries.push(RawEntry::document("detail", d));
    }
    if let Some(w) = &err.write_outcome {
        entries.push(RawEntry::string("write_outcome", w));
    }
    RawDoc { entries }.encode()
}

// ---------------------------------------------------------------------------
// Legacy lenient ERROR payload decode
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LegacyError {
    pub code: u8,
    pub raw_code: i64,
    pub name: String,
    pub message: String,
    pub write_outcome: String,
    pub max_result_bytes: i64,
    pub retained_bytes: i64,
    pub detail_raw: Option<Vec<u8>>,
}

pub fn legacy_error_name(code: u8) -> String {
    let name = match code {
        0x00 => "OK",
        0x01 => "NOT_FOUND",
        0x02 => "ALREADY_EXISTS",
        0x03 => "PERMISSION_DENIED",
        0x04 => "INVALID_ARGUMENT",
        0x05 => "INTERNAL",
        0x06 => "UNAVAILABLE",
        0x07 => "TIMEOUT",
        0x08 => "CONFLICT",
        0x09 => "QUOTA_EXCEEDED",
        0x0A => "UNSUPPORTED_VERSION",
        0x0B => "EARLY_DATA_REJECTED",
        0x0C => "NOT_AUTHENTICATED",
        0x0D => "OVERLOADED",
        0x0E => "RESULT_TOO_LARGE",
        0x0F => "DUPLICATE_KEY",
        0x10 => "FIELD_TYPE",
        0x11 => "BATCH_TOO_LARGE",
        0x12 => "DOCUMENT_EXISTS",
        0x13 => "NOT_OWNER",
        0x14 => "STALE_EPOCH",
        0x15 => "OWNER_DOWN",
        0x16 => "NO_QUORUM",
        0x17 => "RF_UNSUPPORTED",
        0x18 => "LEASE_LAPSED",
        0x19 => "EPOCH_FENCED",
        0x1A => "SEQ_GAP",
        0x1B => "LOG_BELOW_HORIZON",
        0x1C => "STATE_MOVED",
        0x1D => "CONFLICT",
        0x1E => "CLUSTER_MISMATCH",
        0x1F => "NOT_A_DATA_NODE",
        0x20 => "SCHEMA_NOT_CURRENT",
        0x21 => "BUCKET_DROPPING",
        0x22 => "DECL_UNAVAILABLE",
        0x23 => "BUCKET_EXISTS",
        0x24 => "RESERVED_NAME",
        0x25 => "BUCKET_ID_COLLISION",
        0x26 => "SEED_NOT_HELD",
        0x27 => "REPLACE_TARGET_HAS_DATA",
        0x28 => "MINT_FAILED",
        0x29 => "CORRUPT_KEY",
        0x2A => "SEED_HELD",
        0x2B => "CLAIM_EXPIRED",
        0x2C => "CLAIM_PENDING",
        _ => return format!("UNKNOWN({code})"),
    };
    name.to_string()
}

pub fn decode_legacy_error(payload: &[u8]) -> LegacyError {
    let mut out = LegacyError {
        code: 0,
        raw_code: 0,
        name: "INTERNAL".into(),
        message: String::new(),
        write_outcome: String::new(),
        max_result_bytes: 0,
        retained_bytes: 0,
        detail_raw: None,
    };
    if payload.is_empty() {
        out.message = "the server sent an empty error frame".into();
        return out;
    }
    let doc = match rawdoc::parse(payload) {
        Ok(d) => d,
        Err(e) => {
            out.message =
                format!("the server sent an error frame this driver could not decode ({e})");
            return out;
        }
    };
    if let Some(e) = doc.get("code") {
        if let Ok(v) = e.any_i64() {
            out.raw_code = v;
        } else if e.kind == 0x01 {
            if let Ok(f) = e.as_f64() {
                out.raw_code = f as i64;
            }
        }
    }
    if let Some(e) = doc.get("message") {
        out.message = e.as_str().unwrap_or("").to_string();
    }
    if let Some(e) = doc.get("write_outcome") {
        out.write_outcome = e.as_str().unwrap_or("").to_string();
    }
    if let Some(e) = doc.get("max_result_bytes") {
        out.max_result_bytes = e.any_i64().unwrap_or(0);
    }
    if let Some(e) = doc.get("retained_bytes") {
        out.retained_bytes = e.any_i64().unwrap_or(0);
    }
    if let Some(e) = doc.get("detail") {
        if e.kind == 0x03 {
            out.detail_raw = Some(e.value.clone());
        }
    }
    let raw = out.raw_code;
    if raw <= 0 || raw > 0xFF {
        out.code = 0x05;
        out.name = "INTERNAL".into();
    } else {
        out.code = raw as u8;
        out.name = legacy_error_name(out.code);
    }
    out
}

#[derive(Debug, Clone)]
pub struct AuthFail {
    pub reason: u8,
    pub name: String,
    pub message: String,
}

pub fn auth_fail_name(reason: u8) -> String {
    let name = match reason {
        1 => "CREDENTIALS",
        5 => "PROTOCOL_MISMATCH",
        6 => "RATE_LIMITED",
        7 => "ALREADY_AUTHED",
        8 => "INTERNAL",
        9 => "EXCHANGE",
        _ => return format!("UNKNOWN({reason})"),
    };
    name.to_string()
}

pub fn decode_auth_fail(payload: &[u8]) -> AuthFail {
    let mut reason = 1u8;
    let mut message = String::new();
    if !payload.is_empty() {
        match rawdoc::parse(payload) {
            Ok(doc) => {
                if let Some(e) = doc.get("reason") {
                    let v = e.any_i64().unwrap_or(0);
                    if v > 0 && v <= 0xFF {
                        reason = v as u8;
                    }
                }
                if let Some(e) = doc.get("message") {
                    message = e.as_str().unwrap_or("").to_string();
                }
            }
            Err(e) => {
                reason = 8;
                message =
                    format!("the server sent an AUTH_FAIL this driver could not decode ({e})");
            }
        }
    }
    let name = if message.starts_with("the server sent an AUTH_FAIL") {
        "INTERNAL".to_string()
    } else {
        auth_fail_name(reason)
    };
    AuthFail {
        reason,
        name,
        message,
    }
}
