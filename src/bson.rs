// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! A BSON codec written for the hoardDB wire contract (bsonspec.org).

use std::fmt;

pub const MAX_DEPTH: usize = 100;

#[derive(Debug, Clone, PartialEq)]
pub enum BsonError {
    Encode(String),
    Decode(String),
}

impl fmt::Display for BsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BsonError::Encode(m) => write!(f, "bson encode: {m}"),
            BsonError::Decode(m) => write!(f, "bson decode: {m}"),
        }
    }
}

impl std::error::Error for BsonError {}

#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub entries: Vec<(String, Value)>,
}

impl Document {
    pub fn new() -> Self {
        Document {
            entries: Vec::new(),
        }
    }
    pub fn push(&mut self, key: String, value: Value) {
        self.entries.push((key, value));
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for Document {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Double(f64),
    Decimal128(String),
    String(String),
    Document(Document),
    Array(Vec<Value>),
    Binary {
        subtype: u8,
        bytes: Vec<u8>,
    },
    DateTime(i64),
    ObjectId([u8; 12]),
    Timestamp {
        t: u32,
        i: u32,
    },
    Regex {
        pattern: String,
        options: String,
    },
    JavaScript(String),
    CodeWithScope {
        code: String,
        scope: Document,
    },
    Symbol(String),
    Undefined,
    MinKey,
    MaxKey,
    DbPointer {
        namespace: String,
        oid: [u8; 12],
    },
    /// A decoded element of a type the typed model does not interpret further.
    Raw {
        kind: u8,
        bytes: Vec<u8>,
    },
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_document(&self) -> Option<&Document> {
        match self {
            Value::Document(d) => Some(d),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int32(v) => Some(*v as i64),
            Value::Int64(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Double(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_binary(&self) -> Option<(u8, &[u8])> {
        match self {
            Value::Binary { subtype, bytes } => Some((*subtype, bytes)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Decimal128 BID <-> canonical string
// ---------------------------------------------------------------------------

const DEC_SIGN_MASK: u128 = 1 << 127;
const DEC_COMBINATION_MASK: u128 = 0x1f << 122;
const DEC_INF: u128 = 0x1e << 122;
const DEC_NAN: u128 = 0x1f << 122;
const DEC_EXP_BIAS: i32 = 6176;

pub fn decimal128_to_string(bits: u128) -> String {
    let negative = bits & DEC_SIGN_MASK != 0;
    if bits & DEC_NAN == DEC_NAN {
        return "NaN".to_string();
    }
    if bits & DEC_INF == DEC_INF {
        return if negative {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    let (exponent, significand) = if bits & DEC_COMBINATION_MASK == DEC_COMBINATION_MASK {
        // G0/G1 form: significand is explicitly 0 or 1.
        let g = (bits >> 121) & 0x3;
        let e = ((bits >> 110) & 0x3fff) as i32 - DEC_EXP_BIAS;
        (e, if g == 1 { 1u128 } else { 0u128 })
    } else {
        let e = ((bits >> 113) & 0x3fff) as i32 - DEC_EXP_BIAS;
        let s = bits & ((1u128 << 113) - 1);
        (e, s)
    };
    let digits = significand.to_string();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    let precision = digits.len() as i32;
    let adjusted = exponent + precision - 1;
    if exponent <= 0 && adjusted >= -6 {
        // Plain decimal notation.
        if exponent == 0 {
            out.push_str(&digits);
        } else {
            let point = precision + exponent;
            if point > 0 {
                out.push_str(&digits[..point as usize]);
                out.push('.');
                out.push_str(&digits[point as usize..]);
            } else {
                out.push_str("0.");
                for _ in 0..(-point) {
                    out.push('0');
                }
                out.push_str(&digits);
            }
        }
    } else {
        // Scientific notation: d.dddE(+/-)e
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('E');
        if adjusted >= 0 {
            out.push('+');
        }
        out.push_str(&adjusted.to_string());
    }
    out
}

pub fn decimal128_from_string(text: &str) -> Result<[u8; 16], BsonError> {
    let err = |m: &str| BsonError::Encode(format!("decimal128 {text:?}: {m}"));
    let t = text.trim();
    let (negative, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    if rest == "NaN" {
        return Ok((DEC_NAN | if negative { DEC_SIGN_MASK } else { 0 }).to_le_bytes());
    }
    if rest == "Infinity" || rest == "Inf" {
        return Ok((DEC_INF | if negative { DEC_SIGN_MASK } else { 0 }).to_le_bytes());
    }
    // Split exponent.
    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let explicit_exp: i32 = match exp_part {
        Some(e) => e.parse::<i32>().map_err(|_| err("bad exponent"))?,
        None => 0,
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
        None => (mantissa, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(err("no digits"));
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(err("not digits"));
    }
    let digits: String = int_part.chars().chain(frac_part.chars()).collect();
    // In 64 bits: an exponent at the edge of i32 minus the fraction's length, or plus
    // the zeros stripped below, does not fit i32, and it is refused further down.
    let mut exponent = i64::from(explicit_exp) - frac_part.len() as i64;
    // Strip leading zeros.
    let trimmed = digits.trim_start_matches('0');
    let leading = digits.len() - trimmed.len();
    let mut digits = trimmed.to_string();
    let _ = leading;
    if digits.is_empty() {
        // Zero: keep exponent within range; the canonical form keeps exponent and sign.
        if !(-i64::from(DEC_EXP_BIAS)..=6111).contains(&exponent) {
            return Err(err("exponent out of range"));
        }
        let mut bits = ((exponent + i64::from(DEC_EXP_BIAS)) as u128) << 113;
        if negative {
            bits |= DEC_SIGN_MASK;
        }
        return Ok(bits.to_le_bytes());
    }
    // Strip trailing zeros only if the value would not fit in 34 digits.
    while digits.len() > 34 {
        if digits.ends_with('0') {
            digits.pop();
            exponent += 1;
        } else {
            return Err(err("more than 34 significant digits"));
        }
    }
    if !(-i64::from(DEC_EXP_BIAS)..=6111).contains(&exponent) {
        return Err(err("exponent out of range"));
    }
    let significand: u128 = digits.parse().map_err(|_| err("significand"))?;
    if significand >= (1u128 << 113) {
        return Err(err("significand too large"));
    }
    let mut bits = significand | (((exponent + i64::from(DEC_EXP_BIAS)) as u128) << 113);
    if negative {
        bits |= DEC_SIGN_MASK;
    }
    Ok(bits.to_le_bytes())
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

pub fn encode_document(doc: &Document) -> Result<Vec<u8>, BsonError> {
    let mut out = Vec::new();
    encode_doc_into(doc, &mut out, 1)?;
    Ok(out)
}

fn check_key(key: &str) -> Result<(), BsonError> {
    if key.as_bytes().contains(&0) {
        return Err(BsonError::Encode(format!("key {key:?} holds a NUL byte")));
    }
    Ok(())
}

fn encode_doc_into(doc: &Document, out: &mut Vec<u8>, depth: usize) -> Result<(), BsonError> {
    if depth > MAX_DEPTH {
        return Err(BsonError::Encode(format!(
            "nesting deeper than {MAX_DEPTH}"
        )));
    }
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0]);
    for (key, value) in &doc.entries {
        check_key(key)?;
        encode_element(key, value, out, depth)?;
    }
    out.push(0);
    let len = (out.len() - start) as i32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn push_cstring(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn push_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
}

fn encode_element(
    key: &str,
    value: &Value,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), BsonError> {
    match value {
        Value::Null => {
            out.push(0x0A);
            push_cstring(out, key);
        }
        Value::Undefined => {
            out.push(0x06);
            push_cstring(out, key);
        }
        Value::MinKey => {
            out.push(0xFF);
            push_cstring(out, key);
        }
        Value::MaxKey => {
            out.push(0x7F);
            push_cstring(out, key);
        }
        Value::Bool(b) => {
            out.push(0x08);
            push_cstring(out, key);
            out.push(if *b { 1 } else { 0 });
        }
        Value::Int32(i) => {
            out.push(0x10);
            push_cstring(out, key);
            out.extend_from_slice(&i.to_le_bytes());
        }
        Value::Int64(i) => {
            out.push(0x12);
            push_cstring(out, key);
            out.extend_from_slice(&i.to_le_bytes());
        }
        Value::Double(d) => {
            out.push(0x01);
            push_cstring(out, key);
            let bits = if d.is_nan() {
                f64::NAN.to_bits()
            } else {
                d.to_bits()
            };
            out.extend_from_slice(&bits.to_le_bytes());
        }
        Value::String(s) => {
            out.push(0x02);
            push_cstring(out, key);
            push_string(out, s);
        }
        Value::Document(d) => {
            out.push(0x03);
            push_cstring(out, key);
            encode_doc_into(d, out, depth + 1)?;
        }
        Value::Array(items) => {
            out.push(0x04);
            push_cstring(out, key);
            if depth + 1 > MAX_DEPTH {
                return Err(BsonError::Encode(format!(
                    "nesting deeper than {MAX_DEPTH}"
                )));
            }
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, 0]);
            for (i, item) in items.iter().enumerate() {
                encode_element(&i.to_string(), item, out, depth + 1)?;
            }
            out.push(0);
            let len = (out.len() - start) as i32;
            out[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
        Value::Binary { subtype, bytes } => {
            out.push(0x05);
            push_cstring(out, key);
            if *subtype == 2 {
                // The old binary subtype carries its length a second time, inside the
                // payload. The decoder strips it, so the encoder writes it back.
                out.extend_from_slice(&((bytes.len() + 4) as i32).to_le_bytes());
                out.push(*subtype);
                out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
            } else {
                out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
                out.push(*subtype);
            }
            out.extend_from_slice(bytes);
        }
        Value::DateTime(ms) => {
            out.push(0x09);
            push_cstring(out, key);
            out.extend_from_slice(&ms.to_le_bytes());
        }
        Value::ObjectId(oid) => {
            out.push(0x07);
            push_cstring(out, key);
            out.extend_from_slice(oid);
        }
        Value::Timestamp { t, i } => {
            out.push(0x11);
            push_cstring(out, key);
            out.extend_from_slice(&i.to_le_bytes());
            out.extend_from_slice(&t.to_le_bytes());
        }
        Value::Regex { pattern, options } => {
            if pattern.contains('\0') || options.contains('\0') {
                return Err(BsonError::Encode(
                    "a regex pattern or its options holds a NUL byte, which ends the text in BSON; remove the NUL".into(),
                ));
            }
            out.push(0x0B);
            push_cstring(out, key);
            push_cstring(out, pattern);
            push_cstring(out, options);
        }
        Value::JavaScript(code) => {
            out.push(0x0D);
            push_cstring(out, key);
            push_string(out, code);
        }
        Value::CodeWithScope { code, scope } => {
            out.push(0x0F);
            push_cstring(out, key);
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, 0]);
            push_string(out, code);
            encode_doc_into(scope, out, depth + 1)?;
            let len = (out.len() - start) as i32;
            out[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
        Value::Symbol(s) => {
            out.push(0x0E);
            push_cstring(out, key);
            push_string(out, s);
        }
        Value::DbPointer { namespace, oid } => {
            out.push(0x0C);
            push_cstring(out, key);
            push_string(out, namespace);
            out.extend_from_slice(oid);
        }
        Value::Decimal128(text) => {
            out.push(0x13);
            push_cstring(out, key);
            out.extend_from_slice(&decimal128_from_string(text)?);
        }
        Value::Raw { kind, bytes } => {
            out.push(*kind);
            push_cstring(out, key);
            out.extend_from_slice(bytes);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

pub fn decode_document(bytes: &[u8]) -> Result<Document, BsonError> {
    let (doc, used) = decode_document_at(bytes, 1)?;
    if used != bytes.len() {
        return Err(BsonError::Decode("trailing_bytes".into()));
    }
    Ok(doc)
}

fn decode_document_at(bytes: &[u8], depth: usize) -> Result<(Document, usize), BsonError> {
    if depth > MAX_DEPTH {
        return Err(BsonError::Decode("depth_exceeded".into()));
    }
    if bytes.len() < 5 {
        return Err(BsonError::Decode("truncated_header".into()));
    }
    let len = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if len < 0 {
        return Err(BsonError::Decode("length_negative".into()));
    }
    let len = len as usize;
    if len < 5 {
        return Err(BsonError::Decode("length_below_minimum".into()));
    }
    if len > bytes.len() {
        return Err(BsonError::Decode("length_exceeds_buffer".into()));
    }
    if bytes[len - 1] != 0 {
        return Err(BsonError::Decode("missing_terminator".into()));
    }
    let mut pos = 4;
    let end = len - 1;
    let mut doc = Document::new();
    while pos < end {
        let kind = bytes[pos];
        pos += 1;
        let key_nul = bytes[pos..end]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| BsonError::Decode("key_unterminated".into()))?;
        let key_bytes = &bytes[pos..pos + key_nul];
        if std::str::from_utf8(key_bytes).is_err() {
            return Err(BsonError::Decode("invalid_utf8".into()));
        }
        let key = String::from_utf8(key_bytes.to_vec()).unwrap();
        pos += key_nul + 1;
        let (value, used) = decode_value(kind, &bytes[pos..end], depth)?;
        if used > end - pos {
            return Err(BsonError::Decode("element_truncated".into()));
        }
        pos += used;
        doc.push(key, value);
    }
    if pos != end {
        return Err(BsonError::Decode("length_mismatch".into()));
    }
    Ok((doc, len))
}

fn i32_le(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn i64_le(b: &[u8]) -> i64 {
    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_cstring<'a>(raw: &'a [u8], what: &str) -> Result<(&'a str, usize), BsonError> {
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| BsonError::Decode(format!("{what}_unterminated")))?;
    let s =
        std::str::from_utf8(&raw[..nul]).map_err(|_| BsonError::Decode("invalid_utf8".into()))?;
    Ok((s, nul + 1))
}

fn read_string(raw: &[u8], what: &str) -> Result<(String, usize), BsonError> {
    if raw.len() < 4 {
        return Err(BsonError::Decode("element_truncated".into()));
    }
    let len = i32_le(raw);
    if len < 1 {
        return Err(BsonError::Decode(format!("{what}_length_invalid")));
    }
    let len = len as usize;
    if len > raw.len() - 4 {
        return Err(BsonError::Decode(format!("{what}_length_invalid")));
    }
    let bytes = &raw[4..4 + len];
    if *bytes.last().unwrap() != 0 {
        return Err(BsonError::Decode(format!("{what}_unterminated")));
    }
    let s = std::str::from_utf8(&bytes[..len - 1])
        .map_err(|_| BsonError::Decode("invalid_utf8".into()))?;
    Ok((s.to_string(), 4 + len))
}

fn decode_value(kind: u8, raw: &[u8], depth: usize) -> Result<(Value, usize), BsonError> {
    let fixed = |n: usize| -> Result<(), BsonError> {
        if raw.len() < n {
            Err(BsonError::Decode("element_truncated".into()))
        } else {
            Ok(())
        }
    };
    match kind {
        0x01 => {
            fixed(8)?;
            let bits = u64::from_le_bytes(raw[..8].try_into().unwrap());
            Ok((Value::Double(f64::from_bits(bits)), 8))
        }
        0x02 => {
            let (s, used) = read_string(raw, "string")?;
            Ok((Value::String(s), used))
        }
        0x03 => {
            let (doc, used) = decode_document_at(raw, depth + 1)?;
            Ok((Value::Document(doc), used))
        }
        0x04 => {
            // An array is a document with numeric keys. Any key spelling decodes to its values.
            let (doc, used) = decode_document_at(raw, depth + 1)?;
            let items = doc.entries.into_iter().map(|(_, v)| v).collect();
            Ok((Value::Array(items), used))
        }
        0x05 => {
            fixed(5)?;
            let len = i32_le(raw);
            if len < 0 {
                return Err(BsonError::Decode("binary_length_invalid".into()));
            }
            let len = len as usize;
            let subtype = raw[4];
            if len > raw.len() - 5 {
                return Err(BsonError::Decode("binary_length_invalid".into()));
            }
            if subtype == 2 && len >= 4 {
                let inner = i32_le(&raw[5..9]);
                if inner < 0 || inner as usize + 4 != len {
                    return Err(BsonError::Decode("binary_length_invalid".into()));
                }
            }
            if subtype == 2 {
                if len < 4 {
                    return Err(BsonError::Decode("binary_length_invalid".into()));
                }
                let inner = i32_le(&raw[5..9]);
                if inner < 0 || inner as usize != len - 4 {
                    return Err(BsonError::Decode("binary_length_invalid".into()));
                }
                Ok((
                    Value::Binary {
                        subtype,
                        bytes: raw[9..5 + len].to_vec(),
                    },
                    5 + len,
                ))
            } else {
                Ok((
                    Value::Binary {
                        subtype,
                        bytes: raw[5..5 + len].to_vec(),
                    },
                    5 + len,
                ))
            }
        }
        0x06 => Ok((Value::Undefined, 0)),
        0x07 => {
            fixed(12)?;
            let mut oid = [0u8; 12];
            oid.copy_from_slice(&raw[..12]);
            Ok((Value::ObjectId(oid), 12))
        }
        0x08 => {
            fixed(1)?;
            match raw[0] {
                0 => Ok((Value::Bool(false), 1)),
                1 => Ok((Value::Bool(true), 1)),
                _ => Err(BsonError::Decode("invalid_boolean".into())),
            }
        }
        0x09 => {
            fixed(8)?;
            Ok((Value::DateTime(i64_le(&raw[..8])), 8))
        }
        0x0A => Ok((Value::Null, 0)),
        0x0B => {
            let (pattern, used1) = read_cstring(raw, "cstring")?;
            let (options, used2) = read_cstring(&raw[used1..], "cstring")?;
            Ok((
                Value::Regex {
                    pattern: pattern.to_string(),
                    options: options.to_string(),
                },
                used1 + used2,
            ))
        }
        0x0C => {
            let (namespace, used) = read_string(raw, "string")?;
            if raw.len() < used + 12 {
                return Err(BsonError::Decode("element_truncated".into()));
            }
            let mut oid = [0u8; 12];
            oid.copy_from_slice(&raw[used..used + 12]);
            Ok((Value::DbPointer { namespace, oid }, used + 12))
        }
        0x0D => {
            let (s, used) = read_string(raw, "javascript")?;
            Ok((Value::JavaScript(s), used))
        }
        0x0E => {
            let (s, used) = read_string(raw, "symbol")?;
            Ok((Value::Symbol(s), used))
        }
        0x0F => {
            fixed(4)?;
            let total = i32_le(raw);
            if total < 14 {
                return Err(BsonError::Decode("element_truncated".into()));
            }
            let total = total as usize;
            if total > raw.len() {
                return Err(BsonError::Decode("length_exceeds_buffer".into()));
            }
            let (code, used) = read_string(&raw[4..total], "string")?;
            let (scope, scope_used) = decode_document_at(&raw[4 + used..total], depth + 1)?;
            if 4 + used + scope_used != total {
                return Err(BsonError::Decode("length_mismatch".into()));
            }
            Ok((Value::CodeWithScope { code, scope }, total))
        }
        0x10 => {
            fixed(4)?;
            Ok((Value::Int32(i32_le(&raw[..4])), 4))
        }
        0x11 => {
            fixed(8)?;
            let i = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            let t = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            Ok((Value::Timestamp { t, i }, 8))
        }
        0x12 => {
            fixed(8)?;
            Ok((Value::Int64(i64_le(&raw[..8])), 8))
        }
        0x13 => {
            fixed(16)?;
            let bits = u128::from_le_bytes(raw[..16].try_into().unwrap());
            Ok((Value::Decimal128(decimal128_to_string(bits)), 16))
        }
        0x7F => Ok((Value::MaxKey, 0)),
        0xFF => Ok((Value::MinKey, 0)),
        other => Err(BsonError::Decode(format!("unknown_type 0x{other:02x}"))),
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.to_string())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v)
    }
}
impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Value::Int32(v)
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int64(v)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Double(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl From<Document> for Value {
    fn from(v: Document) -> Self {
        Value::Document(v)
    }
}
impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::Array(v)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(x) => x.into(),
            None => Value::Null,
        }
    }
}

#[macro_export]
macro_rules! doc {
    ($($key:expr => $value:expr),* $(,)?) => {{
        let mut d = $crate::bson::Document::new();
        $( d.push($key.to_string(), $crate::bson::Value::from($value)); )*
        d
    }};
}
