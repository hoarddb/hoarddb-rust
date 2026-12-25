// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Server key fingerprints, the trust store (`known_servers`), and file safety.

use std::fmt;
use std::path::Path;

pub const DEFAULT_PORT: u16 = 7433;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustError(pub String);

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TrustError {}

fn err<T>(msg: impl Into<String>) -> Result<T, TrustError> {
    Err(TrustError(msg.into()))
}

/// `SHA256:` and the 64 lowercase hex characters of SHA-256 over the raw 32-byte ed25519 key.
pub fn fingerprint_key(key: &[u8]) -> Result<String, TrustError> {
    use sha2::{Digest, Sha256};
    if key.len() != 32 {
        return err(format!(
            "an ed25519 public key is 32 bytes, got {}",
            key.len()
        ));
    }
    let digest = Sha256::digest(key);
    let mut out = String::from("SHA256:");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Parse a user-typed fingerprint into canonical form. Prefix and hex are case-insensitive.
pub fn parse_fingerprint(text: &str) -> Result<String, TrustError> {
    let text = text.trim();
    // `get` and not a slice: byte 7 of a typed string can fall inside a character.
    let has_prefix = text
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SHA256:"));
    if !has_prefix {
        return err("a fingerprint is SHA256: followed by 64 hex characters, and this one has no SHA256: prefix");
    }
    let hexpart = &text[7..];
    if hexpart.len() != 64 {
        return err(format!(
            "a fingerprint carries 64 hex characters after SHA256:, and this one has {}",
            hexpart.len()
        ));
    }
    if !hexpart.bytes().all(|b| b.is_ascii_hexdigit()) {
        return err("a fingerprint's digest is hex characters (0-9, a-f) only");
    }
    Ok(format!("SHA256:{}", hexpart.to_ascii_lowercase()))
}

/// Fingerprint the ed25519 key inside a PEM certificate: the last 32 bytes of its
/// SubjectPublicKeyInfo DER.
pub fn fingerprint_certificate_pem(pem: &str) -> Result<String, TrustError> {
    let der = pem_to_der(pem)?;
    fingerprint_certificate_der(&der)
}

/// The raw 32-byte ed25519 public key from a DER-encoded X.509 certificate.
pub fn public_key_from_certificate_der(der: &[u8]) -> Result<[u8; 32], TrustError> {
    let spki = certificate_spki(der)?;
    // AlgorithmIdentifier {1.3.101.112}, then a BIT STRING of 33 bytes with no unused
    // bits. The last 32 bytes of any other key type are not a key a hoardDB node holds.
    const ED25519_HEAD: [u8; 10] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    if spki.len() != ED25519_HEAD.len() + 32 || spki[..ED25519_HEAD.len()] != ED25519_HEAD {
        return err("the server's certificate does not carry an ed25519 key; a hoardDB node presents a self-signed ed25519 certificate, so this is not a hoardDB driver port or the connection is intercepted");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&spki[ED25519_HEAD.len()..]);
    Ok(key)
}

/// The raw 32-byte ed25519 public key from a PEM certificate.
pub fn public_key_from_certificate_pem(pem: &str) -> Result<[u8; 32], TrustError> {
    let der = pem_to_der(pem)?;
    public_key_from_certificate_der(&der)
}

/// Fingerprint the ed25519 key from a DER-encoded X.509 certificate.
pub fn fingerprint_certificate_der(der: &[u8]) -> Result<String, TrustError> {
    fingerprint_key(&public_key_from_certificate_der(der)?)
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, TrustError> {
    let mut body = String::new();
    let mut inside = false;
    let mut found = false;
    for line in pem.lines() {
        let line = line.trim();
        if !inside {
            if line == "-----BEGIN CERTIFICATE-----" {
                inside = true;
                found = true;
            }
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            break;
        }
        body.push_str(line);
    }
    if !found {
        return err("the certificate is not a PEM CERTIFICATE block");
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|e| TrustError(format!("the certificate PEM is not valid base64: {e}")))
}

fn read_tlv(raw: &[u8]) -> Result<(u8, &[u8], &[u8]), TrustError> {
    if raw.len() < 2 {
        return err("DER value is cut short");
    }
    let tag = raw[0];
    let (len, header) = if raw[1] & 0x80 == 0 {
        (raw[1] as usize, 2usize)
    } else {
        let count = (raw[1] & 0x7f) as usize;
        if count == 0 || count > 4 || raw.len() < 2 + count {
            return err("DER length is not supported");
        }
        let mut n = 0usize;
        for &b in &raw[2..2 + count] {
            n = (n << 8) | b as usize;
        }
        (n, 2 + count)
    };
    if raw.len() < header + len {
        return err("DER value is cut short");
    }
    Ok((tag, &raw[header..header + len], &raw[header + len..]))
}

fn certificate_spki(cert: &[u8]) -> Result<Vec<u8>, TrustError> {
    let (tag, cert_body, _) = read_tlv(cert)?;
    if tag != 0x30 {
        return err("the certificate is not a DER sequence");
    }
    let (tag, tbs, _) = read_tlv(cert_body)?;
    if tag != 0x30 {
        return err("the certificate has no tbsCertificate");
    }
    let mut rest = tbs;
    // Optional version [0] EXPLICIT.
    if !rest.is_empty() && rest[0] == 0xa0 {
        let (_, _, after) = read_tlv(rest)?;
        rest = after;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, after) = read_tlv(rest)?;
        rest = after;
    }
    let (tag, spki, _) = read_tlv(rest)?;
    if tag != 0x30 {
        return err("the certificate has no SubjectPublicKeyInfo");
    }
    Ok(spki.to_vec())
}

// ---------------------------------------------------------------------------
// Canonical host:port
// ---------------------------------------------------------------------------

fn default_port() -> u16 {
    DEFAULT_PORT
}

/// Canonicalise a dialled address (`host`, `host:port`, `[v6]:port`) into the
/// single form stored in `known_servers`. No DNS is ever performed.
pub fn canonical_address(input: &str) -> Result<String, TrustError> {
    if input.is_empty() {
        return err("an address is empty; it needs a host");
    }
    if input.starts_with('[') {
        return canonical_ipv6_address(input);
    }
    // Count colons: 0 = no port, 1 = host:port, more = unbracketed IPv6.
    let colons = input.bytes().filter(|&b| b == b':').count();
    if colons > 1 {
        return err(format!(
            "{input:?} has more than one colon outside brackets; an IPv6 address is written in [brackets]"
        ));
    }
    let (host, port) = if colons == 1 {
        let (h, p) = input.split_once(':').unwrap();
        if p.is_empty() {
            return err(format!("the port of {input:?} is empty"));
        }
        (h, Some(p))
    } else {
        (input, None)
    };
    if host.is_empty() {
        return err(format!("{input:?} has no host"));
    }
    let host = canonical_host(host)?;
    let port = canonical_port(port)?;
    Ok(format!("{host}:{port}"))
}

fn canonical_port(port: Option<&str>) -> Result<u16, TrustError> {
    match port {
        None => Ok(default_port()),
        Some(p) => {
            if p.is_empty() {
                return err("a written port is 1 to 65535; leave the colon out for the default");
            }
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return err(format!("port {p:?} is not a number"));
            }
            if p.len() > 5 {
                return err(format!(
                    "port {p:?} has leading zeros or more than five digits; a port is 1 to 65535"
                ));
            }
            let n: u32 = p
                .parse()
                .map_err(|_| TrustError("port is not a number".into()))?;
            if n == 0 || n > 65535 {
                return err(format!("port {p} is outside 1 to 65535"));
            }
            Ok(n as u16)
        }
    }
}

fn canonical_ipv6_address(input: &str) -> Result<String, TrustError> {
    let close = match input.find(']') {
        Some(i) => i,
        None => return err(format!("{input:?} has an unclosed bracket")),
    };
    let inside = &input[1..close];
    if inside.is_empty() {
        return err("a bracketed host is empty");
    }
    let after = &input[close + 1..];
    let port = if after.is_empty() {
        None
    } else if let Some(p) = after.strip_prefix(':') {
        if p.is_empty() {
            return err(
                "an empty port after a bracketed IPv6 address; omit the colon for the default port",
            );
        }
        Some(p)
    } else {
        return err(format!(
            "unexpected text after the bracketed address in {input:?}"
        ));
    };
    let (addr, zone) = match inside.split_once('%') {
        Some((a, z)) => {
            if z.is_empty()
                || !z
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return err(format!("zone {z:?} is not letters, digits, - _ or ."));
            }
            (a, Some(z))
        }
        None => (inside, None),
    };
    // Reject brackets around an IPv4 address.
    if addr.contains('.') && !addr.contains(':') {
        return err("brackets hold an IPv6 address only, not an IPv4 address");
    }
    let groups = parse_ipv6(addr)?;
    let text = format_ipv6(&groups);
    let host = match zone {
        Some(z) => format!("[{text}%{z}]"),
        None => format!("[{text}]"),
    };
    let port = canonical_port(port)?;
    Ok(format!("{host}:{port}"))
}

fn canonical_host(host: &str) -> Result<String, TrustError> {
    // Check ASCII on the bytes as written, before any case folding.
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return err(format!(
            "host {host:?} holds a character that is not an ASCII letter, digit, -, _ or ."
        ));
    }
    if host.contains(':') {
        return err(format!(
            "host {host:?} is an IPv6 address and must be written in [brackets]"
        ));
    }
    let lower = host.to_ascii_lowercase();
    let mut name = lower.as_str();
    if let Some(stripped) = name.strip_suffix('.') {
        name = stripped;
    }
    if name.is_empty() {
        return err(format!("host {host:?} has no name before its dot"));
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return err(format!("host {host:?} has an empty label"));
    }
    // A host of only digits and dots must be a canonical IPv4 address.
    if name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let parts: Vec<&str> = name.split('.').collect();
        if parts.len() != 4
            || parts
                .iter()
                .any(|p| p.is_empty() || p.len() > 3 || (p.len() > 1 && p.starts_with('0')))
        {
            return err(format!(
                "host {host:?} is made of digits and dots but is not an IPv4 address"
            ));
        }
        for p in &parts {
            let n: u32 = p
                .parse()
                .map_err(|_| TrustError(format!("IPv4 part {p:?} is not a number")))?;
            if n > 255 {
                return err(format!("IPv4 part {n} is above 255 in {host:?}"));
            }
        }
        return Ok(name.to_string());
    }
    Ok(name.to_string())
}

fn parse_ipv6(text: &str) -> Result<[u16; 8], TrustError> {
    let bad = |why: &str| TrustError(format!("IPv6 address {text:?}: {why}"));
    if text.is_empty() {
        return Err(bad("empty"));
    }
    // Split on "::" at most once.
    let mut groups: Vec<u16> = Vec::new();
    let (left, right) = match text.find("::") {
        Some(i) => {
            let l = &text[..i];
            let r = &text[i + 2..];
            if r.contains("::") {
                return Err(bad("more than one ::"));
            }
            (Some(l), Some(r))
        }
        None => (Some(text), None),
    };
    let parse_side = |side: &str, allow_v4: bool, out: &mut Vec<u16>| -> Result<(), TrustError> {
        if side.is_empty() {
            return Ok(());
        }
        let parts: Vec<&str> = side.split(':').collect();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                return Err(bad("empty group"));
            }
            if part.contains('.') {
                if !allow_v4 || i + 1 != parts.len() {
                    return Err(bad("embedded IPv4 must be last"));
                }
                let octets: Vec<&str> = part.split('.').collect();
                if octets.len() != 4 {
                    return Err(bad("bad IPv4"));
                }
                let mut vals = [0u16; 4];
                for (j, o) in octets.iter().enumerate() {
                    if o.is_empty()
                        || o.len() > 3
                        || (o.len() > 1 && o.starts_with('0'))
                        || !o.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(bad("bad IPv4 octet"));
                    }
                    let n: u16 = o.parse().map_err(|_| bad("bad IPv4 octet"))?;
                    if n > 255 {
                        return Err(bad("IPv4 octet above 255"));
                    }
                    vals[j] = n;
                }
                out.push((vals[0] << 8) | vals[1]);
                out.push((vals[2] << 8) | vals[3]);
            } else {
                if part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(bad("bad hex group"));
                }
                let n = u16::from_str_radix(part, 16).map_err(|_| bad("bad hex group"))?;
                out.push(n);
            }
        }
        Ok(())
    };
    let mut left_groups = Vec::new();
    parse_side(left.unwrap_or(""), right.is_none(), &mut left_groups)?;
    let mut right_groups = Vec::new();
    if let Some(r) = right {
        parse_side(r, true, &mut right_groups)?;
    }
    let total = left_groups.len() + right_groups.len();
    if right.is_some() {
        if total > 7 {
            return Err(bad("too many groups around ::"));
        }
        groups.extend_from_slice(&left_groups);
        groups.resize(8 - right_groups.len(), 0);
        groups.extend_from_slice(&right_groups);
    } else {
        if total != 8 {
            return Err(bad("needs 8 groups"));
        }
        groups = left_groups;
    }
    let arr: [u16; 8] = groups.try_into().map_err(|_| bad("group count"))?;
    Ok(arr)
}

fn format_ipv6(groups: &[u16; 8]) -> String {
    // RFC 5952: an IPv4-mapped address keeps its IPv4 dotted tail.
    if groups[..5].iter().all(|&g| g == 0) && groups[5] == 0xffff {
        return format!(
            "::ffff:{}.{}.{}.{}",
            groups[6] >> 8,
            groups[6] & 0xff,
            groups[7] >> 8,
            groups[7] & 0xff
        );
    }
    // Find the longest run of zero groups, length >= 2, leftmost on a tie.
    let mut best_start = None;
    let mut best_len = 0usize;
    let mut i = 0;
    while i < 8 {
        if groups[i] == 0 {
            let start = i;
            while i < 8 && groups[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len >= 2 && len > best_len {
                best_start = Some(start);
                best_len = len;
            }
        } else {
            i += 1;
        }
    }
    let hex = |g: u16| format!("{g:x}");
    match best_start {
        None => groups.iter().map(|&g| hex(g)).collect::<Vec<_>>().join(":"),
        Some(start) => {
            let left: Vec<String> = groups[..start].iter().map(|&g| hex(g)).collect();
            let right: Vec<String> = groups[start + best_len..].iter().map(|&g| hex(g)).collect();
            format!("{}::{}", left.join(":"), right.join(":"))
        }
    }
}

// ---------------------------------------------------------------------------
// known_servers file grammar
// ---------------------------------------------------------------------------

/// The result of one parsed line.
struct LineParse {
    canonical: String,
    key: String,
}

fn split_fields(line: &str) -> Vec<&str> {
    line.split([' ', '\t']).filter(|f| !f.is_empty()).collect()
}

fn parse_line(line: &str) -> Option<LineParse> {
    if line.as_bytes().first() == Some(&b'#') {
        return None;
    }
    let fields = split_fields(line);
    if fields.is_empty() {
        return None;
    }
    if fields.len() < 2 {
        return None;
    }
    let canonical = canonical_address(fields[0]).ok()?;
    let key = fields[1];
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(LineParse {
        canonical,
        key: key.to_ascii_lowercase(),
    })
}

/// Split file text into lines, each keeping its line ending; LF only ends a line,
/// and one trailing CR is stripped when judging the line.
fn lines_with_endings(text: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(i) => {
                out.push((&rest[..i], "\n"));
                rest = &rest[i + 1..];
            }
            None => {
                out.push((rest, ""));
                break;
            }
        }
    }
    out
}

fn judge_line(content: &str) -> &str {
    content.strip_suffix('\r').unwrap_or(content)
}

/// Load a `known_servers` file text into canonical `host:port -> key hex` entries.
pub fn parse_known_servers(text: &str) -> Result<Vec<(String, String)>, TrustError> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for (content, _) in lines_with_endings(text) {
        let Some(parsed) = parse_line(judge_line(content)) else {
            continue;
        };
        if let Some((_, existing)) = entries.iter().find(|(h, _)| *h == parsed.canonical) {
            if *existing != parsed.key {
                let a = fingerprint_key(&hex_to_key(existing))?;
                let b = fingerprint_key(&hex_to_key(&parsed.key))?;
                return err(format!(
                    "the file records two different keys for {}: recorded {}, presented {}; the key changed",
                    parsed.canonical, a, b
                ));
            }
        } else {
            entries.push((parsed.canonical, parsed.key));
        }
    }
    Ok(entries)
}

fn hex_to_key(hex_key: &str) -> Vec<u8> {
    (0..hex_key.len() / 2)
        .map(|i| u8::from_str_radix(&hex_key[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Known,
    Unknown,
}

/// Look a dialled host up in file text. Returns `Known`, `Unknown`, or a refusal naming
/// both fingerprints when the recorded key changed.
pub fn lookup_in_text(
    file_text: &str,
    dialled: &str,
    presented_key_hex: &str,
) -> Result<Lookup, String> {
    let canonical = canonical_address(dialled).map_err(|e| e.to_string())?;
    let entries = parse_known_servers(file_text).map_err(|e| e.to_string())?;
    match entries.into_iter().find(|(h, _)| *h == canonical) {
        None => Ok(Lookup::Unknown),
        Some((_, recorded)) => {
            let presented = presented_key_hex.to_ascii_lowercase();
            if recorded == presented {
                Ok(Lookup::Known)
            } else {
                let a = fingerprint_key(&hex_to_key(&recorded)).map_err(|e| e.to_string())?;
                let b = fingerprint_key(&hex_to_key(&presented)).map_err(|e| e.to_string())?;
                Err(format!(
                    "the key for {canonical} changed: recorded {a}, presented {b}; delete the line for {canonical} from known_servers to accept it"
                ))
            }
        }
    }
}

/// Record a first-seen server key by appending a line.
pub fn save_append(
    file_text: Option<&str>,
    host: &str,
    key_hex: &str,
) -> Result<String, TrustError> {
    let canonical = canonical_address(host)?;
    let key = key_hex.to_ascii_lowercase();
    let text = file_text.unwrap_or("");
    let entries = parse_known_servers(text)?;
    if let Some((_, existing)) = entries.iter().find(|(h, _)| *h == canonical) {
        if *existing == key {
            return Ok(text.to_string());
        }
        let a = fingerprint_key(&hex_to_key(existing))?;
        let b = fingerprint_key(&hex_to_key(&key))?;
        return err(format!(
            "the key for {canonical} changed: recorded {a}, presented {b}; refusing to append"
        ));
    }
    let mut out = text.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{canonical} {key}\n"));
    Ok(out)
}

/// Replace a host's recorded key, keeping every other line verbatim.
pub fn save_replace(
    file_text: Option<&str>,
    host: &str,
    key_hex: &str,
) -> Result<String, TrustError> {
    let canonical = canonical_address(host)?;
    let key = key_hex.to_ascii_lowercase();
    let text = file_text.unwrap_or("");
    let mut out = String::new();
    let mut replaced = false;
    for (content, ending) in lines_with_endings(text) {
        let judged = judge_line(content);
        let matches = parse_line(judged)
            .map(|p| p.canonical == canonical)
            .unwrap_or(false);
        if matches {
            if !replaced {
                out.push_str(&format!("{canonical} {key}\n"));
                replaced = true;
            }
            continue;
        }
        out.push_str(content);
        if ending.is_empty() {
            out.push('\n');
        } else {
            out.push_str(ending);
        }
    }
    if !replaced {
        out.push_str(&format!("{canonical} {key}\n"));
    }
    Ok(out)
}

/// Check the file-safety rules against explicit facts. Returns every
/// refusal as one message naming the fix.
pub fn check_safety(
    target: &str,
    kind: &str,
    symlink: bool,
    mode: u32,
    owner: &str,
    euid: u32,
    uid: Option<u32>,
) -> Result<(), TrustError> {
    let _ = (euid, uid);
    let mut problems: Vec<String> = Vec::new();
    if target == "file" && symlink {
        problems
            .push("is a symbolic link; a save would write to its target. Delete the link".into());
    }
    if target == "file" && kind != "regular" {
        problems.push("is not a regular file".into());
    }
    if target == "directory" && kind != "directory" {
        problems.push("is not a directory".into());
    }
    if owner == "other" {
        problems.push("is owned by another user; run chown <uid>".into());
    }
    if mode & 0o022 != 0 {
        if target == "file" {
            problems.push("is group- or world-writable; run chmod 600 <file>".into());
        } else {
            problems.push("is group- or world-writable; run chmod 700 <directory>".into());
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        err(format!("{target} {}", problems.join("; ")))
    }
}

/// Read the trust store for a lookup, applying the file-safety rules first.
/// `Ok(None)` means there is no file, which is an empty store.
///
/// The file must be a regular file and not a symbolic link; it and the directory that
/// holds it (which may be a link, and is checked where it resolves) must be owned by
/// the current user or root and not be group- or world-writable.
#[cfg(unix)]
pub fn read_known_servers(path: &Path) -> Result<Option<String>, TrustError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let shown = path.display();
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return err(format!("cannot read the trust store {shown}: {e}")),
        Ok(link) if link.file_type().is_symlink() => {
            return err(format!(
                "the trust store {shown} is a symbolic link, and a save through it would write to its target. Delete the link (rm {shown}) and trust the server again with the hoardDB command-line tool, or pin the server's fingerprint"
            ));
        }
        Ok(_) => {}
    }
    // O_NOFOLLOW closes the gap between the lstat above and this open.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| TrustError(format!("cannot open the trust store {shown}: {e}")))?;
    let facts = file
        .metadata()
        .map_err(|e| TrustError(format!("cannot read the trust store {shown}: {e}")))?;
    if !facts.is_file() {
        return err(format!(
            "the trust store {shown} is not a regular file; move it away and trust the server again, or pin the server's fingerprint"
        ));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    check_owner_and_mode(
        &shown.to_string(),
        facts.uid(),
        facts.mode(),
        euid,
        "chmod 600",
    )?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let directory_shown = directory.display().to_string();
    let directory_facts = std::fs::metadata(directory).map_err(|e| {
        TrustError(format!(
            "cannot read the trust store's directory {directory_shown}: {e}"
        ))
    })?;
    check_owner_and_mode(
        &directory_shown,
        directory_facts.uid(),
        directory_facts.mode(),
        euid,
        "chmod 700",
    )?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| TrustError(format!("cannot read the trust store {shown}: {e}")))?;
    Ok(Some(text))
}

/// Without POSIX ownership there is nothing to check the file against, so the file
/// store is refused and the fingerprint pin is the way to trust a server.
#[cfg(not(unix))]
pub fn read_known_servers(path: &Path) -> Result<Option<String>, TrustError> {
    err(format!(
        "the trust store {} cannot be checked for safe ownership on this platform; pin the server's fingerprint instead",
        path.display()
    ))
}

#[cfg(unix)]
fn check_owner_and_mode(
    shown: &str,
    owner: u32,
    mode: u32,
    euid: u32,
    chmod: &str,
) -> Result<(), TrustError> {
    if owner != euid && owner != 0 {
        return err(format!(
            "{shown} is owned by user {owner}, not by you or root, so its owner can change which servers you trust. Run: chown {euid} {shown}"
        ));
    }
    if mode & 0o022 != 0 {
        return err(format!(
            "{shown} is group- or world-writable (mode {:o}), so another user can change which servers you trust. Run: {chmod} {shown}",
            mode & 0o777
        ));
    }
    Ok(())
}
