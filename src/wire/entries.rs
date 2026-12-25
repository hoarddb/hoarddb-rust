// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_LIST entries blobs: `[slot:2 BE][uvarint idlen][encID][uvarint bodylen][body]`.

pub fn read_canonical_uvarint(raw: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    for (i, &b) in raw.iter().enumerate() {
        if i >= 10 {
            return None;
        }
        if i == 9 && b > 1 {
            return None;
        }
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            // Canonical: shortest encoding.
            let mut buf = [0u8; 10];
            let mut v = value;
            let mut n = 0;
            loop {
                let mut byte = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                buf[n] = byte;
                n += 1;
                if v == 0 {
                    break;
                }
            }
            if n != i + 1 {
                return None;
            }
            return Some((value, i + 1));
        }
        shift += 7;
    }
    None
}

pub fn append_uvarint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// One listed entry: its field id, its encoded key and its value bytes.
pub type ListedEntry = (u16, Vec<u8>, Vec<u8>);

pub fn decode_entries(mut rest: &[u8]) -> Result<Vec<ListedEntry>, String> {
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 2 {
            return Err(
                "a list answer is damaged: a record is cut off before its slot ends".into(),
            );
        }
        let slot = u16::from_be_bytes([rest[0], rest[1]]);
        if slot >= 8192 {
            return Err(format!(
                "a list answer is damaged: record {} names slot {slot}, and there are 8192",
                out.len()
            ));
        }
        rest = &rest[2..];
        let (id_len, used) = read_canonical_uvarint(rest)
            .ok_or("a list answer is damaged: id length is not a shortest uvarint")?;
        rest = &rest[used..];
        if id_len > rest.len() as u64 {
            return Err("a list answer is damaged: id length runs past the bytes".into());
        }
        let enc_id = rest[..id_len as usize].to_vec();
        if enc_id.is_empty() || enc_id.len() > 1024 {
            return Err("a list answer is damaged: an id is 1 to 1024 bytes".into());
        }
        rest = &rest[id_len as usize..];
        let (body_len, used) = read_canonical_uvarint(rest)
            .ok_or("a list answer is damaged: body length is not a shortest uvarint")?;
        rest = &rest[used..];
        if body_len > rest.len() as u64 {
            return Err("a list answer is damaged: body length runs past the bytes".into());
        }
        let body = rest[..body_len as usize].to_vec();
        rest = &rest[body_len as usize..];
        out.push((slot, enc_id, body));
    }
    Ok(out)
}

pub fn encode_entries(entries: &[(u16, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (slot, enc_id, body) in entries {
        out.extend_from_slice(&slot.to_be_bytes());
        append_uvarint(&mut out, enc_id.len() as u64);
        out.extend_from_slice(enc_id);
        append_uvarint(&mut out, body.len() as u64);
        out.extend_from_slice(body);
    }
    out
}
