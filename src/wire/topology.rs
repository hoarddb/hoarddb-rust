// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_TOPOLOGY request and reply.

use super::entries::read_canonical_uvarint;
use crate::rawdoc::{self, RawDoc, RawEntry};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TopologyRequest {
    pub epoch: i64,
    pub state_seq: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub id: String,
    pub state: u8,
    pub votes: bool,
    pub data_addr: String,
    pub client_addr: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Database {
    pub name: String,
    pub id: i64,
    pub rf: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TopologyReply {
    pub epoch: i64,
    pub state_seq: i64,
    pub unchanged: bool,
    pub members: Option<Vec<Member>>,
    pub witnesses: Option<Vec<Member>>,
    pub voters: Option<i32>,
    pub table: Option<Vec<Vec<u16>>>,
    pub databases: Vec<Database>,
}

fn err<T>(m: impl Into<String>) -> Result<T, String> {
    Err(m.into())
}

pub fn decode_topology_request(raw: &[u8]) -> Result<TopologyRequest, String> {
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("a topology request is not a valid BSON document: {e}"))?;
    rawdoc::check_member_order(&doc, &["epoch", "state_seq"])?;
    if doc.entries.len() != 2 {
        return err("a topology request carries epoch and state_seq");
    }
    let epoch = doc.get("epoch").unwrap().as_i64()?;
    let state_seq = doc.get("state_seq").unwrap().as_i64()?;
    if epoch < 0 || state_seq < 0 {
        return err("epoch and state_seq count from 0");
    }
    Ok(TopologyRequest { epoch, state_seq })
}

pub fn encode_topology_request(req: &TopologyRequest) -> Result<Vec<u8>, String> {
    if req.epoch < 0 || req.state_seq < 0 {
        return err("epoch and state_seq count from 0");
    }
    Ok(RawDoc {
        entries: vec![
            RawEntry::i64("epoch", req.epoch),
            RawEntry::i64("state_seq", req.state_seq),
        ],
    }
    .encode())
}

fn check_text(raw: &[u8], what: &str, limit: usize) -> Result<String, String> {
    if raw.len() > limit {
        return err(format!("{what} is above {limit} bytes"));
    }
    let s = std::str::from_utf8(raw).map_err(|_| format!("{what} is not UTF-8"))?;
    Ok(s.to_string())
}

fn read_text<'a>(
    blob: &'a [u8],
    pos: &mut usize,
    what: &str,
    limit: usize,
) -> Result<&'a [u8], String> {
    let (len, used) = read_canonical_uvarint(&blob[*pos..])
        .ok_or_else(|| format!("{what} length is not the shortest varint"))?;
    *pos += used;
    let len = len as usize;
    if len > limit || len > blob.len() - *pos {
        return err(format!("{what} is cut short or longer than {limit} bytes"));
    }
    let out = &blob[*pos..*pos + len];
    *pos += len;
    Ok(out)
}

pub fn decode_members(blob: &[u8]) -> Result<Vec<Member>, String> {
    let (count, used) = read_canonical_uvarint(blob)
        .ok_or("the member count is missing or not the shortest varint")?;
    if count > u16::MAX as u64 {
        return err(format!(
            "{count} members are claimed and a table ranks at most 65535"
        ));
    }
    if count > ((blob.len() - used) / 6) as u64 {
        return err(format!(
            "{count} members are claimed but {} bytes follow",
            blob.len() - used
        ));
    }
    let mut pos = used;
    let mut members: Vec<Member> = Vec::new();
    for index in 0..count {
        if pos + 2 > blob.len() {
            return err(format!(
                "member {index} is cut short: its state and flags bytes are missing"
            ));
        }
        let state = blob[pos];
        let flags = blob[pos + 1];
        pos += 2;
        if !matches!(state, 2..=4) {
            return err(format!(
                "member {index} has state byte {state}: only active (2), down (3) and leaving (4)"
            ));
        }
        if flags & !0x01 != 0 {
            return err(format!(
                "member {index} sets reserved flag bits {:#x}",
                flags & !0x01
            ));
        }
        let id = check_text(read_text(blob, &mut pos, "id", 256)?, "member id", 256)?;
        let data_addr = check_text(
            read_text(blob, &mut pos, "data address", 256)?,
            "member data address",
            256,
        )?;
        let client_addr = check_text(
            read_text(blob, &mut pos, "client address", 256)?,
            "member client address",
            256,
        )?;
        if id.is_empty() || id.as_bytes().contains(&0) {
            return err(format!(
                "member {index} has an empty id or one holding a NUL"
            ));
        }
        if data_addr.is_empty() || data_addr.as_bytes().contains(&0) {
            return err(format!(
                "member {index} has an empty data address or one holding a NUL"
            ));
        }
        if client_addr.as_bytes().contains(&0) {
            return err(format!("member {index} has a client address holding a NUL"));
        }
        if let Some(prev) = members.last() {
            if prev.id >= id {
                return err(format!(
                    "member {id:?} follows {:?}: members are sorted by id bytes with no repeats",
                    prev.id
                ));
            }
        }
        members.push(Member {
            id,
            state,
            votes: flags & 1 != 0,
            data_addr,
            client_addr,
        });
    }
    if pos != blob.len() {
        return err(format!("{} bytes follow the last member", blob.len() - pos));
    }
    Ok(members)
}

pub fn encode_members(members: &[Member]) -> Vec<u8> {
    use super::entries::append_uvarint;
    let mut out = Vec::new();
    append_uvarint(&mut out, members.len() as u64);
    for m in members {
        out.push(m.state);
        out.push(if m.votes { 1 } else { 0 });
        append_uvarint(&mut out, m.id.len() as u64);
        out.extend_from_slice(m.id.as_bytes());
        append_uvarint(&mut out, m.data_addr.len() as u64);
        out.extend_from_slice(m.data_addr.as_bytes());
        append_uvarint(&mut out, m.client_addr.len() as u64);
        out.extend_from_slice(m.client_addr.as_bytes());
    }
    out
}

pub fn decode_table(raw: &[u8], member_count: usize) -> Result<Vec<Vec<u16>>, String> {
    if member_count > u16::MAX as usize {
        return err("too many ranked members");
    }
    let least = 8192 * (1 + member_count);
    if raw.len() < least {
        return err(format!(
            "the table is {} bytes and the members listed need at least {least}",
            raw.len()
        ));
    }
    let mut rows = Vec::with_capacity(8192);
    let mut pos = 0usize;
    let mut listed = vec![false; member_count];
    for slot in 0..8192 {
        let (count, used) = read_canonical_uvarint(&raw[pos..]).ok_or_else(|| {
            format!("slot {slot} at byte {pos} has a count that is not the shortest varint")
        })?;
        pos += used;
        if count != member_count as u64 {
            return err(format!(
                "slot {slot} lists {count} names and the reply has {member_count} ranked members"
            ));
        }
        listed.iter_mut().for_each(|v| *v = false);
        let mut row = Vec::with_capacity(member_count);
        for place in 0..member_count {
            if pos >= raw.len() {
                return err(format!(
                    "slot {slot} has a rank index at byte {pos} that is cut short"
                ));
            }
            let (index, used) = read_canonical_uvarint(&raw[pos..]).ok_or_else(|| {
                format!(
                    "slot {slot} has a rank index at byte {pos} that is not the shortest varint"
                )
            })?;
            pos += used;
            if index >= member_count as u64 || listed[index as usize] {
                return err(format!("slot {slot} names rank index {index}, which is not below {member_count} or is named twice"));
            }
            let _ = place;
            listed[index as usize] = true;
            row.push(index as u16);
        }
        rows.push(row);
    }
    if pos != raw.len() {
        return err(format!(
            "slot 8191 is the last, and {} more bytes follow it",
            raw.len() - pos
        ));
    }
    Ok(rows)
}

pub fn encode_table(rows: &[Vec<u16>]) -> Vec<u8> {
    use super::entries::append_uvarint;
    let mut out = Vec::new();
    for row in rows {
        append_uvarint(&mut out, row.len() as u64);
        for &r in row {
            append_uvarint(&mut out, r as u64);
        }
    }
    out
}

pub fn decode_topology_reply(raw: &[u8]) -> Result<TopologyReply, String> {
    if raw.is_empty() {
        return err("the reply is empty and a topology reply is one document");
    }
    let doc = rawdoc::parse(raw)
        .map_err(|e| format!("a topology reply is not a valid BSON document: {e}"))?;
    rawdoc::check_member_order(
        &doc,
        &[
            "epoch",
            "state_seq",
            "unchanged",
            "members",
            "witnesses",
            "voters",
            "table",
            "databases",
        ],
    )?;
    let mut epoch = None;
    let mut state_seq = None;
    let mut unchanged = false;
    let mut members_blob: Option<Vec<u8>> = None;
    let mut witnesses_blob: Option<Vec<u8>> = None;
    let mut voters: Option<i32> = None;
    let mut table_blob: Option<Vec<u8>> = None;
    let mut databases = Vec::new();
    for e in &doc.entries {
        match e.key.as_str() {
            "epoch" => {
                let v = e.as_i64()?;
                if v < 0 {
                    return err("epoch is negative");
                }
                epoch = Some(v);
            }
            "state_seq" => {
                let v = e.as_i64()?;
                if v < 0 {
                    return err("state_seq is negative");
                }
                state_seq = Some(v);
            }
            "unchanged" => {
                let b = e.as_bool()?;
                if !b {
                    return err("unchanged is written as false; absent unless true");
                }
                unchanged = true;
            }
            "members" => {
                let (sub, b) = e.as_binary()?;
                if sub != 0 {
                    return err("members is binary subtype 0");
                }
                members_blob = Some(b.to_vec());
            }
            "witnesses" => {
                let (sub, b) = e.as_binary()?;
                if sub != 0 {
                    return err("witnesses is binary subtype 0");
                }
                witnesses_blob = Some(b.to_vec());
            }
            "voters" => {
                let v = e.as_i32()?;
                if v < 0 {
                    return err("voters is negative");
                }
                if v != 0 {
                    voters = Some(v);
                } else {
                    return err("voters is written as 0; leave it out");
                }
            }
            "table" => {
                let (sub, b) = e.as_binary()?;
                if sub != 0 {
                    return err("table is binary subtype 0");
                }
                table_blob = Some(b.to_vec());
            }
            "databases" => {
                for item in e.as_array_canonical()? {
                    let d = rawdoc::parse(item.as_document_bytes()?).map_err(|e| e.to_string())?;
                    rawdoc::check_member_order(&d, &["name", "id", "rf"])?;
                    if d.entries.len() != 3 {
                        return err("a topology database row is name, id and rf");
                    }
                    let name = d.get("name").unwrap().as_str()?.to_string();
                    if name.is_empty() || name.len() > 1021 {
                        return err("a database name is 1 to 1021 bytes");
                    }
                    let id = d.get("id").unwrap().as_i64()?;
                    let rf = d.get("rf").unwrap().as_i32()?;
                    if rf < 1 {
                        return err("a database replication factor is 1 or more");
                    }
                    if let Some(prev) = databases.last() {
                        let prev: &Database = prev;
                        if id <= prev.id {
                            return err(format!(
                                "database {name:?} has id {id} after id {}: ids ascend from 1",
                                prev.id
                            ));
                        }
                    }
                    databases.push(Database { name, id, rf });
                }
            }
            _ => unreachable!(),
        }
    }
    let epoch = epoch.ok_or("a topology reply carries epoch")?;
    let state_seq = state_seq.ok_or("a topology reply carries state_seq")?;
    if unchanged {
        if members_blob.is_some()
            || witnesses_blob.is_some()
            || table_blob.is_some()
            || !databases.is_empty()
            || voters.is_some()
        {
            return err(
                "an unchanged reply carries no members, witnesses, table, databases or voters",
            );
        }
        return Ok(TopologyReply {
            epoch,
            state_seq,
            unchanged: true,
            members: None,
            witnesses: None,
            voters: None,
            table: None,
            databases: Vec::new(),
        });
    }
    let members_blob =
        members_blob.ok_or("a reply that is not unchanged carries the members blob")?;
    let table_blob = table_blob.ok_or("a reply that is not unchanged carries the table")?;
    let members = decode_members(&members_blob)?;
    let witnesses = match &witnesses_blob {
        None => None,
        Some(blob) => {
            let w = decode_members(blob)?;
            if w.is_empty() {
                return err("witnesses blob is present with no witness");
            }
            for witness in &w {
                if members.iter().any(|m| m.id == witness.id) {
                    return err(format!(
                        "witness {:?} is both a ranked member and a witness",
                        witness.id
                    ));
                }
            }
            Some(w)
        }
    };
    let table = decode_table(&table_blob, members.len())?;
    Ok(TopologyReply {
        epoch,
        state_seq,
        unchanged: false,
        members: Some(members),
        witnesses,
        voters,
        table: Some(table),
        databases,
    })
}

pub fn encode_topology_reply(reply: &TopologyReply) -> Result<Vec<u8>, String> {
    let mut entries = vec![
        RawEntry::i64("epoch", reply.epoch),
        RawEntry::i64("state_seq", reply.state_seq),
    ];
    if reply.unchanged {
        entries.push(RawEntry::bool("unchanged", true));
        return Ok(RawDoc { entries }.encode());
    }
    let members = reply.members.as_ref().ok_or("missing members")?;
    entries.push(RawEntry::binary("members", 0, &encode_members(members)));
    if let Some(w) = &reply.witnesses {
        if !w.is_empty() {
            entries.push(RawEntry::binary("witnesses", 0, &encode_members(w)));
        }
    }
    if let Some(v) = reply.voters {
        entries.push(RawEntry::i32("voters", v));
    }
    if let Some(t) = &reply.table {
        entries.push(RawEntry::binary("table", 0, &encode_table(t)));
    }
    if !reply.databases.is_empty() {
        let items = reply
            .databases
            .iter()
            .map(|d| {
                let doc = RawDoc {
                    entries: vec![
                        RawEntry::string("name", &d.name),
                        RawEntry::i64("id", d.id),
                        RawEntry::i32("rf", d.rf),
                    ],
                };
                RawEntry::document("item", &doc.encode())
            })
            .collect();
        entries.push(RawEntry::array("databases", items));
    }
    Ok(RawDoc { entries }.encode())
}
