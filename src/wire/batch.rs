// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! RING_BATCH, RING_GET_MANY and CLUSTER_PROBE request codecs.

use super::keyed::{self, Op, Prologue, RingRead, CLASS_GET, CLASS_GET_FIELDS, PROLOGUE_LEN};

#[derive(Debug, Clone, PartialEq)]
pub struct RingBatchRequest {
    pub prologue: Prologue,
    pub ops: Vec<Op>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RingGetManyRequest {
    pub prologue: Prologue,
    pub reads: Vec<RingRead>,
}

pub fn decode_ring_batch(payload: &[u8]) -> Result<RingBatchRequest, String> {
    if payload.len() > 32 * 1024 * 1024 {
        return Err("a batch request exceeds the frame ceiling".into());
    }
    if payload.len() < PROLOGUE_LEN + 1 {
        return Err(format!("a batch request starts with a 20-byte prologue and a 1-byte count, and this one is {} bytes", payload.len()));
    }
    let prologue = Prologue::decode(payload)?;
    let count = payload[PROLOGUE_LEN] as usize;
    if count == 0 {
        return Err("a batch carries at least one operation and this one says 0".into());
    }
    let mut rest = &payload[PROLOGUE_LEN + 1..];
    let mut ops = Vec::new();
    for index in 0..count {
        if rest.is_empty() {
            return Err(format!(
                "operation {index} of the batch is missing: the count says {count} operations"
            ));
        }
        if keyed::is_read_class(rest[0]) {
            return Err(format!("operation {index} of the batch is a read (class 0x{:02x}) and a batch carries writes only", rest[0]));
        }
        if rest[0] < 1 || rest[0] > 9 {
            return Err(format!(
                "operation {index} of the batch has unknown class 0x{:02x}",
                rest[0]
            ));
        }
        let (op, used) = keyed::decode_client_op_prefix_public(rest)
            .map_err(|e| format!("operation {index} of the batch: {e}"))?;
        ops.push(op);
        rest = &rest[used..];
    }
    if !rest.is_empty() {
        return Err(format!(
            "the batch says {count} operations and {} bytes follow the last one",
            rest.len()
        ));
    }
    Ok(RingBatchRequest { prologue, ops })
}

pub fn encode_ring_batch(req: &RingBatchRequest) -> Result<Vec<u8>, String> {
    if req.ops.is_empty() {
        return Err("a batch carries at least one operation and this one has none".into());
    }
    if req.ops.len() > 255 {
        return Err(format!(
            "a batch of {} operations is too large: at most 255",
            req.ops.len()
        ));
    }
    let mut out = Vec::new();
    req.prologue.encode(&mut out);
    out.push(req.ops.len() as u8);
    for (i, op) in req.ops.iter().enumerate() {
        if !(1..=9).contains(&op.class) {
            return Err(format!("operation {i} of the batch is not a write class"));
        }
        let body =
            keyed::encode_client_op(op).map_err(|e| format!("operation {i} of the batch: {e}"))?;
        out.extend_from_slice(&body);
        if out.len() > 32 * 1024 * 1024 - 1 - 16 {
            return Err(format!("the batch is over the frame size at operation {i}"));
        }
    }
    Ok(out)
}

pub fn decode_ring_get_many(payload: &[u8]) -> Result<RingGetManyRequest, String> {
    if payload.len() > 32 * 1024 * 1024 {
        return Err("a get-many request exceeds the frame ceiling".into());
    }
    if payload.len() < PROLOGUE_LEN + 1 {
        return Err(format!("a get-many request starts with a 20-byte prologue and a 1-byte count, and this one is {} bytes", payload.len()));
    }
    let prologue = Prologue::decode(payload)?;
    let count = payload[PROLOGUE_LEN] as usize;
    if count == 0 {
        return Err("RING_GET_MANY carries 0 keys".into());
    }
    let mut rest = &payload[PROLOGUE_LEN + 1..];
    let mut reads = Vec::new();
    for index in 0..count {
        if rest.len() < 2 {
            return Err(format!("key {index} of {count} is missing: the bytes end"));
        }
        let size = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if size == 0 {
            return Err(format!("key {index} of {count} has a length of 0"));
        }
        if size > rest.len() {
            return Err(format!(
                "key {index} of {count} claims {size} bytes and {} remain",
                rest.len()
            ));
        }
        let body = &rest[..size];
        rest = &rest[size..];
        if body[0] != CLASS_GET && body[0] != CLASS_GET_FIELDS {
            return Err(format!(
                "key {index} of {count} is class 0x{:02x}; a get-many reads get or get_fields only",
                body[0]
            ));
        }
        let read =
            keyed::decode_read_body(body).map_err(|e| format!("key {index} of {count}: {e}"))?;
        if read.options.snapshot.is_some() {
            return Err("get-many cannot read through a dump snapshot".into());
        }
        if !read.options.expand.is_empty() {
            return Err(format!(
                "key {index} of {count} asks for expand; a get-many does not expand"
            ));
        }
        reads.push(read);
    }
    if !rest.is_empty() {
        return Err(format!("{} bytes follow the last key", rest.len()));
    }
    Ok(RingGetManyRequest { prologue, reads })
}

pub fn encode_ring_get_many(req: &RingGetManyRequest) -> Result<Vec<u8>, String> {
    if req.reads.is_empty() {
        return Err("RING_GET_MANY carries 0 keys".into());
    }
    if req.reads.len() > 255 {
        return Err(format!(
            "at most 255 keys go in one get-many frame and this has {}",
            req.reads.len()
        ));
    }
    let mut out = Vec::new();
    req.prologue.encode(&mut out);
    out.push(req.reads.len() as u8);
    for (i, read) in req.reads.iter().enumerate() {
        if read.class != CLASS_GET && read.class != CLASS_GET_FIELDS {
            return Err(format!("key {i} is not get or get_fields"));
        }
        if read.options.snapshot.is_some() {
            return Err("get_many cannot read through a dump snapshot".into());
        }
        if !read.options.expand.is_empty() {
            return Err(format!("key {i} asks for expand"));
        }
        let body = keyed::encode_read_public(read).map_err(|e| format!("key {i}: {e}"))?;
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
    }
    Ok(out)
}
