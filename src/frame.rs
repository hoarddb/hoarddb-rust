// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! The 22-byte hoardDB frame header and payload codec.

use std::io::{self, Read};

pub const PROTOCOL_VERSION: u8 = 1;
pub const REQUEST_ID_LEN: usize = 16;
pub const HEADER_LEN: usize = 1 + 4 + 1 + REQUEST_ID_LEN;
/// Largest `Length` word: 32 MiB.
pub const MAX_FRAME_LENGTH: usize = 32 * 1024 * 1024;
/// Largest payload that fits one frame.
pub const MAX_PAYLOAD: usize = MAX_FRAME_LENGTH - 1 - REQUEST_ID_LEN;
pub const MIN_FRAME_LENGTH: usize = 1 + REQUEST_ID_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub opcode: u8,
    pub request_id: [u8; REQUEST_ID_LEN],
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Length word below 17, or version not 1.
    BadFrame(&'static str),
    /// Length word above 32 MiB.
    TooLarge(usize),
    /// The stream ended before the whole frame arrived.
    Truncated,
    Io(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::BadFrame(what) => write!(f, "malformed frame: {what}"),
            FrameError::TooLarge(n) => write!(
                f,
                "frame length {n} exceeds the 32 MiB protocol limit ({MAX_FRAME_LENGTH} bytes)"
            ),
            FrameError::Truncated => write!(f, "truncated frame"),
            FrameError::Io(e) => write!(f, "frame I/O: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl Frame {
    pub fn new(opcode: u8, request_id: [u8; REQUEST_ID_LEN], payload: Vec<u8>) -> Self {
        Self {
            opcode,
            request_id,
            payload,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.payload.len() > MAX_PAYLOAD {
            let wanted = self.payload.len() + 1 + REQUEST_ID_LEN;
            return Err(FrameError::TooLarge(wanted));
        }
        let length = MIN_FRAME_LENGTH + self.payload.len();
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(PROTOCOL_VERSION);
        out.extend_from_slice(&(length as u32).to_le_bytes());
        out.push(self.opcode);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        let bytes = self.encode()?;
        out.extend_from_slice(&bytes);
        Ok(())
    }
}

/// Decode a frame from a byte slice that must contain the whole frame and nothing else
/// (extra trailing bytes are ignored here; streams use `read_frame`).
pub fn read_frame(bytes: &[u8]) -> Result<Frame, FrameError> {
    if bytes.len() < 5 {
        return Err(FrameError::Truncated);
    }
    if bytes[0] != PROTOCOL_VERSION {
        return Err(FrameError::BadFrame("version must be 1"));
    }
    let length = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if length < MIN_FRAME_LENGTH {
        return Err(FrameError::BadFrame("length is below 17"));
    }
    if length > MAX_FRAME_LENGTH {
        return Err(FrameError::TooLarge(length));
    }
    if bytes.len() < 5 + length {
        return Err(FrameError::Truncated);
    }
    let body = &bytes[5..5 + length];
    let opcode = body[0];
    let mut request_id = [0u8; REQUEST_ID_LEN];
    request_id.copy_from_slice(&body[1..17]);
    let payload = body[17..].to_vec();
    Ok(Frame {
        opcode,
        request_id,
        payload,
    })
}

/// Read one frame from a blocking reader, checking the 5-byte prefix before allocating.
pub fn read_frame_from<R: Read>(reader: &mut R) -> Result<Frame, FrameError> {
    let mut prefix = [0u8; 5];
    read_exact_or_truncated(reader, &mut prefix)?;
    if prefix[0] != PROTOCOL_VERSION {
        return Err(FrameError::BadFrame("version must be 1"));
    }
    let length = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if length < MIN_FRAME_LENGTH {
        return Err(FrameError::BadFrame("length is below 17"));
    }
    if length > MAX_FRAME_LENGTH {
        return Err(FrameError::TooLarge(length));
    }
    let mut body = vec![0u8; length];
    read_exact_or_truncated(reader, &mut body)?;
    let opcode = body[0];
    let mut request_id = [0u8; REQUEST_ID_LEN];
    request_id.copy_from_slice(&body[1..17]);
    Ok(Frame {
        opcode,
        request_id,
        payload: body[17..].to_vec(),
    })
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), FrameError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == io::ErrorKind::UnexpectedEof
                || e.kind() == io::ErrorKind::ConnectionReset =>
        {
            Err(FrameError::Truncated)
        }
        Err(e) => Err(FrameError::Io(e.to_string())),
    }
}

/// Generate a random version-4 UUID request ID.
pub fn new_request_id() -> [u8; REQUEST_ID_LEN] {
    let mut id = [0u8; REQUEST_ID_LEN];
    getrandom::getrandom(&mut id).expect("operating-system random source");
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

pub fn is_zero_id(id: &[u8; REQUEST_ID_LEN]) -> bool {
    id.iter().all(|&b| b == 0)
}

pub fn hex_id(id: &[u8; REQUEST_ID_LEN]) -> String {
    let mut s = String::with_capacity(32);
    for b in id {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Opcode constants used by ring drivers.
pub mod op {
    pub const AUTH: u8 = 0x01;
    pub const AUTH_OK: u8 = 0x02;
    pub const AUTH_FAIL: u8 = 0x03;
    pub const AUTH_CHALLENGE: u8 = 0x05;
    pub const AUTH_PROOF: u8 = 0x06;
    pub const PING: u8 = 0xA0;
    pub const PONG: u8 = 0xA1;
    pub const ERROR: u8 = 0xA2;
    pub const RING_LIST: u8 = 0xDA;
    pub const RING_COUNT: u8 = 0xDB;
    pub const RING_KEYED: u8 = 0xDC;
    pub const RING_ADMIN: u8 = 0xDD;
    pub const RING_TOPOLOGY: u8 = 0xDE;
    pub const RING_REPLY: u8 = 0xDF;
    pub const RING_BATCH: u8 = 0xE0;
    pub const RING_GET_MANY: u8 = 0xE1;

    pub fn name(code: u8) -> String {
        match code {
            AUTH => "AUTH".into(),
            AUTH_OK => "AUTH_OK".into(),
            AUTH_FAIL => "AUTH_FAIL".into(),
            AUTH_CHALLENGE => "AUTH_CHALLENGE".into(),
            AUTH_PROOF => "AUTH_PROOF".into(),
            PING => "PING".into(),
            PONG => "PONG".into(),
            ERROR => "ERROR".into(),
            RING_LIST => "RING_LIST".into(),
            RING_COUNT => "RING_COUNT".into(),
            RING_KEYED => "RING_KEYED".into(),
            RING_ADMIN => "RING_ADMIN".into(),
            RING_TOPOLOGY => "RING_TOPOLOGY".into(),
            RING_REPLY => "RING_REPLY".into(),
            RING_BATCH => "RING_BATCH".into(),
            RING_GET_MANY => "RING_GET_MANY".into(),
            other => format!("0x{other:02X}"),
        }
    }
}
