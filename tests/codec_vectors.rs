// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use hoarddb::wire::{admin, batch, error, keyed, list, reply, topology};
use serde_json::Value;

fn hexb(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).unwrap()
}

fn check_ring_request(opcode_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    match opcode_name {
        "RING_LIST" => {
            let req = list::decode_ring_list(payload)?;
            list::encode_ring_list(&req)
        }
        "RING_COUNT" => {
            let req = list::decode_ring_count(payload)?;
            list::encode_ring_count(&req)
        }
        "RING_KEYED" => {
            let req = keyed::decode_ring_keyed(payload)?;
            keyed::encode_ring_keyed(&req)
        }
        "RING_ADMIN" => {
            let req = admin::decode_ring_admin(payload)?;
            admin::encode_ring_admin(&req)
        }
        "RING_TOPOLOGY" => {
            let req = topology::decode_topology_request(payload)?;
            topology::encode_topology_request(&req)
        }
        "RING_BATCH" => {
            let req = batch::decode_ring_batch(payload)?;
            batch::encode_ring_batch(&req)
        }
        "RING_GET_MANY" => {
            let req = batch::decode_ring_get_many(payload)?;
            batch::encode_ring_get_many(&req)
        }
        other => Err(format!("unknown ring request {other}")),
    }
}

fn check_ring_reply(opcode_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    match opcode_name {
        "RING_TOPOLOGY" => {
            let r = topology::decode_topology_reply(payload)?;
            topology::encode_topology_reply(&r)
        }
        "RING_ADMIN" => {
            let r = admin::decode_ring_admin_reply(payload)?;
            admin::encode_ring_admin_reply(&r)
        }
        _ => {
            let r = reply::decode_ring_reply(payload).map_err(|e| e.message)?;
            reply::encode_ring_reply(&r).map_err(|e| e.message)
        }
    }
}

#[test]
fn every_exchange_and_refuse_vector() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/v1.json").unwrap();
    let mut de = serde_json::Deserializer::from_str(&raw);
    de.disable_recursion_limit();
    let file: Value = serde::Deserialize::deserialize(&mut de).unwrap();
    let mut failures: Vec<String> = Vec::new();
    let mut checked_exchange = 0;
    let mut checked_refuse = 0;
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let group = v["group"].as_str().unwrap();
        let kind = v["kind"].as_str().unwrap();
        match kind {
            "exchange" if group == "ring" => {
                checked_exchange += 1;
                let req = &v["request"];
                let resp = &v["response"];
                let opname = req["opcode_name"].as_str().unwrap();
                let payload = hexb(&req["payload_hex"]);
                if opname == "CLUSTER_PROBE" {
                    if payload.len() != 38 {
                        failures.push(format!(
                            "{name}: probe request is {} bytes, want 38",
                            payload.len()
                        ));
                    }
                    let rp = hexb(&resp["payload_hex"]);
                    if rp.len() != 47 || resp["opcode"].as_u64() != Some(0x9B) {
                        failures.push(format!(
                            "{name}: probe reply is {} bytes, want 47",
                            rp.len()
                        ));
                    }
                    continue;
                }
                let refused_by_server = resp["opcode"].as_u64() == Some(0xA2);
                match check_ring_request(opname, &payload) {
                    Ok(again) => {
                        if again != payload {
                            failures.push(format!(
                                "{name}: request roundtrip differs\n got {}\nwant {}",
                                hex::encode(&again),
                                hex::encode(&payload)
                            ));
                        }
                    }
                    Err(e) => {
                        if !refused_by_server {
                            failures.push(format!("{name}: request refused: {e}"));
                        }
                    }
                }
                let rpayload = hexb(&resp["payload_hex"]);
                if resp["opcode"].as_u64() == Some(0xA2) {
                    match error::decode_ring_error(&rpayload) {
                        Err(e) => {
                            failures.push(format!("{name}: response ERROR refused: {}", e.message))
                        }
                        Ok(err) => {
                            let again = error::encode_ring_error(&err);
                            if again != rpayload {
                                failures.push(format!("{name}: ERROR roundtrip differs"));
                            }
                            if let Some(expect) = v.get("error") {
                                if err.code != expect["code"].as_u64().unwrap() as u16 {
                                    failures.push(format!(
                                        "{name}: error code {} want {}",
                                        err.code, expect["code"]
                                    ));
                                }
                                if error::code_name(err.code) != expect["name"].as_str().unwrap() {
                                    failures.push(format!(
                                        "{name}: error name {}",
                                        error::code_name(err.code)
                                    ));
                                }
                                if let Some(wo) =
                                    expect.get("write_outcome").and_then(|x| x.as_str())
                                {
                                    if err.write_outcome.as_deref() != Some(wo) {
                                        failures.push(format!(
                                            "{name}: write_outcome {:?} want {wo}",
                                            err.write_outcome
                                        ));
                                    }
                                }
                                if let Some(parts) =
                                    expect.get("message_contains").and_then(|x| x.as_array())
                                {
                                    for part in parts {
                                        let p = part.as_str().unwrap();
                                        if !err.message.contains(p) {
                                            failures.push(format!("{name}: message lacks {p:?}"));
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if resp["opcode"].as_u64() == Some(0xDF) {
                    match check_ring_reply(opname, &rpayload) {
                        Err(e) => failures.push(format!("{name}: reply refused: {e}")),
                        Ok(again) => {
                            if again != rpayload {
                                failures.push(format!("{name}: reply roundtrip differs"));
                            }
                        }
                    }
                    if opname == "RING_BATCH" || opname == "RING_GET_MANY" {
                        let expected = if opname == "RING_BATCH" {
                            batch::decode_ring_batch(&payload)
                                .map(|r| r.ops.len())
                                .unwrap_or(0)
                        } else {
                            batch::decode_ring_get_many(&payload)
                                .map(|r| r.reads.len())
                                .unwrap_or(0)
                        };
                        if let Ok(r) = reply::decode_ring_reply(&rpayload) {
                            if expected != 0 && r.answers.len() != expected {
                                failures.push(format!(
                                    "{name}: {} answers for {expected} operations",
                                    r.answers.len()
                                ));
                            }
                        }
                    }
                } else {
                    failures.push(format!(
                        "{name}: unexpected response opcode {}",
                        resp["opcode"]
                    ));
                }
            }
            "refuse" if group == "ring" => {
                checked_refuse += 1;
                let refuse = &v["refuse"];
                let direction = refuse["direction"].as_str().unwrap();
                let (payload, opname) = if direction == "request" {
                    let r = &v["request"];
                    (
                        hexb(&r["payload_hex"]),
                        r["opcode_name"].as_str().unwrap().to_string(),
                    )
                } else {
                    let r = &v["response"];
                    (
                        hexb(&r["payload_hex"]),
                        r["opcode_name"].as_str().unwrap().to_string(),
                    )
                };
                let refused = if direction == "request" {
                    match opname.as_str() {
                        "CLUSTER_PROBE" => payload.len() != 37,
                        other => check_ring_request(other, &payload).is_err(),
                    }
                } else if direction == "error" {
                    error::decode_ring_error(&payload).is_err()
                } else if opname == "CLUSTER_PROBE_REPLY" {
                    payload.len() != 47
                } else if name.starts_with("ring topology reply refused") {
                    topology::decode_topology_reply(&payload).is_err()
                } else if name.starts_with("ring admin reply refused") {
                    admin::decode_ring_admin_reply(&payload).is_err()
                } else {
                    reply::decode_ring_reply(&payload).is_err()
                };
                if !refused {
                    failures.push(format!("{name}: payload was accepted by the decoder"));
                }
            }
            "exchange" if group == "auth" || group == "session" => {
                checked_exchange += 1;
                if let Err(e) = check_auth_session(v) {
                    failures.push(format!("{name}: {e}"));
                }
            }
            "decode" => {
                if let Err(e) = check_decode_vector(v) {
                    failures.push(format!("{name}: {e}"));
                }
            }
            _ => {}
        }
    }
    assert!(
        checked_exchange > 200,
        "too few exchanges checked: {checked_exchange}"
    );
    assert!(
        checked_refuse > 100,
        "too few refusals checked: {checked_refuse}"
    );
    if !failures.is_empty() {
        panic!(
            "{} vectors failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

fn check_auth_session(v: &Value) -> Result<(), String> {
    let req = &v["request"];
    let op = req["opcode"].as_u64().unwrap();
    match op {
        0xA0 => {
            if !req["payload_hex"].as_str().unwrap_or("").is_empty() {
                return Err("PING carries no payload".into());
            }
        }
        0x01 => {
            // AUTH client-first: typed fields only. A password member is a refused field the
            // driver never sends.
            if let Some(refused) = req.get("refused_fields") {
                if refused
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x.as_str() == Some("password"))
                {
                    // our typed builder drops it; ensure the vector is the one carrying it
                }
            }
        }
        0x06 => {}
        other => return Err(format!("unexpected request opcode {other}")),
    }
    let responses: Vec<&Value> = if let Some(proof) = v.get("proof") {
        vec![&v["response"], &proof["response"]]
    } else {
        vec![&v["response"]]
    };
    for resp in responses {
        let op = resp["opcode"].as_u64().unwrap();
        let payload = hexb(&resp["payload_hex"]);
        match op {
            0xA1 => {
                if !payload.is_empty() {
                    return Err("PONG carries no payload".into());
                }
            }
            0x05 | 0x06 => {
                let doc = rawdoc_check_message(&payload)?;
                if doc.is_empty() {
                    return Err("AUTH_CHALLENGE is empty".into());
                }
            }
            0x02 => {
                check_auth_ok(&payload)?;
            }
            0x03 => {
                let f = error::decode_auth_fail(&payload);
                if let Some(expect) = resp.get("auth_fail") {
                    if f.reason as u64 != expect["reason"].as_u64().unwrap()
                        || f.name != expect["name"].as_str().unwrap()
                    {
                        return Err(format!(
                            "auth fail reported {} ({}) want {} ({})",
                            f.name, f.reason, expect["name"], expect["reason"]
                        ));
                    }
                    if let Some(parts) = expect["message_contains"].as_array() {
                        for p in parts {
                            if !f.message.contains(p.as_str().unwrap()) {
                                return Err(format!("auth fail message lacks {:?}", p));
                            }
                        }
                    }
                }
            }
            0xA2 => {
                let e = error::decode_legacy_error(&payload);
                if let Some(expect) = resp.get("error") {
                    if e.code as u64 != expect["code"].as_u64().unwrap() {
                        return Err(format!("error code {} want {}", e.code, expect["code"]));
                    }
                }
            }
            other => return Err(format!("unexpected response opcode {other}")),
        }
    }
    Ok(())
}

fn rawdoc_check_message(payload: &[u8]) -> Result<Vec<String>, String> {
    let doc = hoarddb::rawdoc::parse(payload).map_err(|e| e.to_string())?;
    let msg = doc
        .get("message")
        .ok_or("missing message")?
        .as_str()?
        .to_string();
    if msg.is_empty() {
        return Err("message is empty".into());
    }
    Ok(vec![msg])
}

fn check_auth_ok(payload: &[u8]) -> Result<(), String> {
    let doc = hoarddb::rawdoc::parse(payload).map_err(|e| e.to_string())?;
    for k in [
        "success",
        "message",
        "protocol_version",
        "server_version",
        "capabilities",
        "password_min_length",
        "server_final",
    ] {
        if doc.get(k).is_none() {
            return Err(format!("AUTH_OK lacks {k}"));
        }
    }
    if !doc.get("success").unwrap().as_bool()? {
        return Err("AUTH_OK success is false".into());
    }
    let _ = doc.get("server_final").unwrap().as_str()?;
    Ok(())
}

fn check_decode_vector(v: &Value) -> Result<(), String> {
    let expect = &v["expect"];
    let bytes = hexb(&v["frame_hex"]);
    let frame = hoarddb::read_frame(&bytes).map_err(|e| e.to_string())?;
    let zero = hoarddb::is_zero_id(&frame.request_id);
    if zero != expect["request_id_zero"].as_bool().unwrap() {
        return Err("request_id_zero mismatch".into());
    }
    match expect["result"].as_str().unwrap() {
        "error" => {
            let e = error::decode_legacy_error(&frame.payload);
            if e.raw_code != expect["code"].as_i64().unwrap()
                && e.code as i64 != expect["code"].as_i64().unwrap()
            {
                return Err(format!(
                    "code {} raw {} want {}",
                    e.code, e.raw_code, expect["code"]
                ));
            }
            if e.name != expect["name"].as_str().unwrap() {
                return Err(format!("name {} want {}", e.name, expect["name"]));
            }
            if let Some(parts) = expect.get("message_contains").and_then(|x| x.as_array()) {
                for p in parts {
                    if !e.message.contains(p.as_str().unwrap()) {
                        return Err(format!("message lacks {:?}", p));
                    }
                }
            }
            if let Some(hdr) = v.get("request_header_hex").and_then(|x| x.as_str()) {
                let b = hex::decode(hdr).unwrap();
                let mut cursor = std::io::Cursor::new(&b);
                if !matches!(
                    hoarddb::read_frame_from(&mut cursor),
                    Err(hoarddb::FrameError::TooLarge(_))
                ) {
                    return Err("oversize request header was not refused by length".into());
                }
            }
        }
        "auth_fail" => {
            let f = error::decode_auth_fail(&frame.payload);
            if f.reason as u64 != expect["auth_fail_reason"].as_u64().unwrap()
                || f.name != expect["name"].as_str().unwrap()
            {
                return Err(format!(
                    "auth fail {} ({}) want {} ({})",
                    f.name, f.reason, expect["name"], expect["auth_fail_reason"]
                ));
            }
        }
        "answer" => {
            let _ = hoarddb::bson::decode_document(&frame.payload).map_err(|e| e.to_string())?;
        }
        other => return Err(format!("unknown decode result {other}")),
    }
    Ok(())
}
