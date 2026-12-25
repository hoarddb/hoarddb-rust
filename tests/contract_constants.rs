// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use hoarddb::wire::{admin, batch, error, keyed, list, reply, topology};
use serde_json::Value;

fn hexb(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex")).unwrap()
}

#[test]
fn ring_inputs_decode_and_reencode() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/ring-inputs.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let mut failures = Vec::new();
    for row in file["rows"].as_array().unwrap() {
        let name = row["row"].as_str().unwrap();
        let op = row["opcode_name"].as_str().unwrap();
        let payload = hexb(&row["payload_hex"]);
        let res: Result<Vec<u8>, String> = match op {
            "RING_LIST" => {
                list::decode_ring_list(&payload).and_then(|r| list::encode_ring_list(&r))
            }
            "RING_COUNT" => {
                list::decode_ring_count(&payload).and_then(|r| list::encode_ring_count(&r))
            }
            "RING_KEYED" => {
                keyed::decode_ring_keyed(&payload).and_then(|r| keyed::encode_ring_keyed(&r))
            }
            "RING_ADMIN" => {
                admin::decode_ring_admin(&payload).and_then(|r| admin::encode_ring_admin(&r))
            }
            "RING_TOPOLOGY" => topology::decode_topology_request(&payload)
                .and_then(|r| topology::encode_topology_request(&r)),
            "RING_BATCH" => {
                batch::decode_ring_batch(&payload).and_then(|r| batch::encode_ring_batch(&r))
            }
            "RING_GET_MANY" => {
                batch::decode_ring_get_many(&payload).and_then(|r| batch::encode_ring_get_many(&r))
            }
            other => Err(format!("unknown opcode name {other}")),
        };
        match res {
            Ok(again) if again == payload => {}
            Ok(_) => failures.push(format!("{name}: re-encoded bytes differ")),
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} ring-inputs rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(file["rows"].as_array().unwrap().len(), 196);
}

#[test]
fn constants_match_ring_constants() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/ring-constants.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let mut values = std::collections::HashMap::new();
    for group in [
        "opcodes",
        "write_classes",
        "read_classes",
        "verbs",
        "update_operators",
        "key_tags",
        "aggregate_kinds",
        "metrics",
    ] {
        for row in file[group].as_array().unwrap() {
            values.insert(
                (group, row["name"].as_str().unwrap().to_string()),
                row["value"].as_u64().unwrap(),
            );
        }
    }
    assert_eq!(
        values[&("opcodes", "OpRingList".into())],
        hoarddb::frame::op::RING_LIST as u64
    );
    assert_eq!(
        values[&("opcodes", "OpRingKeyed".into())],
        hoarddb::frame::op::RING_KEYED as u64
    );
    assert_eq!(
        values[&("opcodes", "OpRingGetMany".into())],
        hoarddb::frame::op::RING_GET_MANY as u64
    );
    assert_eq!(
        values[&("write_classes", "OpStoreVerb".into())],
        keyed::OP_STORE_VERB as u64
    );
    assert_eq!(
        values[&("write_classes", "OpExtend".into())],
        keyed::OP_EXTEND as u64
    );
    assert_eq!(
        values[&("read_classes", "RingClassAggregate".into())],
        keyed::CLASS_AGGREGATE as u64
    );
    assert_eq!(
        values[&("verbs", "VerbPutMany".into())],
        keyed::VERB_PUT_MANY as u64
    );
    // Every registered code in the constants file has the same number and name.
    for row in file["codes"].as_array().unwrap() {
        let code = row["value"].as_u64().unwrap() as u16;
        assert_eq!(
            error::code_name(code),
            row["name"].as_str().unwrap(),
            "code {code}"
        );
    }
    // Limits the driver enforces locally.
    let limits = |name: &str| -> u64 {
        file["limits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"].as_str() == Some(name))
            .unwrap()["value"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(limits("MaxBatchOps"), 255);
    assert_eq!(limits("MaxPeek"), keyed::MAX_PEEK as u64);
    assert_eq!(limits("MaxFields"), keyed::MAX_FIELDS as u64);
    assert_eq!(limits("MaxPageLimit"), 10000);
    assert_eq!(limits("HeaderLen"), keyed::HEADER_LEN as u64);
    assert_eq!(limits("RingPrologueLen"), keyed::PROLOGUE_LEN as u64);

    let consume: Value = serde_json::from_str(
        &std::fs::read_to_string("testdata/driver-vectors/consume-constants.json").unwrap(),
    )
    .unwrap();
    assert_eq!(consume["claim_max"].as_u64().unwrap(), 100);
    assert_eq!(consume["lease_ms_default"].as_u64().unwrap(), 30000);
    let sl: Value = serde_json::from_str(
        &std::fs::read_to_string("testdata/driver-vectors/server-limits.json").unwrap(),
    )
    .unwrap();
    assert_eq!(sl["min_argon2_memory_kib"].as_u64().unwrap(), 65536);
    assert_eq!(sl["max_argon2_memory_kib"].as_u64().unwrap(), 131072);
    assert_eq!(sl["min_argon2_iterations"].as_u64().unwrap(), 3);
    assert_eq!(sl["max_argon2_iterations"].as_u64().unwrap(), 6);
    assert_eq!(sl["min_argon2_threads"].as_u64().unwrap(), 1);
    assert_eq!(sl["max_argon2_threads"].as_u64().unwrap(), 16);
    assert_eq!(sl["min_salt_len"].as_u64().unwrap(), 16);
    assert_eq!(sl["max_salt_len"].as_u64().unwrap(), 64);
    let _ = (reply::REPLY_MEMBERS.len(),);
}
