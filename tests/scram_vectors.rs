// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use hoarddb::auth;
use serde_json::Value;

#[test]
fn scram_argon2id_vectors() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/scram-argon2id.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    // rfc7677 proof arithmetic with PBKDF2 output substituted for the Argon2 output.
    let rfc = &file["rfc7677"];
    let salted: [u8; 32] = hex::decode(rfc["salted_password"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let client_key = auth::hmac_sha256(&salted, b"Client Key");
    let stored_key = auth::sha256(&client_key);
    let server_key = auth::hmac_sha256(&salted, b"Server Key");
    assert_eq!(hex::encode(client_key), rfc["client_key"].as_str().unwrap());
    assert_eq!(hex::encode(stored_key), rfc["stored_key"].as_str().unwrap());
    assert_eq!(hex::encode(server_key), rfc["server_key"].as_str().unwrap());
    let keys = auth::SessionKeys {
        salted_password: salted,
        client_key,
        stored_key,
        server_key,
    };
    let am = rfc["auth_message"].as_str().unwrap();
    let (proof, sig) = auth::proof_and_signature(&keys, am);
    assert_eq!(auth::b64(&proof), rfc["client_proof"].as_str().unwrap());
    assert_eq!(
        auth::server_final(&sig),
        rfc["server_final"].as_str().unwrap()
    );

    let labels = &file["labels"];
    let mut exchange_count = 0;
    for ex in file["exchanges"].as_array().unwrap() {
        exchange_count += 1;
        let password = ex["password"].as_str().unwrap().as_bytes();
        let salt = auth::unb64(ex["salt"].as_str().unwrap()).unwrap();
        let iterations = ex["iterations"].as_u64().unwrap() as u32;
        let memory = ex["memory_kib"].as_u64().unwrap() as u32;
        let lanes = ex["parallelism"].as_u64().unwrap() as u32;
        let keys = auth::derive_keys(password, &salt, iterations, memory, lanes).unwrap();
        assert_eq!(
            hex::encode(keys.salted_password),
            ex["salted_password"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(keys.client_key),
            ex["client_key"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(keys.stored_key),
            ex["stored_key"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(keys.server_key),
            ex["server_key"].as_str().unwrap()
        );
        let bare = auth::client_first_bare(
            ex["username"].as_str().unwrap(),
            ex["client_nonce"].as_str().unwrap(),
        );
        assert_eq!(format!("n,,{bare}"), ex["client_first"].as_str().unwrap());
        let sf = auth::server_first(
            ex["client_nonce"].as_str().unwrap(),
            ex["server_nonce"].as_str().unwrap(),
            &salt,
            iterations,
            memory,
            lanes,
        );
        assert_eq!(sf, ex["server_first"].as_str().unwrap());
        let combined = format!(
            "{}{}",
            ex["client_nonce"].as_str().unwrap(),
            ex["server_nonce"].as_str().unwrap()
        );
        let am = auth::auth_message(&bare, &sf, &combined);
        assert_eq!(am, ex["auth_message"].as_str().unwrap());
        let (proof, sig) = auth::proof_and_signature(&keys, &am);
        assert_eq!(
            auth::client_final(&combined, &proof),
            ex["client_final"].as_str().unwrap()
        );
        assert_eq!(
            auth::server_final(&sig),
            ex["server_final"].as_str().unwrap()
        );
        // Masks.
        let pepper = hex::decode(ex["pepper_key"].as_str().unwrap()).unwrap();
        let mask_nonce = hex::decode(ex["mask_nonce"].as_str().unwrap()).unwrap();
        let sk_label = labels["client_key"].as_str().unwrap(); // placeholder check below
        let _ = sk_label;
        let stored_label = "hoardDB scram-argon2id v1 stored_key";
        let server_label = "hoardDB scram-argon2id v1 server_key";
        let m_sk = auth::mask_key(&pepper, stored_label, &mask_nonce, &salt);
        let m_vk = auth::mask_key(&pepper, server_label, &mask_nonce, &salt);
        assert_eq!(hex::encode(m_sk), ex["mask_stored_key"].as_str().unwrap());
        assert_eq!(hex::encode(m_vk), ex["mask_server_key"].as_str().unwrap());
        assert_eq!(
            hex::encode(auth::xor32(&keys.stored_key, &m_sk)),
            ex["masked_stored_key"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(auth::xor32(&keys.server_key, &m_vk)),
            ex["masked_server_key"].as_str().unwrap()
        );
    }
    assert_eq!(exchange_count, 3);
    for row in file["window"].as_array().unwrap() {
        let iterations = row["iterations"].as_u64().unwrap() as u32;
        let memory = row["memory_kib"].as_u64().unwrap() as u32;
        let lanes = row["parallelism"].as_u64().unwrap() as u32;
        let salt = vec![0u8; row["salt_len"].as_u64().unwrap() as usize];
        let nonce = "A".repeat(24);
        let sf = auth::server_first(&nonce, &nonce, &salt, iterations, memory, lanes);
        let accepted = auth::parse_challenge(&sf, &nonce).is_ok();
        assert_eq!(
            accepted,
            row["accepted"].as_bool().unwrap(),
            "{}",
            row["name"]
        );
    }
}
