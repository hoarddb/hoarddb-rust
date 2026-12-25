// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! Challenge-response login (scram-argon2id) and user credential derivation.

use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const MECHANISM: &str = "scram-argon2id";
pub const CREDENTIAL_MEMORY_KIB: u64 = 65536;
pub const CREDENTIAL_ITERATIONS: u32 = 3;
pub const CREDENTIAL_PARALLELISM: u32 = 4;
pub const CREDENTIAL_SALT_LEN: usize = 16;
pub const HASH_LEN: usize = 32;

pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    memory_kib: u32,
    parallelism: u32,
) -> Result<[u8; 32], String> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(HASH_LEN))
        .map_err(|e| format!("Argon2id parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| format!("Argon2id hashing: {e}"))?;
    Ok(out)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text.as_bytes())
        .map_err(|e| format!("base64: {e}"))
}

pub fn saslname(username: &str) -> String {
    let mut out = String::new();
    for c in username.chars() {
        match c {
            ',' => out.push_str("=2C"),
            '=' => out.push_str("=3D"),
            other => out.push(other),
        }
    }
    out
}

pub fn client_first_bare(username: &str, client_nonce_b64: &str) -> String {
    format!("n={},r={}", saslname(username), client_nonce_b64)
}

pub fn client_first(username: &str, client_nonce_b64: &str) -> String {
    format!("n,,{}", client_first_bare(username, client_nonce_b64))
}

pub fn server_first(
    client_nonce: &str,
    server_nonce: &str,
    salt: &[u8],
    iterations: u32,
    memory_kib: u32,
    lanes: u32,
) -> String {
    format!(
        "r={}{},s={},i={},k={},l={}",
        client_nonce,
        server_nonce,
        b64(salt),
        iterations,
        memory_kib,
        lanes
    )
}

/// The salted password and StoredKey/ServerKey derived with Argon2id.
/// Prints no key: any of the four is enough to log in as the user or to pose as
/// the server to them.
impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKeys(***)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub salted_password: [u8; 32],
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

pub fn derive_keys(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    memory_kib: u32,
    parallelism: u32,
) -> Result<SessionKeys, String> {
    let salted = argon2id(password, salt, iterations, memory_kib, parallelism)?;
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256(&client_key);
    let server_key = hmac_sha256(&salted, b"Server Key");
    Ok(SessionKeys {
        salted_password: salted,
        client_key,
        stored_key,
        server_key,
    })
}

pub fn auth_message(client_first_bare: &str, server_first: &str, combined_nonce: &str) -> String {
    format!("{client_first_bare},{server_first},c=biws,r={combined_nonce}")
}

pub fn client_final(combined_nonce: &str, proof: &[u8]) -> String {
    format!("c=biws,r={},p={}", combined_nonce, b64(proof))
}

/// Compute the proof and expected server-final text from the keys.
pub fn proof_and_signature(keys: &SessionKeys, auth_message: &str) -> ([u8; 32], [u8; 32]) {
    let hmac = hmac_sha256(&keys.stored_key, auth_message.as_bytes());
    let proof = xor32(&keys.client_key, &hmac);
    let signature = hmac_sha256(&keys.server_key, auth_message.as_bytes());
    (proof, signature)
}

pub fn server_final(signature: &[u8; 32]) -> String {
    format!("v={}", b64(signature))
}

/// Parameters of a server-first challenge message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub combined_nonce: String,
    pub server_nonce: String,
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub memory_kib: u32,
    pub lanes: u32,
}

/// Parse server-first and check the challenge rules:
/// nonce prefix and length, exact attribute order r,s,i,k,l, and the work-factor window.
pub fn parse_challenge(server_first: &str, client_nonce_b64: &str) -> Result<Challenge, String> {
    let parts: Vec<&str> = server_first.split(',').collect();
    if parts.len() != 5 {
        return Err("the challenge does not carry exactly r, s, i, k and l".into());
    }
    let get = |idx: usize, prefix: &str| -> Result<&str, String> {
        parts[idx]
            .strip_prefix(prefix)
            .ok_or_else(|| format!("the challenge attribute {idx} is not {prefix}"))
    };
    let combined = get(0, "r=")?;
    let salt_b64 = get(1, "s=")?;
    let iterations: u32 = get(2, "i=")?
        .parse()
        .map_err(|_| "challenge i is not a number")?;
    let memory_kib: u32 = get(3, "k=")?
        .parse()
        .map_err(|_| "challenge k is not a number")?;
    let lanes: u32 = get(4, "l=")?
        .parse()
        .map_err(|_| "challenge l is not a number")?;
    if !combined.starts_with(client_nonce_b64) {
        return Err("the challenge nonce does not start with the client's own nonce".into());
    }
    let server_nonce = &combined[client_nonce_b64.len()..];
    if server_nonce.len() < 24 {
        return Err("the challenge carries a server nonce shorter than 24 characters".into());
    }
    let salt = unb64(salt_b64)?;
    if !(16..=64).contains(&salt.len()) {
        return Err(format!(
            "the challenge's salt is {} bytes and a cluster accepts 16 to 64",
            salt.len()
        ));
    }
    if !(3..=6).contains(&iterations) {
        return Err(format!(
            "the challenge takes {iterations} iterations and a cluster accepts 3 to 6"
        ));
    }
    if !(65536..=131072).contains(&memory_kib) {
        return Err(format!("the challenge's memory cost is {memory_kib} KiB and a cluster accepts 65536 to 131072 KiB"));
    }
    if !(1..=16).contains(&lanes) {
        return Err(format!(
            "the challenge's parallelism is {lanes} and a cluster accepts 1 to 16"
        ));
    }
    Ok(Challenge {
        combined_nonce: combined.to_string(),
        server_nonce: server_nonce.to_string(),
        salt,
        iterations,
        memory_kib,
        lanes,
    })
}

/// Check server_final against the expected signature.
pub fn verify_server_final(server_final_text: &str, expected_signature: &[u8; 32]) -> bool {
    let Some(v) = server_final_text.strip_prefix("v=") else {
        return false;
    };
    match unb64(v) {
        Ok(bytes) => bytes.len() == 32 && bytes[..] == expected_signature[..],
        Err(_) => false,
    }
}

/// Mask a ScramKey under the server's pepper: HMAC-SHA256(pepper, label || 0x00 || nonce || salt).
pub fn mask_key(pepper: &[u8], label: &str, mask_nonce: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut data = Vec::new();
    data.extend_from_slice(label.as_bytes());
    data.push(0);
    data.extend_from_slice(mask_nonce);
    data.extend_from_slice(salt);
    hmac_sha256(pepper, &data)
}

/// Derive a client-side credential: salt from the caller, StoredKey and ServerKey.
/// Prints the parameters and not the keys.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("algo", &self.algo)
            .field("salt", &self.salt)
            .field("stored_key", &"***")
            .field("server_key", &"***")
            .field("memory", &self.memory)
            .field("iterations", &self.iterations)
            .field("parallelism", &self.parallelism)
            .finish()
    }
}

#[derive(Clone)]
pub struct Credential {
    pub algo: String,
    pub salt: Vec<u8>,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
    pub memory: i64,
    pub iterations: i64,
    pub parallelism: i32,
}

pub fn derive_credential(password: &[u8], salt: &[u8]) -> Result<Credential, String> {
    let keys = derive_keys(
        password,
        salt,
        CREDENTIAL_ITERATIONS,
        CREDENTIAL_MEMORY_KIB as u32,
        CREDENTIAL_PARALLELISM,
    )?;
    Ok(Credential {
        algo: MECHANISM.to_string(),
        salt: salt.to_vec(),
        stored_key: keys.stored_key,
        server_key: keys.server_key,
        memory: CREDENTIAL_MEMORY_KIB as i64,
        iterations: CREDENTIAL_ITERATIONS as i64,
        parallelism: CREDENTIAL_PARALLELISM as i32,
    })
}

pub fn random_salt() -> Result<[u8; 16], String> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| format!("random salt: {e}"))?;
    Ok(salt)
}

pub fn random_nonce_b64() -> Result<String, String> {
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("random nonce: {e}"))?;
    Ok(b64(&nonce))
}
