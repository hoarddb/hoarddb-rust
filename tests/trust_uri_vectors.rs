// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use hoarddb::trust;
use hoarddb::uri;
use serde_json::Value;

#[test]
fn trust_fingerprint_vectors() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/v1.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let mut count = 0;
    for v in file["vectors"].as_array().unwrap() {
        if v["kind"] != "trust" {
            continue;
        }
        count += 1;
        if let Some(key_hex) = v.get("public_key_hex").and_then(|x| x.as_str()) {
            let key = hex::decode(key_hex).unwrap();
            let got_key = trust::fingerprint_key(&key).unwrap();
            assert_eq!(
                got_key,
                v["fingerprint"].as_str().unwrap(),
                "{} key",
                v["name"]
            );
            let got_cert =
                trust::fingerprint_certificate_pem(v["certificate_pem"].as_str().unwrap()).unwrap();
            assert_eq!(
                got_cert,
                v["fingerprint"].as_str().unwrap(),
                "{} cert",
                v["name"]
            );
        }
        if let Some(ks) = v.get("known_servers") {
            let file_text = ks["file_text"].as_str().unwrap();
            let parsed = trust::parse_known_servers(file_text).map_err(|e| e.to_string());
            if let Some(want) = ks.get("entries") {
                let entries = parsed.unwrap_or_else(|e| panic!("{}: {e}", v["name"]));
                let mut got: Vec<(String, String)> = entries.into_iter().collect();
                got.sort();
                let mut want_vec: Vec<(String, String)> = want
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                    .collect();
                want_vec.sort();
                assert_eq!(got, want_vec, "{}", v["name"]);
            } else {
                let err = match parsed {
                    Ok(_) => panic!("{} parsed but should refuse", v["name"]),
                    Err(e) => e,
                };
                assert!(
                    err.contains(ks["error_contains"].as_str().unwrap()),
                    "{}: {err}",
                    v["name"]
                );
            }
        }
    }
    assert_eq!(count, 9);
}

#[test]
fn trust_vectors() {
    let raw = std::fs::read_to_string("testdata/trust-vectors/v1.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let keys = &file["keys"];
    let _key_a = keys["a"]["hex"].as_str().unwrap();
    let _key_b = keys["b"]["hex"].as_str().unwrap();
    let mut failures = Vec::new();
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let result: Result<(), String> = match v["group"].as_str().unwrap() {
            "canonical" => {
                let got = trust::canonical_address(v["input"].as_str().unwrap());
                if v["refused"].as_bool() == Some(true) {
                    match got {
                        Ok(accepted) => Err(format!("accepted as {accepted:?}")),
                        Err(_) => Ok(()),
                    }
                } else {
                    match got {
                        Ok(s) if s == v["canonical"].as_str().unwrap() => Ok(()),
                        Ok(s) => Err(format!("got {s:?} want {:?}", v["canonical"])),
                        Err(e) => Err(format!("refused: {e}")),
                    }
                }
            }
            "parse" => {
                let got = trust::parse_known_servers(v["file_text"].as_str().unwrap())
                    .map_err(|e| e.to_string());
                if let Some(want) = v.get("entries") {
                    match got {
                        Ok(entries) => {
                            let mut g = entries.clone();
                            g.sort();
                            let mut w: Vec<(String, String)> = want
                                .as_object()
                                .unwrap()
                                .iter()
                                .map(|(k, x)| (k.clone(), x.as_str().unwrap().into()))
                                .collect();
                            w.sort();
                            if g == w {
                                Ok(())
                            } else {
                                Err(format!("got {g:?} want {w:?}"))
                            }
                        }
                        Err(e) => Err(format!("refused: {e}")),
                    }
                } else {
                    let substrings: Vec<&str> = match &v["error_contains"] {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(a) => a.iter().map(|x| x.as_str().unwrap()).collect(),
                        _ => vec![],
                    };
                    match got {
                        Ok(e) => Err(format!("parsed: {e:?}")),
                        Err(e) => {
                            if substrings.iter().all(|s| e.contains(s)) {
                                Ok(())
                            } else {
                                Err(format!("error {e:?} lacks {substrings:?}"))
                            }
                        }
                    }
                }
            }
            "lookup" => {
                let got = trust::lookup_in_text(
                    v["file_text"].as_str().unwrap(),
                    v["host"].as_str().unwrap(),
                    v["presented_key"].as_str().unwrap(),
                );
                match (v["expect"].as_str().unwrap(), got) {
                    ("known", Ok(trust::Lookup::Known)) => Ok(()),
                    ("unknown", Ok(trust::Lookup::Unknown)) => Ok(()),
                    ("changed", Err(e)) => {
                        let a = v["recorded_fingerprint"].as_str().unwrap();
                        let b = v["presented_fingerprint"].as_str().unwrap();
                        if e.contains(a) && e.contains(b) {
                            Ok(())
                        } else {
                            Err(format!("changed error lacks fps: {e}"))
                        }
                    }
                    (w, g) => Err(format!("got {g:?} want {w}")),
                }
            }
            "save" => {
                let existing = v.get("file_text").and_then(|x| x.as_str());
                let action = v["action"].as_str().unwrap();
                let res: Result<String, String> = match action {
                    "append" => trust::save_append(
                        existing,
                        v["host"].as_str().unwrap(),
                        v["key"].as_str().unwrap(),
                    )
                    .map_err(|e| e.to_string()),
                    "replace" => trust::save_replace(
                        existing,
                        v["host"].as_str().unwrap(),
                        v["key"].as_str().unwrap(),
                    )
                    .map_err(|e| e.to_string()),
                    other => panic!("action {other}"),
                };
                if let Some(excl) = v.get("error_contains") {
                    match res {
                        Ok(s) => Err(format!("saved {s:?}")),
                        Err(e) => {
                            let subs: Vec<&str> = excl
                                .as_array()
                                .map(|a| a.iter().map(|x| x.as_str().unwrap()).collect())
                                .unwrap_or_default();
                            if subs.iter().all(|s| e.contains(s)) {
                                Ok(())
                            } else {
                                Err(format!("error {e:?} lacks {subs:?}"))
                            }
                        }
                    }
                } else if let Some(want) = v.get("result_text") {
                    match res {
                        Ok(s) if s == want.as_str().unwrap() => Ok(()),
                        Ok(s) => Err(format!("got {s:?} want {want:?}")),
                        Err(e) => Err(format!("refused: {e}")),
                    }
                } else {
                    Err("save vector has neither result_text nor error_contains".into())
                }
            }
            "safety" => {
                // Build the decision through the public safety predicates.
                let target = v["target"].as_str().unwrap();
                let kind = v["kind"].as_str().unwrap();
                let mode =
                    u32::from_str_radix(v["mode"].as_str().unwrap().trim_start_matches('0'), 8)
                        .unwrap_or(0);
                let owner = v["owner"].as_str().unwrap();
                let symlink = v.get("symlink").and_then(|x| x.as_bool()).unwrap_or(false);
                let uid = std::env::var("UID")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok());
                let euid = unsafe { libc::geteuid() };
                let check = trust::check_safety(target, kind, symlink, mode, owner, euid, uid)
                    .map_err(|e| e.to_string());
                if v["expect"].as_str().unwrap() == "accept" {
                    check.map_err(|e| format!("refused: {e}"))
                } else {
                    match check {
                        Ok(()) => Err("accepted".into()),
                        Err(e) => {
                            let subs: Vec<&str> = v["error_contains"]
                                .as_array()
                                .map(|a| a.iter().map(|x| x.as_str().unwrap()).collect())
                                .unwrap_or_default();
                            if subs.iter().all(|s| e.contains(s)) {
                                Ok(())
                            } else {
                                Err(format!("error {e:?} lacks {subs:?}"))
                            }
                        }
                    }
                }
            }
            other => panic!("group {other}"),
        };
        if let Err(e) = result {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} trust vectors failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn uri_vectors() {
    let raw = std::fs::read_to_string("testdata/uri-vectors/v1.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let mut failures = Vec::new();
    for v in file["cases"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        match uri::parse_uri(v["uri"].as_str().unwrap()) {
            Err(e) => failures.push(format!("{name}: refused: {e}")),
            Ok(parsed) => {
                let expected = &v["expect"];
                let json = serde_json::to_value(&parsed).unwrap();
                if &json != expected {
                    failures.push(format!("{name}: got {json} want {expected}"));
                }
                if let Some(redacted) = v.get("redacted") {
                    let got = parsed.redacted();
                    if got != redacted.as_str().unwrap() {
                        failures.push(format!("{name}: redacted {got:?} want {redacted:?}"));
                    }
                }
            }
        }
    }
    for v in file["invalid"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let text = v["uri"].as_str().unwrap();
        match uri::parse_uri(text) {
            Ok(p) => failures.push(format!("{name}: accepted {p:?}")),
            Err(e) => {
                if !e.contains(v["error_contains"].as_str().unwrap()) {
                    failures.push(format!(
                        "{name}: error {e:?} lacks {:?}",
                        v["error_contains"]
                    ));
                }
                if let Some(excl) = v.get("error_excludes") {
                    for s in excl.as_array().unwrap() {
                        let s = s.as_str().unwrap();
                        if e.contains(s) {
                            failures.push(format!("{name}: error {e:?} leaks {s:?}"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} uri vectors failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
