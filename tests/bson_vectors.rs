// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use hoarddb::bson::{self, BsonError, Document, Value};
use serde_json::Value as Json;

fn hex_bytes(v: &Json) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).unwrap()
}

fn parse_int(text: &str) -> i64 {
    text.parse::<i64>()
        .unwrap_or_else(|e| panic!("int {text}: {e}"))
}

fn parse_double(text: &str) -> f64 {
    match text {
        "NaN" => f64::NAN,
        "Infinity" => f64::INFINITY,
        "-Infinity" => f64::NEG_INFINITY,
        "-0" => -0.0,
        other => other.parse::<f64>().unwrap(),
    }
}

fn from_typed(json: &Json) -> Value {
    match json {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::String(s) => Value::String(s.clone()),
        Json::Array(items) => Value::Array(items.iter().map(from_typed).collect()),
        Json::Object(map) => {
            if map.len() == 1 {
                let (key, body) = map.iter().next().unwrap();
                match key.as_str() {
                    "$doc" => {
                        let pairs = body.as_array().expect("$doc array");
                        let mut doc = Document::new();
                        for pair in pairs {
                            let p = pair.as_array().expect("pair");
                            let name = p[0].as_str().expect("key").to_string();
                            doc.push(name, from_typed(&p[1]));
                        }
                        Value::Document(doc)
                    }
                    "$numberInt" => Value::Int32(parse_int(body.as_str().unwrap()) as i32),
                    "$numberLong" => Value::Int64(parse_int(body.as_str().unwrap())),
                    "$numberDouble" => Value::Double(parse_double(body.as_str().unwrap())),
                    "$numberDecimal" => Value::Decimal128(body.as_str().unwrap().to_string()),
                    "$date" => {
                        let n = &body["$numberLong"];
                        Value::DateTime(parse_int(n.as_str().unwrap()))
                    }
                    "$binary" => {
                        let subtype =
                            u8::from_str_radix(body["subType"].as_str().unwrap(), 16).unwrap();
                        let bytes = hex_bytes(&body["hex"]);
                        Value::Binary { subtype, bytes }
                    }
                    "$oid" => {
                        let bytes = hex_bytes(body);
                        let mut oid = [0u8; 12];
                        oid.copy_from_slice(&bytes);
                        Value::ObjectId(oid)
                    }
                    "$timestamp" => Value::Timestamp {
                        t: body["t"].as_u64().unwrap() as u32,
                        i: body["i"].as_u64().unwrap() as u32,
                    },
                    "$regularExpression" => Value::Regex {
                        pattern: body["pattern"].as_str().unwrap().to_string(),
                        options: body["options"].as_str().unwrap().to_string(),
                    },
                    "$code" => Value::JavaScript(body.as_str().unwrap().to_string()),
                    "$codeWithScope" => Value::CodeWithScope {
                        code: body["code"].as_str().unwrap().to_string(),
                        scope: match from_typed(&body["scope"]) {
                            Value::Document(d) => d,
                            other => panic!("scope is {other:?}"),
                        },
                    },
                    "$symbol" => Value::Symbol(body.as_str().unwrap().to_string()),
                    "$undefined" => Value::Undefined,
                    "$minKey" => Value::MinKey,
                    "$maxKey" => Value::MaxKey,
                    "$dbPointer" => {
                        let bytes = hex_bytes(&body["oid"]);
                        let mut oid = [0u8; 12];
                        oid.copy_from_slice(&bytes);
                        Value::DbPointer {
                            namespace: body["namespace"].as_str().unwrap().to_string(),
                            oid,
                        }
                    }
                    other => panic!("unknown typed wrapper {other}"),
                }
            } else {
                panic!("plain object is not a typed value: {json}");
            }
        }
        _ => panic!("unexpected JSON {json}"),
    }
}

fn canon(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::String(s) => out.push_str(&format!("s:{:?}", s)),
        Value::Document(d) => {
            out.push_str("doc{");
            for (k, val) in &d.entries {
                out.push_str(&format!("{:?}=", k));
                canon(val, out);
                out.push(';');
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push_str("arr[");
            for item in items {
                canon(item, out);
                out.push(',');
            }
            out.push(']');
        }
        Value::Int32(i) => out.push_str(&format!("i32:{i}")),
        Value::Int64(i) => out.push_str(&format!("i64:{i}")),
        Value::Double(d) => {
            if d.is_nan() {
                out.push_str("f64:NaN");
            } else {
                out.push_str(&format!("f64:{:016x}", d.to_bits()));
            }
        }
        Value::Decimal128(s) => out.push_str(&format!("dec:{s}")),
        Value::DateTime(ms) => out.push_str(&format!("date:{ms}")),
        Value::Binary { subtype, bytes } => {
            out.push_str(&format!("bin:{:02x}:{}", subtype, hex::encode(bytes)))
        }
        Value::ObjectId(oid) => out.push_str(&format!("oid:{}", hex::encode(oid))),
        Value::Timestamp { t, i } => out.push_str(&format!("ts:{t}:{i}")),
        Value::Regex { pattern, options } => {
            out.push_str(&format!("re:{:?}:{:?}", pattern, options))
        }
        Value::JavaScript(s) => out.push_str(&format!("js:{:?}", s)),
        Value::CodeWithScope { code, scope } => {
            out.push_str(&format!("cws:{:?}", code));
            canon(&Value::Document(scope.clone()), out);
        }
        Value::Symbol(s) => out.push_str(&format!("sym:{:?}", s)),
        Value::Undefined => out.push_str("undefined"),
        Value::MinKey => out.push_str("minkey"),
        Value::MaxKey => out.push_str("maxkey"),
        Value::DbPointer { namespace, oid } => {
            out.push_str(&format!("dbp:{:?}:{}", namespace, hex::encode(oid)))
        }
        Value::Raw { kind, bytes } => {
            out.push_str(&format!("raw:{:02x}:{}", kind, hex::encode(bytes)))
        }
    }
}

fn canon_json_typed(json: &Json) -> String {
    let mut out = String::new();
    canon(&from_typed(json), &mut out);
    out
}

fn canon_bytes(bytes: &[u8]) -> Result<String, BsonError> {
    let doc = bson::decode_document(bytes)?;
    let mut out = String::new();
    canon(&Value::Document(doc), &mut out);
    Ok(out)
}

#[test]
fn every_bson_vector_matches() {
    let raw = std::fs::read_to_string("testdata/bson-vectors/v1.json").unwrap();
    let mut de = serde_json::Deserializer::from_str(&raw);
    de.disable_recursion_limit();
    let file: Json = serde::Deserialize::deserialize(&mut de).unwrap();
    let mut failures = Vec::new();
    let mut count = 0;
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let kind = v["kind"].as_str().unwrap();
        count += 1;
        let outcome: Result<(), String> = match kind {
            "encode" => {
                let doc = match from_typed(&v["document"]) {
                    Value::Document(d) => d,
                    other => panic!("{name}: not a document: {other:?}"),
                };
                let got = bson::encode_document(&doc).map_err(|e| format!("encode failed: {e}"));
                match got {
                    Err(e) => Err(e),
                    Ok(bytes) => {
                        let want = hex_bytes(&v["hex"]);
                        if bytes != want {
                            Err(format!(
                                "encode mismatch:\n got {}\nwant {}",
                                hex::encode(&bytes),
                                hex::encode(&want)
                            ))
                        } else {
                            match canon_bytes(&want) {
                                Err(e) => Err(format!("decode failed: {e}")),
                                Ok(decoded) => {
                                    let expected = canon_json_typed(&v["document"]);
                                    if decoded != expected {
                                        Err(format!(
                                            "round-trip mismatch:\n got {decoded}\nwant {expected}"
                                        ))
                                    } else {
                                        Ok(())
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "decode" => {
                let bytes = hex_bytes(&v["hex"]);
                match bson::decode_document(&bytes) {
                    Err(e) => Err(format!("decode refused: {e}")),
                    Ok(doc) => {
                        let mut got = String::new();
                        canon(&Value::Document(doc), &mut got);
                        let want = canon_json_typed(&v["document"]);
                        if got != want {
                            Err(format!("decode mismatch:\n got {got}\nwant {want}"))
                        } else {
                            Ok(())
                        }
                    }
                }
            }
            "reject" => {
                let bytes = hex_bytes(&v["hex"]);
                match bson::decode_document(&bytes) {
                    Ok(_) => Err(format!("accepted ({}: {})", v["reason"], v["refusal"])),
                    Err(BsonError::Decode(_)) => Ok(()),
                    Err(e) => Err(format!("wrong error class: {e:?}")),
                }
            }
            "encode_refuse" => {
                let doc = match from_typed(&v["document"]) {
                    Value::Document(d) => d,
                    _ => panic!("not a document"),
                };
                match bson::encode_document(&doc) {
                    Ok(_) => Err("encoded but should refuse".into()),
                    Err(BsonError::Encode(_)) => Ok(()),
                    Err(e) => Err(format!("wrong error class: {e:?}")),
                }
            }
            "size" => {
                let recipe = &v["recipe"];
                let key = recipe["key"].as_str().unwrap();
                let fill = recipe["fill"].as_str().unwrap().as_bytes();
                let repeats = recipe["fill_bytes"].as_u64().unwrap() as usize;
                let mut doc = Document::new();
                doc.push(
                    key.to_string(),
                    Value::String(
                        fill.iter()
                            .map(|&b| b as char)
                            .collect::<String>()
                            .repeat(repeats),
                    ),
                );
                match bson::encode_document(&doc) {
                    Err(e) => Err(format!("encode failed: {e}")),
                    Ok(bytes) => {
                        let want_len = v["document_bytes"].as_u64().unwrap() as usize;
                        if bytes.len() != want_len {
                            Err(format!("length {} want {}", bytes.len(), want_len))
                        } else if sha256_hex(&bytes) != v["sha256"].as_str().unwrap() {
                            Err("sha256 mismatch".into())
                        } else {
                            Ok(())
                        }
                    }
                }
            }
            "datetime_floor" => {
                let instant = v["instant"].as_str().unwrap();
                let millis =
                    hoarddb::time::parse_instant_ms(instant).map_err(|e| format!("parse: {e}"));
                match millis {
                    Err(e) => Err(e),
                    Ok(ms) => {
                        let want: i64 = v["expected_millis"].as_str().unwrap().parse().unwrap();
                        if ms != want {
                            Err(format!("millis {ms} want {want}"))
                        } else {
                            let mut d = Document::new();
                            d.push("t".to_string(), Value::DateTime(ms));
                            let bytes = bson::encode_document(&d).unwrap();
                            let want_bytes = hex_bytes(&v["hex"]);
                            if bytes != want_bytes {
                                Err("bytes mismatch".into())
                            } else {
                                Ok(())
                            }
                        }
                    }
                }
            }
            other => Err(format!("unknown kind {other}")),
        };
        if let Err(e) = outcome {
            failures.push(format!("{name}: {e}"));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} bson vectors failed:\n{}",
            failures.len(),
            count,
            failures.join("\n")
        );
    }
    assert_eq!(count, 196);
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
