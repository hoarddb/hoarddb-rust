// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

use serde_json::Value;

#[test]
fn every_frame_vector_matches() {
    let raw = std::fs::read_to_string("testdata/driver-vectors/v1.json").unwrap();
    let file: Value = serde_json::from_str(&raw).unwrap();
    let mut ran = 0;
    for v in file["vectors"].as_array().unwrap() {
        if v["kind"] != "frame" {
            continue;
        }
        ran += 1;
        let bytes = hex::decode(v["frame_hex"].as_str().unwrap()).unwrap();
        let expect = &v["expect"];
        let got = hoarddb::read_frame(&bytes);
        if expect["result"] == "refuse" {
            let err = got.expect_err("refused frame accepted");
            let want = expect["refuse_because"].as_str().unwrap();
            match want {
                "length-too-small" | "bad-version" => assert!(
                    matches!(err, hoarddb::FrameError::BadFrame(_)),
                    "{}: {err:?}",
                    v["name"]
                ),
                "length-too-large" => assert!(
                    matches!(err, hoarddb::FrameError::TooLarge(_)),
                    "{}: {err:?}",
                    v["name"]
                ),
                "truncated" => assert!(
                    matches!(err, hoarddb::FrameError::Truncated),
                    "{}: {err:?}",
                    v["name"]
                ),
                other => panic!("unknown refuse reason {other}"),
            }
            continue;
        }
        let frame = got.unwrap_or_else(|e| panic!("{} refused: {e:?}", v["name"]));
        assert_eq!(
            frame.opcode as u64,
            expect["opcode"].as_u64().unwrap(),
            "{}",
            v["name"]
        );
        assert_eq!(
            hex::encode(frame.request_id),
            expect["request_id_hex"].as_str().unwrap(),
            "{}",
            v["name"]
        );
        let want_payload = expect["payload_hex"].as_str().unwrap_or("");
        assert_eq!(hex::encode(&frame.payload), want_payload, "{}", v["name"]);
        let reencoded = frame.encode().unwrap();
        assert_eq!(
            hex::encode(reencoded),
            v["frame_hex"].as_str().unwrap(),
            "{}",
            v["name"]
        );
    }
    assert_eq!(ran, 7);
}

#[test]
fn reader_refuses_before_reading_body() {
    let mut cursor = std::io::Cursor::new(vec![1u8, 0xff, 0xff, 0xff, 0x7f]);
    assert!(matches!(
        hoarddb::read_frame_from(&mut cursor),
        Err(hoarddb::FrameError::TooLarge(_))
    ));
}
