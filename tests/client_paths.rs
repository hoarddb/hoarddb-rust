// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! Typed client calls against a scripted server: a bucket declaration that changed
//! under the client, what a batch says after a resend, the one deadline of a call,
//! and replies the client cannot read. Every test runs under plain `cargo test`.

mod common;

use common::*;
use hoarddb::rawdoc::{RawDoc, RawEntry};
use hoarddb::wire::{batch, keyed};
use hoarddb::{doc, AggregateDecl, Client, Error, FieldDecl, Update};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn connect(fake: &Fake) -> Client {
    Client::connect(fake.options()).expect("connect to the scripted server")
}

/// One scripted answer: wait, then send a frame, or close the connection.
#[derive(Clone)]
struct Step {
    wait: Duration,
    opcode: u8,
    payload: Vec<u8>,
    close: bool,
}

impl Step {
    fn after(mut self, millis: u64) -> Step {
        self.wait = Duration::from_millis(millis);
        self
    }
}

fn reply(payload: Vec<u8>) -> Step {
    Step {
        wait: Duration::ZERO,
        opcode: RING_REPLY,
        payload,
        close: false,
    }
}

fn refuse(payload: Vec<u8>) -> Step {
    Step {
        opcode: ERROR,
        ..reply(payload)
    }
}

/// Close the connection without answering.
fn lost() -> Step {
    Step {
        close: true,
        ..reply(Vec::new())
    }
}

/// A server that answers RING_ADMIN frames from `admin` and every other frame from
/// `rest`, each list in order, repeating its last step.
fn scripted(admin: Vec<Step>, rest: Vec<Step>) -> Fake {
    let (next_admin, next_rest) = (AtomicUsize::new(0), AtomicUsize::new(0));
    Fake::start(
        |_| Login::Ok,
        move |request, stream| {
            let (script, next) = if request.frame.opcode == RING_ADMIN {
                (&admin, &next_admin)
            } else {
                (&rest, &next_rest)
            };
            let step = &script[next.fetch_add(1, Ordering::SeqCst).min(script.len() - 1)];
            std::thread::sleep(step.wait);
            if step.close {
                return false;
            }
            send(
                stream,
                step.opcode,
                request.frame.request_id,
                step.payload.clone(),
            );
            true
        },
    )
}

/// The reply of a create, alter or describe of a bucket with these (id, name, type) fields.
fn bucket_reply(cmd: &str, bucket_id: &str, version: i64, fields: &[(i32, &str, &str)]) -> Vec<u8> {
    let items = fields
        .iter()
        .map(|(id, name, ty)| {
            RawEntry::document(
                "item",
                &RawDoc {
                    entries: vec![
                        RawEntry::i32("id", *id),
                        RawEntry::string("name", name),
                        RawEntry::string("type", ty),
                    ],
                }
                .encode(),
            )
        })
        .collect();
    RawDoc {
        entries: vec![
            RawEntry::string("cmd", cmd),
            RawEntry::string("bucket_id", bucket_id),
            RawEntry::string("state", "active"),
            RawEntry::i64("decl_version", version),
            RawEntry::i64("schema_version_seen", version),
            RawEntry::array("fields", items),
        ],
    }
    .encode()
}

const RING_GET_MANY: u8 = 0xE1;
const FIRST_ID: &str = "1f4a2c9b7de30015";
const SECOND_ID: &str = "2b7de300151f4a2c";
const USER_FIELDS: [(i32, &str, &str); 3] = [
    (1, "_id_", "any"),
    (2, "Name", "string"),
    (3, "Purchases", "fifoStore"),
];

/// app.User as first declared.
fn user_bucket() -> Step {
    reply(bucket_reply("describe_bucket", FIRST_ID, 1, &USER_FIELDS))
}

/// app.User after another client changed it: an ID, a version and a field list.
fn user_bucket_changed(bucket_id: &str, fields: &[(i32, &str, &str)]) -> Step {
    reply(bucket_reply("describe_bucket", bucket_id, 2, fields))
}

/// The server's refusal of a bucket ID it does not have.
fn unknown_bucket_id_payload(code: i32) -> Vec<u8> {
    error_payload(
        code,
        "this session cannot use that bucket: no bucket has the id the request carried on this node, or the user holds no role on the bucket's database that allows this operation. Nothing was done.",
    )
}

fn unknown_bucket_id(code: i32) -> Step {
    refuse(unknown_bucket_id_payload(code))
}

/// A RING_BATCH or RING_GET_MANY reply: one reply or one error per operation.
fn answers_reply(answers: Vec<Result<Vec<u8>, Vec<u8>>>) -> Step {
    let partial = answers.iter().any(|a| a.is_err());
    let items = answers
        .into_iter()
        .map(|answer| {
            let entry = match answer {
                Ok(reply) => RawEntry::binary("reply", 0, &reply),
                Err(error) => RawEntry::binary("error", 0, &error),
            };
            RawEntry::document(
                "item",
                &RawDoc {
                    entries: vec![entry],
                }
                .encode(),
            )
        })
        .collect();
    reply(
        RawDoc {
            entries: vec![
                RawEntry::string("outcome", if partial { "partial" } else { "ok" }),
                RawEntry::array("answers", items),
            ],
        }
        .encode(),
    )
}

fn same_id(frames: &[Seen]) -> bool {
    frames.iter().all(|f| f.request_id == frames[0].request_id)
}

// ---------------------------------------------------------------------------
// alter_bucket
// ---------------------------------------------------------------------------

#[test]
fn an_alter_refuses_an_aggregate_or_an_expiry_path_it_cannot_declare() {
    let fake = scripted(
        vec![reply(bucket_reply(
            "alter_bucket",
            FIRST_ID,
            2,
            &USER_FIELDS,
        ))],
        vec![lost()],
    );
    let client = connect(&fake);

    let expiring = FieldDecl::new("Visits", "fifoStore").expire_path("at");
    let err = client
        .alter_bucket("app", "User", &[expiring], &[])
        .expect_err("an alter cannot carry an expiry path, so it must not answer Ok");
    assert!(err.to_string().contains("Visits"), "{err}");
    assert!(err.to_string().contains("create_bucket"), "{err}");

    let summed = FieldDecl::new("Orders", "hashStore").aggregate(AggregateDecl {
        store: "Orders".into(),
        kind: "sum".into(),
        field: Some("total".into()),
        by: None,
    });
    let err = client
        .alter_bucket("app", "User", &[summed], &[])
        .expect_err("an alter cannot carry an aggregate, so it must not answer Ok");
    assert!(err.to_string().contains("Orders"), "{err}");

    assert!(
        fake.seen(RING_ADMIN).is_empty(),
        "nothing is sent for an alter that would be applied in part"
    );

    client
        .alter_bucket("app", "User", &[FieldDecl::new("Email", "string")], &[])
        .expect("a plain field is still added");
    assert_eq!(fake.seen(RING_ADMIN).len(), 1);
}

// ---------------------------------------------------------------------------
// A bucket another client dropped and created again
// ---------------------------------------------------------------------------

#[test]
fn a_bucket_created_again_under_its_name_is_described_again_and_read() {
    // 0x03 is PERMISSION_DENIED, 0x01 NOT_FOUND: the refusal has come under both.
    for code in [0x03, 0x01] {
        let fake = scripted(
            vec![user_bucket(), user_bucket_changed(SECOND_ID, &USER_FIELDS)],
            vec![unknown_bucket_id(code), reply(get_found())],
        );
        let client = connect(&fake);
        let found = client
            .bucket("app", "User")
            .get("ada")
            .expect("the document is in the bucket that now has the name");
        assert_eq!(found.get("Name").and_then(|v| v.as_str()), Some("Ada"));

        let sent = fake.seen(RING_KEYED);
        assert_eq!(sent.len(), 2, "sent again after the declaration was read");
        assert!(same_id(&sent), "one request ID for both sends");
        let resent = keyed::decode_ring_keyed(&sent[1].payload).unwrap();
        assert_eq!(
            resent.read.unwrap().bucket_id,
            u64::from_str_radix(SECOND_ID, 16).unwrap(),
            "the second send names the bucket that exists"
        );
        assert_eq!(fake.seen(RING_ADMIN).len(), 2);

        // The declaration read again is kept: the next call starts from it.
        client.bucket("app", "User").get("ada").unwrap();
        assert_eq!(fake.seen(RING_ADMIN).len(), 2);
    }
}

#[test]
fn a_refusal_of_a_bucket_whose_declaration_did_not_change_is_returned() {
    let fake = scripted(
        vec![user_bucket()],
        vec![unknown_bucket_id(0x03), reply(get_found())],
    );
    let client = connect(&fake);
    let err = client.bucket("app", "User").get("ada").unwrap_err();
    assert_eq!(err.ring_code(), Some(0x03), "{err:?}");
    assert_eq!(
        fake.seen(RING_KEYED).len(),
        1,
        "the same request is not sent twice to be refused twice"
    );
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        2,
        "the declaration was checked"
    );
}

// ---------------------------------------------------------------------------
// A field another client dropped and declared again
// ---------------------------------------------------------------------------

#[test]
fn a_store_write_sent_again_after_a_schema_change_names_the_field_as_it_is_now() {
    // Purchases was dropped and declared again: the name is the same, the ID is not.
    let redeclared = [
        (1, "_id_", "any"),
        (2, "Name", "string"),
        (7, "Purchases", "fifoStore"),
    ];
    let fake = scripted(
        vec![user_bucket(), user_bucket_changed(FIRST_ID, &redeclared)],
        vec![
            refuse(error_payload(0x20, "the declaration moved")),
            reply(applied()),
        ],
    );
    let client = connect(&fake);
    client
        .bucket("app", "User")
        .push("ada", "Purchases", &doc! {"item" => "book"})
        .unwrap();

    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(same_id(&sent));
    let field_of = |seen: &Seen| {
        let request = keyed::decode_ring_keyed(&seen.payload).unwrap();
        request.op.unwrap().fields[0].field_id
    };
    assert_eq!(field_of(&sent[0]), 3);
    assert_eq!(
        field_of(&sent[1]),
        7,
        "the second send carries the field ID of the declaration it was built from"
    );
}

// ---------------------------------------------------------------------------
// A field another client added
// ---------------------------------------------------------------------------

const WITH_NEW_FIELDS: [(i32, &str, &str); 5] = [
    (1, "_id_", "any"),
    (2, "Name", "string"),
    (3, "Purchases", "fifoStore"),
    (4, "Email", "string"),
    (5, "Visits", "fifoStore"),
];

/// A client that has app.User's first declaration cached, on a server that now
/// declares Email and Visits as well.
fn client_with_an_old_declaration(rest: Vec<Step>) -> (Fake, Client) {
    let fake = scripted(
        vec![
            user_bucket(),
            user_bucket_changed(FIRST_ID, &WITH_NEW_FIELDS),
        ],
        rest,
    );
    let client = connect(&fake);
    client.describe_bucket("app", "User").unwrap();
    (fake, client)
}

#[test]
fn a_field_added_by_another_client_is_found_by_reading_the_declaration_again() {
    let (fake, client) = client_with_an_old_declaration(vec![reply(applied())]);
    let bucket = client.bucket("app", "User");

    bucket
        .push("ada", "Visits", &doc! {"at" => 1})
        .expect("a store field added since the declaration was cached");
    assert_eq!(fake.seen(RING_ADMIN).len(), 2, "read again once");

    let (fake, client) = client_with_an_old_declaration(vec![reply(applied())]);
    let bucket = client.bucket("app", "User");
    bucket
        .insert("ada", &doc! {"Email" => "ada@example.com"})
        .expect("a scalar field added since the declaration was cached");
    bucket
        .update("ada", &Update::default().set("Email", "a@example.com"))
        .unwrap();
    assert_eq!(fake.seen(RING_ADMIN).len(), 2);
    let sent = fake.seen(RING_KEYED);
    let inserted = keyed::decode_ring_keyed(&sent[0].payload).unwrap();
    assert_eq!(inserted.op.unwrap().fields[0].field_id, 4);
}

#[test]
fn a_field_no_declaration_has_is_refused_after_one_more_look() {
    let (fake, client) = client_with_an_old_declaration(vec![reply(applied())]);
    let bucket = client.bucket("app", "User");
    for _ in 0..2 {
        let err = bucket
            .push("ada", "Nowhere", &doc! {"at" => 1})
            .unwrap_err();
        assert!(err.to_string().contains("\"Nowhere\""), "{err}");
        assert!(err.to_string().contains("not declared"), "{err}");
    }
    assert!(fake.seen(RING_KEYED).is_empty(), "nothing was sent");
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        3,
        "each call looks once more and no call looks twice"
    );
}

#[test]
fn a_batch_takes_a_field_added_by_another_client() {
    let (fake, client) = client_with_an_old_declaration(vec![reply(applied())]);
    let bucket = client.bucket("app", "User");
    let mut batch = client.new_batch();
    bucket
        .batch(&mut batch)
        .insert("ada", &doc! {"Email" => "ada@example.com"})
        .expect("a field added since the declaration was cached");
    assert_eq!(batch.len(), 1);
    assert_eq!(fake.seen(RING_ADMIN).len(), 2);
}

#[test]
fn a_get_many_answered_for_an_old_declaration_is_read_again_once() {
    let fake = scripted(
        vec![user_bucket(), user_bucket_changed(SECOND_ID, &USER_FIELDS)],
        vec![
            answers_reply(vec![Err(unknown_bucket_id_payload(0x03))]),
            answers_reply(vec![Ok(get_found())]),
        ],
    );
    let client = connect(&fake);
    let answers = client
        .bucket("app", "User")
        .get_many(&["ada".to_string()], None)
        .unwrap();
    assert!(answers[0].found, "{answers:?}");

    let sent = fake.seen(RING_GET_MANY);
    assert_eq!(sent.len(), 2);
    let resent = batch::decode_ring_get_many(&sent[1].payload).unwrap();
    assert_eq!(
        resent.reads[0].bucket_id,
        u64::from_str_radix(SECOND_ID, 16).unwrap()
    );

    // A refusal that is still there after the declaration was read is the answer.
    let fake = scripted(
        vec![user_bucket()],
        vec![answers_reply(vec![Err(unknown_bucket_id_payload(0x03))])],
    );
    let client = connect(&fake);
    let answers = client
        .bucket("app", "User")
        .get_many(&["ada".to_string()], None)
        .unwrap();
    assert_eq!(answers[0].error.as_ref().map(|e| e.code), Some(0x03));
    assert_eq!(fake.seen(RING_GET_MANY).len(), 1);
}

#[test]
fn a_batch_answered_for_an_old_declaration_makes_the_next_batch_read_it_again() {
    let fake = scripted(
        vec![
            user_bucket(),
            user_bucket_changed(FIRST_ID, &WITH_NEW_FIELDS),
        ],
        vec![answers_reply(vec![Err(error_payload(
            0x20,
            "the declaration moved",
        ))])],
    );
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let mut first = client.new_batch();
    bucket
        .batch(&mut first)
        .insert("ada", &doc! {"Name" => "Ada"})
        .unwrap();
    let answers = first.send().unwrap();
    assert_eq!(answers[0].error.as_ref().map(|e| e.code), Some(0x20));
    assert_eq!(fake.seen(RING_ADMIN).len(), 1);

    let mut second = client.new_batch();
    bucket
        .batch(&mut second)
        .insert("ada", &doc! {"Name" => "Ada"})
        .unwrap();
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        2,
        "a batch built after the refusal starts from the declaration in force"
    );
}

// ---------------------------------------------------------------------------
// A batch that was sent twice
// ---------------------------------------------------------------------------

fn three_inserts<'a>(client: &'a Client, bucket: &'a hoarddb::Bucket<'a>) -> hoarddb::Batch<'a> {
    let mut batch = client.new_batch();
    {
        let mut writes = bucket.batch(&mut batch);
        for id in ["a", "b", "c"] {
            writes.insert(id, &doc! {"Name" => "x"}).unwrap();
        }
    }
    batch
}

/// A first answer in which two of three operations applied and one was not tried.
fn applied_in_part() -> Step {
    answers_reply(vec![
        Ok(applied()),
        Err(error_with_outcome(0x06, "not attempted", "not_applied")),
        Ok(applied()),
    ])
}

#[test]
fn a_batch_whose_second_send_is_refused_still_says_what_the_first_applied() {
    let fake = scripted(
        vec![user_bucket()],
        vec![
            applied_in_part(),
            refuse(error_with_outcome(0x06, "not attempted", "not_applied")),
        ],
    );
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let answers = three_inserts(&client, &bucket)
        .send()
        .expect("two operations applied: the batch cannot come back as one refusal");
    assert!(fake.seen(RING_BATCH).len() >= 2, "it was sent again");

    for applied in [&answers[0], &answers[2]] {
        let result = applied.result.as_ref().expect("the first answer is kept");
        assert!(result.applied(), "{result:?}");
    }
    let refused = answers[1].error.as_ref().expect("still refused");
    assert_eq!(refused.code, 0x06);
    assert_eq!(
        refused.write_outcome.as_deref(),
        Some("not_applied"),
        "no send applied it"
    );
}

#[test]
fn a_batch_whose_second_send_is_lost_marks_only_what_was_sent_again_unknown() {
    let fake = scripted(vec![user_bucket()], vec![applied_in_part(), lost()]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let answers = three_inserts(&client, &bucket)
        .send()
        .expect("two operations applied: the batch cannot come back as one error");

    assert!(answers[0].result.as_ref().is_some_and(|r| r.applied()));
    assert!(answers[2].result.as_ref().is_some_and(|r| r.applied()));
    let unknown = answers[1].error.as_ref().expect("not answered as applied");
    assert_eq!(
        unknown.write_outcome.as_deref(),
        Some("unknown"),
        "the send that carried it again was lost, so not_applied no longer holds"
    );
    let id = hoarddb::frame::hex_id(&fake.seen(RING_BATCH)[0].request_id);
    assert!(unknown.message.contains(&id), "{}", unknown.message);
}

// ---------------------------------------------------------------------------
// One timeout for one call
// ---------------------------------------------------------------------------

/// The scripted server's options give a request 400 ms. Each step below takes 300 ms,
/// so any call made of two of them has to end before the second is answered.
const LATEST: Duration = Duration::from_millis(560);

#[test]
fn a_call_that_first_reads_the_declaration_has_one_timeout_for_both() {
    let fake = scripted(
        vec![user_bucket().after(300)],
        vec![reply(get_found()).after(300)],
    );
    let client = connect(&fake);
    let started = Instant::now();
    let answer = client.bucket("app", "User").get("ada");
    let took = started.elapsed();
    assert!(
        took < LATEST,
        "a get under a 400 ms timeout came back after {took:?}"
    );
    let err = answer.expect_err("the answer came after the timeout");
    assert!(!err.is_not_found(), "a timeout is not a missing document");
}

#[test]
fn a_call_sent_again_after_a_schema_change_has_one_timeout_for_every_send() {
    let fake = scripted(
        vec![user_bucket(), user_bucket().after(300)],
        vec![
            refuse(error_payload(0x20, "the declaration moved")),
            reply(get_found()).after(300),
        ],
    );
    let client = connect(&fake);
    let started = Instant::now();
    client
        .bucket("app", "User")
        .get("ada")
        .expect_err("the second answer came after the timeout");
    let took = started.elapsed();
    assert!(took < LATEST, "came back after {took:?}");
}

#[test]
fn a_batch_sent_again_has_one_timeout_for_every_send() {
    let fake = scripted(
        vec![user_bucket()],
        vec![
            applied_in_part().after(300),
            answers_reply(vec![Ok(applied()), Ok(applied()), Ok(applied())]).after(300),
        ],
    );
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let batch = three_inserts(&client, &bucket);
    let started = Instant::now();
    let answers = batch.send().unwrap();
    let took = started.elapsed();
    assert!(took < LATEST, "came back after {took:?}");
    assert_eq!(
        answers[1]
            .error
            .as_ref()
            .and_then(|e| e.write_outcome.as_deref()),
        Some("unknown"),
        "the second send was not answered in time"
    );
}

// ---------------------------------------------------------------------------
// A write whose answer cannot be read
// ---------------------------------------------------------------------------

/// The answer of a write that took one element from a store, the element being
/// bytes that are not a document.
fn applied_with_an_unreadable_element() -> Step {
    reply(
        RawDoc {
            entries: vec![
                RawEntry::string("write_outcome", "applied"),
                RawEntry::i32("copies_confirmed", 1),
                RawEntry::bool("found", true),
                RawEntry::array("elements", vec![RawEntry::binary("item", 0, &[9, 9, 9])]),
            ],
        }
        .encode(),
    )
}

#[test]
fn a_write_that_took_an_element_the_driver_cannot_read_is_not_a_failed_read() {
    let hash_bucket = [
        (1, "_id_", "any"),
        (2, "Name", "string"),
        (3, "Purchases", "hashStore"),
    ];
    let fake = scripted(
        vec![user_bucket_changed(FIRST_ID, &hash_bucket)],
        vec![applied_with_an_unreadable_element()],
    );
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    type Call<'c> = Box<dyn Fn() -> Option<Error> + 'c>;
    let calls: [(&str, Call); 5] = [
        ("pop", Box::new(|| bucket.pop("ada", "Purchases").err())),
        (
            "pop_n",
            Box::new(|| bucket.pop_n("ada", "Purchases", 2).err()),
        ),
        (
            "take",
            Box::new(|| bucket.take("ada", "Purchases", "k").err()),
        ),
        (
            "claim",
            Box::new(|| bucket.claim("ada", "Purchases", 1).err()),
        ),
        (
            "inc_after",
            Box::new(|| {
                bucket
                    .inc_after("ada", "Purchases", "k", &doc! {"n" => 1})
                    .err()
            }),
        ),
    ];
    for (position, (name, call)) in calls.iter().enumerate() {
        let err = call().unwrap_or_else(|| panic!("{name} read an element that is not a document"));
        let sent = fake.seen(RING_KEYED);
        assert_eq!(sent.len(), position + 1, "{name} is sent once");
        assert!(
            err.is_unknown_outcome(),
            "{name} changed the store; its error must not read as a read that failed: {err:?}"
        );
        assert_eq!(err.request_id(), Some(sent[position].request_id), "{name}");
        assert!(
            matches!(err.cause(), Some(Error::Decode(_))),
            "{name}: {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn an_unknown_outcome_gives_its_cause_as_the_error_source() {
    let fake = scripted(vec![user_bucket()], vec![lost()]);
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .push("ada", "Purchases", &doc! {"item" => "book"})
        .unwrap_err();
    assert!(err.is_unknown_outcome(), "{err:?}");
    let source = std::error::Error::source(&err).expect("what happened last is the source");
    assert!(
        source.to_string().starts_with("transport:"),
        "an error report that walks the chain reaches the lost connection: {source}"
    );
}

// ---------------------------------------------------------------------------
// Text a program hands to the public parsers
// ---------------------------------------------------------------------------

#[test]
fn an_instant_with_a_character_across_a_field_is_refused_not_a_panic() {
    // Each text is long enough to pass the length check and puts a two-byte
    // character where a fixed-width field is cut out.
    for text in [
        "202\u{e9}-01-01T00:00:00Z",
        "2024-0\u{e9}-01T00:00:00Z",
        "2024-01-01T00:00:0\u{e9}Z0",
        "2024-01-01T00:00:00+0\u{e9}:0",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    ] {
        let parsed = std::panic::catch_unwind(|| hoarddb::time::parse_instant_ms(text));
        let parsed = parsed.unwrap_or_else(|_| panic!("parse_instant_ms panicked on {text:?}"));
        assert!(parsed.is_err(), "{text:?} is not an instant: {parsed:?}");
    }
    assert_eq!(
        hoarddb::time::parse_instant_ms("1970-01-01T00:00:01.5Z"),
        Ok(1500)
    );
}

#[test]
fn a_decimal_with_an_exponent_no_decimal128_has_is_refused_not_a_panic() {
    let long_digits = format!("1{}e2147483647", "0".repeat(40));
    for text in [
        "1.5e-2147483648",
        "0.5e-2147483648",
        "1e2147483647",
        long_digits.as_str(),
        "123456789012345678901234567890123456789e2147483647",
    ] {
        let parsed = std::panic::catch_unwind(|| hoarddb::bson::decimal128_from_string(text));
        let parsed =
            parsed.unwrap_or_else(|_| panic!("decimal128_from_string panicked on {text:?}"));
        assert!(parsed.is_err(), "{text:?} fits no decimal128: {parsed:?}");
    }
    assert!(hoarddb::bson::decimal128_from_string("1.5e3").is_ok());
}

// ---------------------------------------------------------------------------
// A request over the frame limit
// ---------------------------------------------------------------------------

#[test]
fn an_oversize_request_is_refused_with_sizes_that_add_up() {
    let fake = scripted(vec![user_bucket()], vec![lost()]);
    let client = connect(&fake);
    let payload = vec![0u8; hoarddb::MAX_PAYLOAD + 1];
    let err = client.raw_request(PING, payload, None).unwrap_err();
    assert!(
        fake.seen(PING).is_empty(),
        "refused before a byte is written"
    );

    let text = err.to_string();
    let frame = hoarddb::MAX_PAYLOAD + 1 + 17;
    assert_eq!(frame, hoarddb::MAX_FRAME_LENGTH + 1);
    assert!(
        text.contains(&format!("a frame of {frame} bytes")),
        "the frame the request would make is its payload and 17 bytes of header: {text}"
    );
    assert!(
        text.contains(&format!("at most {} bytes", hoarddb::MAX_FRAME_LENGTH)),
        "{text}"
    );
}
