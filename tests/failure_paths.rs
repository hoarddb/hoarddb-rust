// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! Failure paths against a scripted server: hostile replies, lost answers, the retry
//! rules, the login rules and the trust rules. Every test runs under plain `cargo test`.

mod common;

use common::*;
use hoarddb::rawdoc::{RawDoc, RawEntry};
use hoarddb::{bson, doc, trust, uri, wire, Client, Error, FieldDecl, Frame, Options};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn connect(fake: &Fake) -> Client {
    Client::connect(fake.options()).expect("connect to the scripted server")
}

fn same_id(frames: &[Seen]) -> bool {
    frames.iter().all(|f| f.request_id == frames[0].request_id)
}

fn pong(request: &Request, stream: &mut Stream) -> bool {
    send(stream, PONG, request.frame.request_id, Vec::new());
    true
}

fn ping(client: &Client) -> Result<u8, Error> {
    client.raw_request(PING, Vec::new(), None).map(|f| f.opcode)
}

// ---------------------------------------------------------------------------
// B1: a nested batch reply
// ---------------------------------------------------------------------------

#[test]
fn a_deeply_nested_batch_reply_is_refused_without_recursing() {
    let mut payload = RawDoc {
        entries: vec![RawEntry::bool("found", true)],
    }
    .encode();
    for _ in 0..1000 {
        let answer = RawDoc {
            entries: vec![RawEntry::binary("reply", 0, &payload)],
        };
        payload = RawDoc {
            entries: vec![
                RawEntry::string("outcome", "ok"),
                RawEntry::array("answers", vec![RawEntry::document("0", &answer.encode())]),
            ],
        }
        .encode();
    }
    // Without the fix this overflows the stack and aborts the test process.
    let refusal = wire::reply::decode_ring_reply(&payload).unwrap_err();
    assert!(
        refusal.message.contains("does not nest"),
        "{}",
        refusal.message
    );
}

// ---------------------------------------------------------------------------
// B2: a connection that can no longer be trusted is discarded
// ---------------------------------------------------------------------------

#[test]
fn a_late_reply_and_a_refused_redial_do_not_poison_later_calls() {
    let fake = Fake::start(
        |conn| if conn == 1 { Login::Drop } else { Login::Ok },
        |request, stream| {
            if request.conn == 0 && request.index == 0 {
                std::thread::sleep(Duration::from_millis(900));
            }
            pong(request, stream)
        },
    );
    let client = connect(&fake);
    ping(&client).expect_err("the first reply is later than the request timeout");
    std::thread::sleep(Duration::from_millis(700));
    for attempt in 0..3 {
        assert_eq!(
            ping(&client).map_err(|e| e.to_string()),
            Ok(PONG),
            "call {attempt} after the timeout"
        );
    }
}

#[test]
fn a_reply_under_another_request_id_discards_the_connection() {
    let fake = Fake::start(
        |_| Login::Ok,
        |request, stream| {
            let id = if request.conn == 0 {
                [9; 16]
            } else {
                request.frame.request_id
            };
            send(stream, PONG, id, Vec::new());
            true
        },
    );
    let client = connect(&fake);
    // A ping is safe to send twice, so the driver answers it from a fresh connection.
    assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));
    assert_eq!(
        fake.dials(),
        2,
        "the desynchronised connection was replaced"
    );
}

#[test]
fn a_trickled_reply_cannot_outlive_the_request_timeout() {
    let fake = Fake::start(
        |_| Login::Ok,
        |request, stream| {
            use std::io::Write;
            let bytes = Frame::new(PONG, request.frame.request_id, Vec::new())
                .encode()
                .unwrap();
            for byte in bytes {
                if stream.write_all(&[byte]).is_err() || stream.flush().is_err() {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            true
        },
    );
    let client = connect(&fake);
    let started = Instant::now();
    // The whole frame takes 2.2 s to arrive; each byte arrives inside the 400 ms timeout.
    ping(&client).expect_err("a reply slower than the request timeout");
    assert!(
        started.elapsed() < Duration::from_millis(1800),
        "the call took {:?}; the timeout bounds one resend each, not each socket read",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// B3: a lost write is unknown, and a caller can name the request ID
// ---------------------------------------------------------------------------

#[test]
fn a_lost_push_is_reported_unknown_and_names_its_request_id() {
    let fake = Fake::start(|_| Login::Ok, with_describe(|_, _| false));
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .push("ada", "Purchases", &doc! {"a" => 1})
        .unwrap_err();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(
        sent.len(),
        1,
        "a push whose answer was lost is never sent again"
    );
    assert!(err.is_unknown_outcome(), "{err:?}");
    assert_eq!(err.write_outcome(), Some("unknown"));
    assert_eq!(err.request_id(), Some(sent[0].request_id));
    let text = err.to_string();
    assert!(
        text.contains(&hoarddb::frame::hex_id(&sent[0].request_id)),
        "{text}"
    );
    assert!(text.contains("unknown"), "{text}");
}

#[test]
fn a_store_write_goes_out_under_the_request_id_the_caller_chose() {
    let fake = Fake::start(
        |_| Login::Ok,
        with_describe(|request, stream| {
            send(stream, RING_REPLY, request.frame.request_id, applied());
            true
        }),
    );
    let client = connect(&fake);
    let id = Client::next_request_id();
    let bucket = client.bucket("app", "User").with_request_id(id);
    bucket.push("ada", "Purchases", &doc! {"a" => 1}).unwrap();
    bucket
        .store("ada", "Purchases")
        .push(&doc! {"a" => 1})
        .unwrap();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|f| f.request_id == id), "{sent:?}");
}

#[test]
fn a_lost_insert_is_resent_once_under_its_id_and_then_unknown() {
    let fake = Fake::start(|_| Login::Ok, with_describe(|_, _| false));
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .insert("ada", &doc! {"Name" => "Ada"})
        .unwrap_err();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(
        sent.len(),
        2,
        "an insert is deduped by its ID, so it is resent once"
    );
    assert!(same_id(&sent));
    assert!(err.is_unknown_outcome(), "{err:?}");
    assert_eq!(err.request_id(), Some(sent[0].request_id));
}

#[test]
fn a_lost_get_is_read_again_and_is_never_unknown() {
    let fake = Fake::start(
        |_| Login::Ok,
        with_describe(|request, stream| {
            if request.conn == 0 {
                return false;
            }
            send(stream, RING_REPLY, request.frame.request_id, get_found());
            true
        }),
    );
    let client = connect(&fake);
    let found = client.bucket("app", "User").get("ada").unwrap();
    assert_eq!(found.get("Name").and_then(|v| v.as_str()), Some("Ada"));
    assert!(same_id(&fake.seen(RING_KEYED)));

    let dead = Fake::start(|_| Login::Ok, with_describe(|_, _| false));
    let client = connect(&dead);
    let err = client.bucket("app", "User").get("ada").unwrap_err();
    assert!(!err.is_unknown_outcome(), "a read has no outcome: {err:?}");
    assert_eq!(
        dead.seen(RING_KEYED).len(),
        2,
        "one resend on a fresh connection"
    );
}

// ---------------------------------------------------------------------------
// B4: known_servers file safety on the connect path
// ---------------------------------------------------------------------------

fn known_servers_options(fake: &Fake, path: &std::path::Path) -> Options {
    Options {
        insecure_reason: None,
        fingerprint: None,
        known_servers_path: Some(path.to_path_buf()),
        ..fake.options()
    }
}

fn write_known_servers(fake: &Fake, dir: &std::path::Path, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("known_servers");
    std::fs::write(&path, format!("{} {}\n", fake.addr, fake.key_hex())).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn refused_as_trust(result: Result<Client, Error>) -> String {
    match result {
        Err(Error::Trust(message)) => message,
        Err(other) => panic!("expected a trust refusal, got {other:?}"),
        Ok(_) => panic!("the connection was accepted"),
    }
}

#[test]
fn a_safe_known_servers_file_is_trusted() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let dir = temp_dir("ks-safe");
    let path = write_known_servers(&fake, &dir, 0o600);
    let client = Client::connect(known_servers_options(&fake, &path)).unwrap();
    assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));
}

#[test]
fn a_world_writable_known_servers_file_is_refused() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let dir = temp_dir("ks-0666");
    let path = write_known_servers(&fake, &dir, 0o666);
    let message = refused_as_trust(Client::connect(known_servers_options(&fake, &path)));
    assert!(
        message.contains(&format!("chmod 600 {}", path.display())),
        "{message}"
    );
    assert_eq!(fake.seen(PING).len(), 0);
}

#[test]
fn a_known_servers_file_behind_a_symbolic_link_is_refused() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let dir = temp_dir("ks-link");
    let real = write_known_servers(&fake, &dir, 0o600);
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let message = refused_as_trust(Client::connect(known_servers_options(&fake, &link)));
    assert!(message.contains("symbolic link"), "{message}");
    assert!(message.contains(&link.display().to_string()), "{message}");
}

#[test]
fn a_known_servers_file_in_a_group_writable_directory_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let fake = Fake::start(|_| Login::Ok, pong);
    let dir = temp_dir("ks-dir");
    let path = write_known_servers(&fake, &dir, 0o600);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    let message = refused_as_trust(Client::connect(known_servers_options(&fake, &path)));
    assert!(
        message.contains(&format!("chmod 700 {}", dir.display())),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// B5 and the login rules
// ---------------------------------------------------------------------------

#[test]
fn a_revoked_session_ends_after_one_refused_login() {
    let fake = Fake::start(
        |conn| {
            if conn == 0 {
                Login::Ok
            } else {
                Login::Credentials
            }
        },
        |_, _| false,
    );
    let client = connect(&fake);
    let mut messages = Vec::new();
    for _ in 0..25 {
        messages.push(client.topology().unwrap_err().to_string());
    }
    assert_eq!(
        fake.failed_logins(),
        1,
        "25 calls after the keys were refused; the server locks an address out at 20"
    );
    assert!(
        messages[1..].iter().all(|m| m.contains("CREDENTIALS")),
        "{messages:?}"
    );
    assert_eq!(fake.dials(), 2, "no round trip after the session ended");
}

#[test]
fn a_rate_limited_login_holds_off_instead_of_dialling_again() {
    let fake = Fake::start(
        |conn| {
            if conn == 0 {
                Login::Ok
            } else {
                Login::RateLimited
            }
        },
        |_, _| false,
    );
    let client = connect(&fake);
    for _ in 0..6 {
        let message = client.topology().unwrap_err().to_string();
        assert!(!message.is_empty());
    }
    assert_eq!(fake.dials(), 2, "one refused dial, then the 5 s hold");
    let message = client.topology().unwrap_err().to_string();
    assert!(message.contains("RATE_LIMITED"), "{message}");
}

#[test]
fn an_overloaded_dial_is_tried_again() {
    let fake = Fake::start(
        |conn| {
            if conn == 0 {
                Login::Overloaded
            } else {
                Login::Ok
            }
        },
        pong,
    );
    let client = connect(&fake);
    assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));
    assert_eq!(fake.dials(), 2);
}

// ---------------------------------------------------------------------------
// H1: the retry table
// ---------------------------------------------------------------------------

/// A fake whose keyed answers come from `script` in order; the last entry repeats.
fn keyed_script(script: Vec<(u8, Vec<u8>)>) -> Fake {
    let next = AtomicUsize::new(0);
    Fake::start(
        |_| Login::Ok,
        with_describe(move |request, stream| {
            if request.frame.opcode == RING_TOPOLOGY {
                send(
                    stream,
                    RING_REPLY,
                    request.frame.request_id,
                    vector_response("ring topology: a single node"),
                );
                return true;
            }
            let step = next.fetch_add(1, Ordering::SeqCst).min(script.len() - 1);
            let (opcode, payload) = script[step].clone();
            send(stream, opcode, request.frame.request_id, payload);
            true
        }),
    )
}

fn refusal(code: i32) -> (u8, Vec<u8>) {
    (ERROR, error_payload(code, "the scripted refusal"))
}

#[test]
fn a_read_refused_for_now_is_sent_again_under_its_id_until_the_deadline() {
    for code in [0x06, 0x16, 0x2C] {
        let fake = keyed_script(vec![refusal(code)]);
        let client = connect(&fake);
        let err = client.bucket("app", "User").get("ada").unwrap_err();
        let sent = fake.seen(RING_KEYED);
        assert!(
            sent.len() > 1,
            "code {code:#x}: sent {} time(s)",
            sent.len()
        );
        assert!(same_id(&sent), "code {code:#x}");
        assert_eq!(
            err.ring_code(),
            Some(code as u16),
            "the last refusal is the answer"
        );
        assert!(!err.is_unknown_outcome());
        assert_eq!(fake.dials(), 1, "a ring refusal leaves the connection open");
    }
}

#[test]
fn a_read_succeeds_when_the_node_becomes_available() {
    let fake = keyed_script(vec![refusal(0x06), (RING_REPLY, get_found())]);
    let client = connect(&fake);
    client.bucket("app", "User").get("ada").unwrap();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(same_id(&sent));
}

#[test]
fn stale_epoch_refreshes_the_topology_once_and_resends_under_the_same_id() {
    let fake = keyed_script(vec![refusal(0x14), (RING_REPLY, get_found())]);
    let client = connect(&fake);
    client.bucket("app", "User").get("ada").unwrap();
    assert_eq!(fake.seen(RING_TOPOLOGY).len(), 1);
    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(same_id(&sent));

    let stuck = keyed_script(vec![refusal(0x14)]);
    let client = connect(&stuck);
    let err = client.bucket("app", "User").get("ada").unwrap_err();
    assert_eq!(err.ring_code(), Some(0x14));
    assert_eq!(stuck.seen(RING_KEYED).len(), 2, "one resend, never a loop");
}

#[test]
fn schema_not_current_rereads_the_declaration_and_resends_under_the_same_id() {
    let fake = keyed_script(vec![refusal(0x20), (RING_REPLY, get_found())]);
    let client = connect(&fake);
    client.bucket("app", "User").get("ada").unwrap();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(
        same_id(&sent),
        "the retry rule asks for the same request ID"
    );
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        2,
        "the declaration was read again"
    );
}

#[test]
fn not_authenticated_logs_in_again_and_resends_a_read_once() {
    let fake = keyed_script(vec![refusal(0x0C), (RING_REPLY, get_found())]);
    let client = connect(&fake);
    client.bucket("app", "User").get("ada").unwrap();
    assert_eq!(
        fake.dials(),
        2,
        "that connection was replaced by a fresh login"
    );
    assert!(same_id(&fake.seen(RING_KEYED)));

    let fake = keyed_script(vec![refusal(0x0C)]);
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .push("ada", "Purchases", &doc! {"a" => 1})
        .unwrap_err();
    assert_eq!(fake.seen(RING_KEYED).len(), 1, "only a read is resent");
    assert_eq!(err.ring_code(), Some(0x0C));
    assert!(err.to_string().contains("the scripted refusal"), "{err}");
}

fn not_owner(owner_addr: &str) -> (u8, Vec<u8>) {
    let detail = RawDoc {
        entries: vec![
            RawEntry::string("owner", "n2"),
            RawEntry::string("owner_addr", owner_addr),
            RawEntry::i64("epoch", 4),
            RawEntry::i32("slot", 5),
        ],
    };
    let payload = RawDoc {
        entries: vec![
            RawEntry::i32("code", 0x13),
            RawEntry::string("message", "this node does not own the slot"),
            RawEntry::document("detail", &detail.encode()),
        ],
    };
    (ERROR, payload.encode())
}

#[test]
fn not_owner_is_followed_once_to_the_owner_under_the_same_id() {
    let owner = keyed_script(vec![(RING_REPLY, get_found())]);
    let first = keyed_script(vec![not_owner(&owner.addr)]);
    let client = connect(&first);
    client.bucket("app", "User").get("ada").unwrap();
    let asked = first.seen(RING_KEYED);
    let answered = owner.seen(RING_KEYED);
    assert_eq!((asked.len(), answered.len()), (1, 1));
    assert_eq!(asked[0].request_id, answered[0].request_id);

    let elsewhere = keyed_script(vec![not_owner("127.0.0.1:1")]);
    let first = keyed_script(vec![not_owner(&elsewhere.addr)]);
    let client = connect(&first);
    let err = client.bucket("app", "User").get("ada").unwrap_err();
    assert_eq!(err.ring_code(), Some(0x13), "a second redirect is surfaced");
    assert_eq!(first.seen(RING_KEYED).len(), 1);
    assert_eq!(elsewhere.seen(RING_KEYED).len(), 1, "never chased");
}

fn unavailable(write_outcome: Option<&str>) -> (u8, Vec<u8>) {
    let payload = match write_outcome {
        Some(word) => error_with_outcome(0x06, "the node cannot answer now", word),
        None => error_payload(0x06, "the node cannot answer now"),
    };
    (ERROR, payload)
}

#[test]
fn a_push_is_resent_only_after_not_applied() {
    let fake = keyed_script(vec![
        unavailable(Some("not_applied")),
        (RING_REPLY, applied()),
    ]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    bucket.push("ada", "Purchases", &doc! {"a" => 1}).unwrap();
    let sent = fake.seen(RING_KEYED);
    assert_eq!(sent.len(), 2);
    assert!(same_id(&sent));

    for word in [None, Some("unknown")] {
        let fake = keyed_script(vec![unavailable(word)]);
        let client = connect(&fake);
        let err = client
            .bucket("app", "User")
            .push("ada", "Purchases", &doc! {"a" => 1})
            .unwrap_err();
        assert_eq!(
            fake.seen(RING_KEYED).len(),
            1,
            "{word:?}: a second push could apply twice"
        );
        assert!(err.is_unknown_outcome(), "{word:?}: {err:?}");
        assert_eq!(
            err.ring_code(),
            Some(0x06),
            "the server's refusal stays reachable"
        );
    }

    let fake = keyed_script(vec![unavailable(Some("applied"))]);
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .push("ada", "Purchases", &doc! {"a" => 1})
        .unwrap_err();
    assert_eq!(fake.seen(RING_KEYED).len(), 1);
    assert!(
        !err.is_unknown_outcome(),
        "applied is a stated outcome: {err:?}"
    );
    assert_eq!(err.write_outcome(), Some("applied"));
}

#[test]
fn an_insert_is_resent_under_its_id_whatever_the_refusal_says() {
    for word in [None, Some("unknown"), Some("applied"), Some("not_applied")] {
        let fake = keyed_script(vec![unavailable(word), (RING_REPLY, applied())]);
        let client = connect(&fake);
        client
            .bucket("app", "User")
            .insert("ada", &doc! {"Name" => "Ada"})
            .unwrap();
        let sent = fake.seen(RING_KEYED);
        assert_eq!(sent.len(), 2, "{word:?}");
        assert!(same_id(&sent), "{word:?}");
    }
    let fake = keyed_script(vec![unavailable(None)]);
    let client = connect(&fake);
    let err = client
        .bucket("app", "User")
        .insert("ada", &doc! {"Name" => "Ada"})
        .unwrap_err();
    assert!(
        err.is_unknown_outcome(),
        "ended on UNAVAILABLE with no word: {err:?}"
    );
    assert!(fake.seen(RING_KEYED).len() > 1);
}

/// A fake whose admin answers come from `script` in order; the last entry repeats.
fn admin_script(script: Vec<(u8, Vec<u8>)>) -> Fake {
    let next = AtomicUsize::new(0);
    Fake::start(
        |_| Login::Ok,
        move |request, stream| {
            let step = next.fetch_add(1, Ordering::SeqCst).min(script.len() - 1);
            let (opcode, payload) = script[step].clone();
            if opcode == 0 {
                return false;
            }
            send(stream, opcode, request.frame.request_id, payload);
            true
        },
    )
}

/// Close the connection without answering.
fn lost() -> (u8, Vec<u8>) {
    (0, Vec::new())
}

#[test]
fn an_alter_or_a_drop_whose_answer_was_lost_is_sent_once() {
    let fake = admin_script(vec![lost()]);
    let client = connect(&fake);
    let err = client
        .alter_bucket("app", "User", &[FieldDecl::new("X", "string")], &[])
        .unwrap_err();
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        1,
        "an alter is never repeated blindly"
    );
    assert!(err.is_unknown_outcome(), "{err:?}");
    assert!(err.to_string().contains("describe"), "{err}");

    let fake = admin_script(vec![lost()]);
    let client = connect(&fake);
    let err = client.drop_bucket("app", "User", "User").unwrap_err();
    assert_eq!(
        fake.seen(RING_ADMIN).len(),
        1,
        "a drop is never repeated blindly"
    );
    assert!(err.is_unknown_outcome(), "{err:?}");
}

#[test]
fn a_create_is_repeated_under_its_one_id() {
    let fake = admin_script(vec![
        unavailable(Some("not_applied")),
        lost(),
        (RING_REPLY, vector_response("ring admin: create a database")),
    ]);
    let client = connect(&fake);
    client.create_database("app", 1).unwrap();
    let sent = fake.seen(RING_ADMIN);
    assert_eq!(sent.len(), 3);
    assert!(same_id(&sent));

    let fake = admin_script(vec![unavailable(Some("not_applied"))]);
    let client = connect(&fake);
    let err = client.create_database("app", 1).unwrap_err();
    assert!(fake.seen(RING_ADMIN).len() > 1);
    assert!(
        !err.is_unknown_outcome(),
        "every attempt said not_applied: {err:?}"
    );
    assert_eq!(err.ring_code(), Some(0x06));

    let fake = admin_script(vec![unavailable(Some("not_applied")), unavailable(None)]);
    let client = connect(&fake);
    let err = client.create_database("app", 1).unwrap_err();
    assert!(
        err.is_unknown_outcome(),
        "one attempt left it unknown: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// H2: a reply to another command
// ---------------------------------------------------------------------------

#[test]
fn a_reply_to_another_command_is_an_error_and_never_a_panic() {
    let fake = admin_script(vec![(
        RING_REPLY,
        vector_response("ring admin: describe_user"),
    )]);
    let client = connect(&fake);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.create_database("x", 0)
    }));
    let err = outcome.expect("no panic").unwrap_err();
    assert!(
        err.is_unknown_outcome(),
        "a create whose answer is unusable: {err:?}"
    );
}

#[test]
fn no_admin_call_panics_on_any_admin_reply_of_the_vectors() {
    let current = Arc::new(Mutex::new(Vec::new()));
    let reply = current.clone();
    let fake = Fake::start(
        |_| Login::Ok,
        move |request, stream| {
            let payload = reply.lock().unwrap().clone();
            send(stream, RING_REPLY, request.frame.request_id, payload);
            true
        },
    );
    let client = Client::connect(Options {
        request_timeout: Duration::from_secs(5),
        ..fake.options()
    })
    .unwrap();
    let page = hoarddb::PageRequest::default();
    let grant = [hoarddb::Grant {
        role: "read".into(),
        db: "app".into(),
    }];
    type Call<'a> = (&'a str, Box<dyn Fn() -> bool + 'a>);
    let calls: Vec<Call> = vec![
        (
            "create_database",
            Box::new(|| client.create_database("a", 1).is_ok()),
        ),
        (
            "alter_database_rf",
            Box::new(|| client.alter_database_rf("a", 2).is_ok()),
        ),
        (
            "make_database_durable",
            Box::new(|| client.make_database_durable("a").is_ok()),
        ),
        (
            "sync_database",
            Box::new(|| client.sync_database("a").is_ok()),
        ),
        (
            "show_databases",
            Box::new(|| client.show_databases(&page).is_ok()),
        ),
        (
            "describe_database",
            Box::new(|| client.describe_database("a", &page).is_ok()),
        ),
        (
            "create_bucket",
            Box::new(|| {
                client
                    .create_bucket("a", "B", &[FieldDecl::new("Name", "string")])
                    .is_ok()
            }),
        ),
        (
            "alter_bucket",
            Box::new(|| {
                client
                    .alter_bucket("a", "B", &[FieldDecl::new("X", "string")], &[])
                    .is_ok()
            }),
        ),
        (
            "drop_bucket",
            Box::new(|| client.drop_bucket("a", "B", "B").is_ok()),
        ),
        (
            "describe_bucket",
            Box::new(|| client.describe_bucket("a", "B").is_ok()),
        ),
        (
            "show_buckets",
            Box::new(|| client.show_buckets("a", &page).is_ok()),
        ),
        (
            "create_user",
            Box::new(|| {
                client
                    .create_user("bob", "long-enough-password", &grant, 0)
                    .is_ok()
            }),
        ),
        (
            "alter_user_enabled",
            Box::new(|| client.alter_user_enabled("bob", false, None).is_ok()),
        ),
        (
            "alter_user_roles",
            Box::new(|| client.alter_user_roles("bob", &grant).is_ok()),
        ),
        (
            "drop_user",
            Box::new(|| client.drop_user("bob", None).is_ok()),
        ),
        (
            "grant_role",
            Box::new(|| client.grant_role("bob", "read", "app").is_ok()),
        ),
        (
            "revoke_role",
            Box::new(|| client.revoke_role("bob", "read", "app").is_ok()),
        ),
        ("show_users", Box::new(|| client.show_users().is_ok())),
        (
            "describe_user",
            Box::new(|| client.describe_user("bob").is_ok()),
        ),
        ("describe_node", Box::new(|| client.describe_node().is_ok())),
    ];
    let mut panics = Vec::new();
    let mut accepted = 0;
    let replies = admin_replies();
    assert!(
        replies.len() > 40,
        "{} admin replies in the vectors",
        replies.len()
    );
    for (name, payload) in &replies {
        *current.lock().unwrap() = payload.clone();
        for (call, run) in &calls {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
                Ok(true) => accepted += 1,
                Ok(false) => {}
                Err(_) => panics.push(format!("{call} answered with {name:?}")),
            }
        }
    }
    assert!(
        panics.is_empty(),
        "{} panics:\n{}",
        panics.len(),
        panics.join("\n")
    );
    assert!(
        accepted > 10,
        "only {accepted} call and reply pairs were accepted"
    );
}

// ---------------------------------------------------------------------------
// H3 to H7
// ---------------------------------------------------------------------------

#[test]
fn a_fingerprint_with_a_character_across_the_prefix_is_refused_not_a_panic() {
    let parsed = std::panic::catch_unwind(|| trust::parse_fingerprint("SHA256\u{e9}aa"));
    assert!(parsed.expect("no panic").is_err());
    let parsed = std::panic::catch_unwind(|| {
        uri::parse_uri("hoarddb://h/?fingerprint=SHA256%C3%A9aa").is_err()
    });
    assert_eq!(parsed.ok(), Some(true));
    let connected = std::panic::catch_unwind(|| {
        Client::connect(Options {
            addr: "127.0.0.1:1".into(),
            fingerprint: Some("SHA25\u{e9}:aa".into()),
            ..Default::default()
        })
        .is_err()
    });
    assert_eq!(connected.ok(), Some(true));
}

#[test]
fn an_ipv6_address_in_brackets_connects() {
    let err = Client::connect(Options {
        addr: "[::1]:1".into(),
        password: "x".into(),
        insecure_reason: Some("a closed port".into()),
        dial_timeout: Duration::from_millis(500),
        ..Default::default()
    })
    .err()
    .expect("nothing listens on port 1");
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    assert!(err.to_string().contains("[::1]:1"), "{err}");
    assert!(!err.to_string().contains("dns name"), "{err}");

    // The connect itself needs an IPv6 loopback, which a container may not have.
    match Fake::start_on("[::1]:0", ed25519_cert(), |_| Login::Ok, pong) {
        Ok(fake) => {
            let client = connect(&fake);
            assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));
        }
        Err(e) => eprintln!("NOTE: no IPv6 loopback here ({e}); the connect over ::1 was not run"),
    }
}

#[test]
fn a_wrong_pin_is_refused_even_with_an_insecure_reason() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let wrong = format!("SHA256:{}", "0".repeat(64));
    let message = refused_as_trust(Client::connect(Options {
        fingerprint: Some(wrong.clone()),
        ..fake.options()
    }));
    assert!(message.contains(&wrong), "{message}");
    assert!(message.contains(&fake.fingerprint()), "{message}");

    // The right pin with a reason still connects.
    Client::connect(Options {
        fingerprint: Some(fake.fingerprint()),
        ..fake.options()
    })
    .unwrap();
}

#[test]
fn debug_output_never_shows_a_password_or_a_key() {
    let options = Options {
        password: "hunter2-hunter2".into(),
        ..Default::default()
    };
    let shown = format!("{options:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(
        shown.contains("127.0.0.1:7433"),
        "the rest stays readable: {shown}"
    );

    let parsed = uri::parse_uri("hoarddb://us%40er:p%40ssw0rd@127.0.0.1:7433/app").unwrap();
    let shown = format!("{parsed:?}");
    assert!(
        !shown.contains("p@ssw0rd") && !shown.contains("p%40ssw0rd"),
        "{shown}"
    );

    let keys = hoarddb::auth::SessionKeys {
        salted_password: [0xAB; 32],
        client_key: [0xAC; 32],
        stored_key: [0xAD; 32],
        server_key: [0xAE; 32],
    };
    let cached = hoarddb::conn::CachedKeys {
        salt: vec![1, 2, 3],
        iterations: 3,
        memory_kib: 65536,
        lanes: 4,
        keys: keys.clone(),
    };
    for shown in [format!("{keys:?}"), format!("{cached:?}")] {
        for byte in ["171", "172", "173", "174"] {
            assert!(!shown.contains(byte), "{shown}");
        }
    }
    let credential = hoarddb::auth::derive_credential(b"hunter2-hunter2", &[5; 16]).unwrap();
    let shown = format!("{credential:?}");
    let first = credential.stored_key[0].to_string();
    assert!(
        !shown.contains(&format!("[{first}, ")),
        "a credential's keys are not printed: {shown}"
    );
}

#[test]
fn an_error_frame_whose_message_is_cut_inside_a_character_keeps_its_code() {
    let mut payload = error_payload(4, "bad nameXY tail");
    let at = payload.windows(2).position(|w| w == b"XY").unwrap();
    payload[at] = 0xC3;
    payload[at + 1] = b' ';
    let decoded = wire::error::decode_ring_error(&payload).expect("the frame is not refused");
    assert_eq!(decoded.code, 4);
    assert!(
        decoded.display.contains("bad name\\xc3  tail"),
        "{}",
        decoded.display
    );

    let fake = keyed_script(vec![(ERROR, payload)]);
    let client = connect(&fake);
    let err = client.bucket("app", "User").get("ada").unwrap_err();
    assert_eq!(err.ring_code(), Some(4), "{err:?}");
    assert!(err.to_string().contains("bad name\\xc3  tail"), "{err}");
}

#[test]
fn an_error_frame_is_still_refused_for_everything_but_its_message() {
    // A cut frame, a missing message and a code out of range stay refusals.
    let good = error_payload(4, "m");
    assert!(wire::error::decode_ring_error(&good[..good.len() - 2]).is_err());
    let no_message = RawDoc {
        entries: vec![RawEntry::i32("code", 4)],
    }
    .encode();
    assert!(wire::error::decode_ring_error(&no_message).is_err());
    assert!(wire::error::decode_ring_error(&error_payload(70000, "m")).is_err());
    // An invalid byte anywhere but the message is not forgiven.
    let mut bad_key = error_with_outcome(6, "m", "applied");
    let at = bad_key.windows(7).position(|w| w == b"applied").unwrap();
    bad_key[at] = 0xC3;
    assert!(wire::error::decode_ring_error(&bad_key).is_err());
}

// ---------------------------------------------------------------------------
// Medium findings
// ---------------------------------------------------------------------------

#[test]
fn a_key_that_is_not_ed25519_is_refused_against_a_pin_of_its_last_bytes() {
    let cert = p256_cert();
    let tail = &cert.public_key[cert.public_key.len() - 32..];
    let pin = trust::fingerprint_key(tail).unwrap();
    let fake = Fake::start_on("127.0.0.1:0", cert, |_| Login::Ok, pong).unwrap();
    let message = refused_as_trust(Client::connect(Options {
        insecure_reason: None,
        fingerprint: Some(pin),
        ..fake.options()
    }));
    assert!(message.contains("ed25519"), "{message}");
}

fn batch_reply(answers: Vec<Result<Vec<u8>, Vec<u8>>>) -> Vec<u8> {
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
    RawDoc {
        entries: vec![
            RawEntry::string("outcome", if partial { "partial" } else { "ok" }),
            RawEntry::array("answers", items),
        ],
    }
    .encode()
}

fn batch_script(script: Vec<Vec<u8>>) -> Fake {
    let next = AtomicUsize::new(0);
    Fake::start(
        |_| Login::Ok,
        with_describe(move |request, stream| {
            let step = next.fetch_add(1, Ordering::SeqCst).min(script.len() - 1);
            send(
                stream,
                RING_REPLY,
                request.frame.request_id,
                script[step].clone(),
            );
            true
        }),
    )
}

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

#[test]
fn a_batch_reply_with_fewer_answers_than_operations_is_unknown() {
    let fake = batch_script(vec![batch_reply(vec![Ok(applied())])]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let err = three_inserts(&client, &bucket).send().unwrap_err();
    assert!(err.is_unknown_outcome(), "{err:?}");
    assert!(err.to_string().contains("1 answer"), "{err}");
}

#[test]
fn a_batch_whose_unavailable_answers_all_say_not_applied_is_resent_whole() {
    let not_attempted = error_with_outcome(0x06, "not attempted", "not_applied");
    let fake = batch_script(vec![
        batch_reply(vec![
            Ok(applied()),
            Err(not_attempted.clone()),
            Err(not_attempted),
        ]),
        batch_reply(vec![Ok(applied()), Ok(applied()), Ok(applied())]),
    ]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let answers = three_inserts(&client, &bucket).send().unwrap();
    assert!(answers.iter().all(|a| a.error.is_none()), "{answers:?}");
    let sent = fake.seen(RING_BATCH);
    assert_eq!(sent.len(), 2);
    assert!(same_id(&sent));

    // One answer that does not say not_applied: the frame is not resent.
    let fake = batch_script(vec![batch_reply(vec![
        Ok(applied()),
        Err(error_payload(0x06, "no word")),
        Ok(applied()),
    ])]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let answers = three_inserts(&client, &bucket).send().unwrap();
    assert_eq!(fake.seen(RING_BATCH).len(), 1);
    assert!(answers[1].error.is_some());
}

#[test]
fn a_256th_batch_operation_is_refused_with_the_fix() {
    let fake = batch_script(vec![batch_reply(vec![Ok(applied())])]);
    let client = connect(&fake);
    let bucket = client.bucket("app", "User");
    let mut batch = client.new_batch();
    let mut writes = bucket.batch(&mut batch);
    for i in 0..255 {
        writes
            .insert(&i.to_string(), &doc! {"Name" => "x"})
            .unwrap();
    }
    let message = writes
        .insert("one-more", &doc! {"Name" => "x"})
        .unwrap_err()
        .to_string();
    assert!(message.contains("at most 255"), "{message}");
    assert!(message.contains("batches of 255 or fewer"), "{message}");
}

#[test]
fn bson_binary_subtype_2_and_a_regex_encode_to_valid_bytes() {
    let wire_form = hex::decode("1400000005620007000000020300000001020300").unwrap();
    let decoded = bson::decode_document(&wire_form).unwrap();
    assert_eq!(
        bson::encode_document(&decoded).unwrap(),
        wire_form,
        "a document that was read is written back unchanged"
    );
    let mut built = bson::Document::new();
    built.push(
        "b".into(),
        bson::Value::Binary {
            subtype: 2,
            bytes: vec![1, 2, 3],
        },
    );
    assert_eq!(bson::encode_document(&built).unwrap(), wire_form);

    for (pattern, options) in [("a\0b", ""), ("ab", "i\0")] {
        let mut regex = bson::Document::new();
        regex.push(
            "r".into(),
            bson::Value::Regex {
                pattern: pattern.into(),
                options: options.into(),
            },
        );
        let refused = bson::encode_document(&regex).expect_err("a NUL cannot go in a regex");
        assert!(refused.to_string().contains("NUL"), "{refused}");
    }
}

#[test]
fn a_uri_keeps_one_pin_per_host_and_port() {
    let a = format!("SHA256:{}", "a".repeat(64));
    let b = format!("SHA256:{}", "b".repeat(64));
    let parsed = uri::parse_uri(&format!(
        "hoarddb://u:p@127.0.0.1:7433,127.0.0.1:7434/?fingerprint={a}&fingerprint={b}"
    ))
    .unwrap();
    assert_eq!(parsed.pin_for_host("127.0.0.1", 7433), Some(a.as_str()));
    assert_eq!(parsed.pin_for_host("127.0.0.1", 7434), Some(b.as_str()));
    assert_eq!(parsed.pin_for_host("127.0.0.1", 7435), None);
}

fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn a_uri_connects_with_its_pin_and_falls_back_to_the_next_host() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let pin = fake.fingerprint();
    let client = Client::connect_uri(&format!(
        "hoarddb://u:{PASSWORD}@{}/app?fingerprint={pin}&dialTimeoutMs=3000",
        fake.addr
    ))
    .unwrap();
    assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));

    let zeros = format!("SHA256:{}", "0".repeat(64));
    let client = Client::connect_uri(&format!(
        "hoarddb://u:{PASSWORD}@127.0.0.1:{},{}/?fingerprint={zeros}&fingerprint={pin}",
        closed_port(),
        fake.addr
    ))
    .unwrap();
    assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));

    // A wrong pin is a hard failure, not a reason to try the next host.
    let message = refused_as_trust(Client::connect_uri(&format!(
        "hoarddb://u:{PASSWORD}@{},{}/?fingerprint={zeros}&fingerprint={pin}",
        fake.addr, fake.addr
    )));
    assert!(message.contains(&zeros), "{message}");

    let bad = Client::connect_uri("hoarddb://u:secret-word@h/?tls=true")
        .err()
        .unwrap();
    assert!(!bad.to_string().contains("secret-word"), "{bad}");
}

#[test]
fn a_uri_tries_the_next_host_when_a_host_cannot_finish_the_login() {
    for mode in [Login::Internal, Login::ProtocolMismatch] {
        let first = Fake::start(move |_| mode, |_, _| false);
        let second = Fake::start(|_| Login::Ok, pong);
        let uri = format!(
            "hoarddb://u:{PASSWORD}@{},{}?fingerprint={}&fingerprint={}",
            first.addr,
            second.addr,
            first.fingerprint(),
            second.fingerprint()
        );
        let client = Client::connect_uri(&uri).unwrap();
        assert_eq!(ping(&client).map_err(|e| e.to_string()), Ok(PONG));
        assert_eq!(first.dials(), 1);
        assert_eq!(second.dials(), 1);
    }
}

#[test]
fn a_uri_does_not_try_another_host_after_credentials_are_refused() {
    let first = Fake::start(|_| Login::Credentials, |_, _| false);
    let second = Fake::start(|_| Login::Ok, pong);
    let uri = format!(
        "hoarddb://u:{PASSWORD}@{},{}?fingerprint={}&fingerprint={}",
        first.addr,
        second.addr,
        first.fingerprint(),
        second.fingerprint()
    );
    let error = Client::connect_uri(&uri)
        .err()
        .expect("the refused credential is an error");
    assert!(
        matches!(&error, Error::Auth(auth) if auth.reason == 1),
        "{error:?}"
    );
    assert_eq!(first.failed_logins(), 1);
    assert_eq!(second.dials(), 0, "the password must not be sent again");
}

#[test]
fn a_uri_reports_every_host_when_none_can_finish_the_login() {
    let first = Fake::start(|_| Login::Internal, |_, _| false);
    let second = Fake::start(|_| Login::Internal, |_, _| false);
    let uri = format!(
        "hoarddb://u:{PASSWORD}@{},{}?fingerprint={}&fingerprint={}",
        first.addr,
        second.addr,
        first.fingerprint(),
        second.fingerprint()
    );
    let error = Client::connect_uri(&uri).err().expect("no host answered");
    let message = error.to_string();
    assert!(
        message.contains("no host of the connection URI answered"),
        "{message}"
    );
    assert_eq!(message.matches("INTERNAL").count(), 2, "{message}");
}

#[test]
fn hoarddb_uri_is_read_when_the_program_passes_none() {
    let fake = Fake::start(|_| Login::Ok, pong);
    let uri_text = format!(
        "hoarddb://u:{PASSWORD}@{}/?fingerprint={}",
        fake.addr,
        fake.fingerprint()
    );
    // No other test in this binary reads HOARDDB_URI.
    std::env::set_var("HOARDDB_URI", &uri_text);
    let client = Client::connect_env();
    std::env::remove_var("HOARDDB_URI");
    assert_eq!(ping(&client.unwrap()).map_err(|e| e.to_string()), Ok(PONG));
    let missing = Client::connect_env().err().unwrap().to_string();
    assert!(missing.contains("HOARDDB_URI"), "{missing}");
}
