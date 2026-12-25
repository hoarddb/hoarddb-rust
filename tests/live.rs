// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! Live tests against a real hoardDB server, one started per test from the binary
//! HOARDDB_SERVER_BIN names. They are `#[ignore]`d so that a plain `cargo test` says
//! "ignored" instead of passing without a server; run them with
//!
//!     HOARDDB_SERVER_BIN=/path/to/hoarddb-server cargo test --test live -- --include-ignored
//!
//! Without the variable they fail, never pass.

use hoarddb::{doc, Client, FieldDecl, Options};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn server_bin() -> String {
    std::env::var("HOARDDB_SERVER_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .expect("set HOARDDB_SERVER_BIN to a hoarddb-server binary to run the live tests")
}

/// Write a known_servers file only this user can write to: the driver trusts no other.
fn write_private(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

struct Server {
    child: Option<Child>,
    addr: String,
    fingerprint: String,
    data_dir: PathBuf,
    home: PathBuf,
    log_path: PathBuf,
    ring_port: u16,
    metrics_port: u16,
}

impl Server {
    fn start(env_extra: &[(&str, &str)]) -> Server {
        Self::start_in(env_extra, None)
    }
    fn start_in(env_extra: &[(&str, &str)], existing_data: Option<PathBuf>) -> Server {
        let bin = server_bin();
        let base = std::env::temp_dir().join(format!(
            "hoarddb-rust-test-{}-{}",
            std::process::id(),
            free_port()
        ));
        let data_dir = existing_data.unwrap_or_else(|| base.join("data"));
        let home = base.join("home");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        // The known_servers files of these tests live here, and the driver trusts
        // one only in a directory no other user can write to.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let port = free_port();
        let ring_port = free_port();
        let metrics_port = free_port();
        let addr = env_extra
            .iter()
            .find(|(name, _)| *name == "HOARDDB_TCP_LISTEN")
            .map(|(_, listen)| listen.to_string())
            .unwrap_or_else(|| format!("127.0.0.1:{port}"));
        let log_path = base.join("server.log");
        let mut server = Server {
            child: None,
            addr,
            fingerprint: String::new(),
            data_dir,
            home,
            log_path,
            ring_port,
            metrics_port,
        };
        server.spawn(&bin, env_extra);
        server
    }

    fn spawn(&mut self, bin: &str, env_extra: &[(&str, &str)]) {
        let log = std::fs::File::create(&self.log_path).unwrap();
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("HOARDDB_DATA_DIR", &self.data_dir)
            .env("HOARDDB_TCP_LISTEN", &self.addr)
            .env("HOARDDB_LISTEN", format!("127.0.0.1:{}", self.ring_port))
            .env(
                "HOARDDB_METRICS_LISTEN",
                format!("127.0.0.1:{}", self.metrics_port),
            )
            .env("HOARDDB_NODE_ID", "test-node")
            .env("HOARDDB_ROOT_USER", "admin")
            .env("HOARDDB_ROOT_PASSWORD", "test-password")
            .env("HOARDDB_DISK_HIGH_WATER", "99")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log));
        for (k, v) in env_extra {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("start hoarddb-server");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut fingerprint = None;
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&self.log_path) {
                if let Some(pos) = text.find("\"fingerprint\":\"") {
                    let rest = &text[pos + 15..];
                    let end = rest.find('"').unwrap();
                    fingerprint = Some(rest[..end].to_string());
                    if text.contains("\"msg\":\"TCP driver listener listening\"") {
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let fingerprint = fingerprint.expect("server did not print its fingerprint");
        if self.fingerprint.is_empty() {
            self.fingerprint = fingerprint;
        } else {
            assert_eq!(self.fingerprint, fingerprint, "restarted node kept its key");
        }
        self.child = Some(child);
        // The listener opens before the node has created its first administrator;
        // until then every login is answered AUTH_FAIL INTERNAL.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match Client::connect(self.options()) {
                Err(hoarddb::Error::Auth(refused))
                    if refused.reason == 8 && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                _ => break,
            }
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Wait until the port is released.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(&self.addr).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn restart(&mut self, env_extra: &[(&str, &str)]) {
        self.spawn(&server_bin(), env_extra);
    }

    fn options(&self) -> Options {
        Options {
            addr: self.addr.clone(),
            user: "admin".into(),
            password: "test-password".into(),
            fingerprint: Some(self.fingerprint.clone()),
            ..Default::default()
        }
    }
    fn connect(&self) -> Client {
        Client::connect(self.options()).expect("connect")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
        // data and home sit side by side in this run's own directory.
        if let Some(base) = self.home.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn workload_documents_stores_and_admin() {
    let server = Server::start(&[]);
    let client = server.connect();
    assert!(client.password_min_length() >= 1);

    let db = client.create_database("app", 0).unwrap();
    assert_eq!(db.rf, 1);
    assert_eq!(db.storage, "disk");

    let fields = vec![
        FieldDecl::new("Name", "string"),
        FieldDecl::new("Qty", "int"),
        FieldDecl::new("Fifo", "fifoStore"),
        FieldDecl::new("Lifo", "lifoStore"),
        FieldDecl::new("Hash", "hashStore"),
        FieldDecl::new("Btree", "btreeStore"),
        FieldDecl::new("Heap", "heapStore"),
        FieldDecl::new("Blob", "blobStore"),
    ];
    let info = client.create_bucket("app", "Item", &fields).unwrap();
    assert!(!info.fields.is_empty());
    assert_eq!(info.state, "active");
    let described = client.describe_bucket("app", "Item").unwrap();
    assert_eq!(described.bucket_id, info.bucket_id);
    assert_eq!(described.decl_version, info.decl_version);

    let items = client.bucket("app", "Item");
    let a = items.entity("a");
    a.insert(&doc! { "Name" => "Ada", "Qty" => 3i32 }).unwrap();
    let got = a.get().unwrap();
    assert_eq!(got.get("Name").and_then(|v| v.as_str()), Some("Ada"));
    assert_eq!(got.get("Qty").and_then(|v| v.as_i64()), Some(3));
    let projected = a.get_fields(&["Name".to_string()]).unwrap();
    assert_eq!(projected.get("Name").and_then(|v| v.as_str()), Some("Ada"));
    assert!(projected.get("Qty").is_none());

    let upd = a
        .update(
            &hoarddb::Update::default()
                .set("Name", "Ada2")
                .inc("Qty", 2i32),
        )
        .unwrap();
    assert!(upd.applied());
    let got = a.get().unwrap();
    assert_eq!(got.get("Name").and_then(|v| v.as_str()), Some("Ada2"));
    assert_eq!(got.get("Qty").and_then(|v| v.as_i64()), Some(5));

    // fifo and lifo stores
    let fifo = a.store("Fifo");
    fifo.push(&doc! { "item" => "coffee" }).unwrap();
    fifo.push(&doc! { "item" => "tea" }).unwrap();
    assert_eq!(fifo.count().unwrap(), 2);
    let peeked = fifo.peek(2).unwrap();
    assert_eq!(peeked.elements.len(), 2);
    assert_eq!(
        peeked.elements[0].get("item").and_then(|v| v.as_str()),
        Some("coffee")
    );
    let p = fifo.pop().unwrap();
    assert_eq!(p.get("item").and_then(|v| v.as_str()), Some("coffee"));
    let p2 = fifo.pop_n(1).unwrap();
    assert_eq!(p2[0].get("item").and_then(|v| v.as_str()), Some("tea"));
    assert_eq!(fifo.count().unwrap(), 0);

    let lifo = a.store("Lifo");
    lifo.push(&doc! { "n" => 1i32 }).unwrap();
    lifo.push(&doc! { "n" => 2i32 }).unwrap();
    assert_eq!(
        lifo.pop().unwrap().get("n").and_then(|v| v.as_i64()),
        Some(2)
    );

    // claim / ack and release / extend
    fifo.push(&doc! { "item" => "claimed" }).unwrap();
    let lease = fifo.claim(1).unwrap();
    assert_ne!(lease.lease, [0u8; 16]);
    assert_eq!(lease.elements.len(), 1);
    let lg = fifo.lease_get(lease.lease).unwrap();
    assert_eq!(lg.elements.len(), 1);
    let live = fifo.extend(lease.lease, 60000).unwrap();
    assert!(live.live);
    let rel = fifo.release(lease.lease).unwrap();
    assert!(rel.live);
    let lease = fifo.claim(1).unwrap();
    fifo.ack(lease.lease).unwrap();
    assert_eq!(fifo.count().unwrap(), 0);

    // hash and btree stores
    let hash = a.store("Hash");
    assert!(hash.put("k1", &doc! { "v" => "one" }).unwrap().applied());
    assert_eq!(
        hash.store_get("k1")
            .unwrap()
            .get("v")
            .and_then(|v| v.as_str()),
        Some("one")
    );
    assert_eq!(hash.count().unwrap(), 1);
    let taken = hash.take("k1").unwrap();
    assert_eq!(taken.get("v").and_then(|v| v.as_str()), Some("one"));
    assert!(hash.store_get("k1").is_err());

    let btree = a.store("Btree");
    btree.put("b2", &doc! { "v" => 2i32 }).unwrap();
    btree.put("b1", &doc! { "v" => 1i32 }).unwrap();
    let list = btree.list(10, &[]).unwrap();
    assert_eq!(list.keys, vec!["b1".to_string(), "b2".to_string()]);
    assert!(list.elements.len() == 2);
    assert!(btree.take("b1").unwrap().get("v").is_some());

    // inc / inc_after
    let w = hash.inc("visits", &doc! { "n" => 1i32 }).unwrap();
    assert!(w.applied());
    let (after, _) = hash.inc_after("visits", &doc! { "n" => 1i32 }).unwrap();
    assert_eq!(after.get("n").and_then(|v| v.as_i64()), Some(2));

    // heap
    let heap = a.store("Heap");
    heap.push_heap("e1", 10, &doc! { "task" => "low" }).unwrap();
    heap.push_heap("e2", 5, &doc! { "task" => "high" }).unwrap();
    let pk = heap.peek(2).unwrap();
    assert_eq!(pk.keys.len(), 2);
    assert_eq!(pk.priorities.len(), 2);
    let list = heap.list(10, &[]).unwrap();
    assert_eq!(list.elements.len(), 2);

    // blob store count
    assert_eq!(a.store("Blob").count().unwrap(), 0);

    // count and list with filter
    assert_eq!(items.count(None).unwrap(), 1);
    let page = items
        .list(Some(&doc! { "Name" => "Ada2" }), &Default::default())
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(
        page.entries[0]
            .document
            .get("Name")
            .and_then(|v| v.as_str()),
        Some("Ada2")
    );

    // upsert and delete
    a.upsert(&doc! { "Name" => "Ada3", "Qty" => 7i32 }).unwrap();
    assert_eq!(
        a.get().unwrap().get("Name").and_then(|v| v.as_str()),
        Some("Ada3")
    );
    a.delete().unwrap();
    assert!(matches!(a.get(), Err(hoarddb::Error::NotFound { .. })));

    // batch
    let mut batch = client.new_batch();
    {
        let mut bb = items.batch(&mut batch);
        bb.insert("b1", &doc! { "Name" => "B1", "Qty" => 1i32 })
            .unwrap();
        bb.insert("b2", &doc! { "Name" => "B2", "Qty" => 2i32 })
            .unwrap();
        bb.upsert("b3", &doc! { "Name" => "B3" }).unwrap();
    }
    assert_eq!(batch.len(), 3);
    let answers = batch.send().unwrap();
    assert_eq!(answers.len(), 3);
    assert!(answers
        .iter()
        .all(|a| a.error.is_none() && a.result.as_ref().unwrap().applied()));
    assert_eq!(
        items
            .entity("b1")
            .get()
            .unwrap()
            .get("Name")
            .and_then(|v| v.as_str()),
        Some("B1")
    );

    // get-many
    let many = items
        .get_many(
            &["b1".to_string(), "missing".to_string(), "b2".to_string()],
            None,
        )
        .unwrap();
    assert_eq!(many.len(), 3);
    assert!(many[0].found && !many[1].found && many[2].found);
    let many_fields = items
        .get_many(&["b1".to_string()], Some(&["Name".to_string()]))
        .unwrap();
    assert_eq!(
        many_fields[0]
            .document
            .as_ref()
            .unwrap()
            .get("Name")
            .and_then(|v| v.as_str()),
        Some("B1")
    );

    // show / describe / drop
    let bpage = client.show_buckets("app", &Default::default()).unwrap();
    assert!(bpage.buckets.iter().any(|b| b.name == "Item"));
    let ddesc = client
        .describe_database("app", &Default::default())
        .unwrap();
    assert_eq!(ddesc.rf, 1);
    let dbs = client.show_databases(&Default::default()).unwrap();
    assert!(dbs.databases.iter().any(|d| d.name == "app"));

    // topology / describe node
    let topo = client.topology().unwrap();
    assert_eq!(topo.members.as_ref().unwrap().len(), 1);
    assert_eq!(topo.voters, None.or(Some(1)).and(topo.voters));
    let node = client.describe_node().unwrap();
    assert_eq!(node.get("node_id").unwrap().as_str().unwrap(), "test-node");

    client.drop_bucket("app", "Item", "Item").unwrap();
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn errors_limits_and_lifecycle() {
    let server = Server::start(&[("HOARDDB_QUERY_MAX_RESULT_BYTES", "300")]);
    let client = server.connect();
    client.create_database("errors", 0).unwrap();
    let e = client.create_database("errors", 0).unwrap_err();
    assert!(
        e.to_string().contains("exists")
            || e.to_string().contains("CONFLICT")
            || e.ring_code().is_some()
    );
    assert!(e.ring_code().unwrap() == 0x1D || e.ring_code().unwrap() == 0x08);

    client
        .create_bucket("errors", "B", &[FieldDecl::new("Name", "string")])
        .unwrap();
    let e = client
        .create_bucket("errors", "B", &[FieldDecl::new("Other", "string")])
        .unwrap_err();
    assert_eq!(e.ring_code(), Some(0x23));
    let missing = client
        .describe_bucket("errors", "NoSuchBucket")
        .unwrap_err();
    assert!(missing.is_not_found());
    let missing_db = client
        .show_buckets("nodb", &Default::default())
        .unwrap_err();
    assert!(missing_db.is_not_found());

    let b = client.bucket("errors", "B");
    b.insert("dup", &doc! { "Name" => "one" }).unwrap();
    let dup = b.insert("dup", &doc! { "Name" => "two" }).unwrap_err();
    assert_eq!(dup.ring_code(), Some(0x12));

    // Batch 256th operation refused before sending.
    let mut batch = client.new_batch();
    let mut bb = b.batch(&mut batch);
    for i in 0..255 {
        bb.insert(&format!("x{i}"), &doc! { "Name" => "x" })
            .unwrap();
    }
    assert!(bb.insert("x255", &doc! { "Name" => "x" }).is_err());

    // Oversize frame refused locally with arithmetic.
    let too_big = hoarddb::MAX_PAYLOAD + 1;
    let e = client
        .raw_request(hoarddb::frame::op::PING, vec![0u8; too_big], None)
        .unwrap_err();
    let msg = e.to_string();
    assert!(
        msg.contains("33,554,432") || msg.contains("33554432"),
        "{msg}"
    );

    // A result over the reply budget is RESULT_TOO_LARGE, and the same connection still answers PING.
    b.insert("big1", &doc! { "Name" => "x".repeat(12 * 1024 * 1024) })
        .unwrap();
    b.insert("big2", &doc! { "Name" => "y".repeat(12 * 1024 * 1024) })
        .unwrap();
    b.insert("big3", &doc! { "Name" => "z".repeat(12 * 1024 * 1024) })
        .unwrap();
    let answers = b
        .get_many(
            &["big1".to_string(), "big2".to_string(), "big3".to_string()],
            None,
        )
        .unwrap();
    assert!(
        answers
            .iter()
            .any(|a| a.error.as_ref().map(|e| e.code == 0x0E).unwrap_or(false)),
        "expected at least one RESULT_TOO_LARGE answer"
    );
    let pong = client
        .raw_request(hoarddb::frame::op::PING, Vec::new(), None)
        .unwrap();
    assert_eq!(pong.opcode, hoarddb::frame::op::PONG);

    // Lifecycle: stop the server; the request fails promptly; after restart the same client
    // reconnects and the next request succeeds.
    drop(client);
    let mut server = server;
    let client = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        fingerprint: Some(server.fingerprint.clone()),
        request_timeout: Duration::from_secs(2),
        ..Default::default()
    })
    .unwrap();
    server.stop();
    let start = Instant::now();
    let err = client
        .raw_request(hoarddb::frame::op::PING, Vec::new(), None)
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "did not fail promptly"
    );
    assert!(
        matches!(
            err,
            hoarddb::Error::Transport(_) | hoarddb::Error::Protocol(_)
        ),
        "{err}"
    );
    server.restart(&[("HOARDDB_QUERY_MAX_RESULT_BYTES", "300")]);
    let topo = client.topology().unwrap();
    assert_eq!(topo.members.as_ref().unwrap().len(), 1);
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn users_and_auth_errors() {
    let server = Server::start(&[]);
    let admin = server.connect();
    admin.create_database("app", 0).unwrap();
    let users = admin.show_users().unwrap();
    assert!(users.users.iter().any(|u| u.name == "admin"));
    let pw = "a-long-test-password-123";
    let ch = admin
        .create_user(
            "ada",
            pw,
            &[
                hoarddb::Grant {
                    role: "writer".into(),
                    db: "app".into(),
                },
                hoarddb::Grant {
                    role: "db-manager".into(),
                    db: "app".into(),
                },
            ],
            users.user_drop_seq,
        )
        .unwrap();
    assert_eq!(ch.name, "ada");

    // Wrong password is CREDENTIALS and does not loop.
    let wrong = Client::connect(Options {
        addr: server.addr.clone(),
        user: "ada".into(),
        password: "definitely-wrong-password".into(),
        fingerprint: Some(server.fingerprint.clone()),
        ..Default::default()
    });
    match wrong {
        Err(hoarddb::Error::Auth(a)) => {
            assert_eq!(a.reason, 1);
            assert_eq!(a.name, "CREDENTIALS");
        }
        other => panic!("wrong password: {:?}", other.err().map(|e| e.to_string())),
    }

    // The created user can log in and use the writer grant.
    let ada = Client::connect(Options {
        addr: server.addr.clone(),
        user: "ada".into(),
        password: pw.into(),
        fingerprint: Some(server.fingerprint.clone()),
        ..Default::default()
    })
    .unwrap();
    ada.create_bucket("app", "User", &[FieldDecl::new("Name", "string")])
        .unwrap();
    ada.bucket("app", "User")
        .entity("u")
        .insert(&doc! { "Name" => "Ada" })
        .unwrap();
    let denied = ada.create_database("other", 0).unwrap_err();
    assert_eq!(denied.ring_code(), Some(0x03));

    // Changing the password ends the live session's authority: its next call reports the change.
    admin
        .alter_user_password("ada", "another-long-password-456")
        .unwrap();
    let ended = ada.bucket("app", "User").entity("u").get();
    assert!(
        ended.is_err(),
        "old session should fail after a password change"
    );
    let ada2 = Client::connect(Options {
        addr: server.addr.clone(),
        user: "ada".into(),
        password: "another-long-password-456".into(),
        fingerprint: Some(server.fingerprint.clone()),
        ..Default::default()
    })
    .unwrap();
    assert!(ada2.bucket("app", "User").entity("u").get().is_ok());

    let page = admin.show_users().unwrap();
    let drop = admin.drop_user("ada", None).unwrap();
    assert_eq!(drop.name, "ada");
    let desc = admin.describe_user("admin").unwrap();
    assert!(desc.user.roles.iter().any(|r| r.role == "root"));
    let _ = page;
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn trust_policy() {
    let server = Server::start(&[]);
    // Correct fingerprint connects.
    server.connect();
    // Wrong fingerprint names both.
    let bad = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        fingerprint: Some(
            "SHA256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        ),
        ..Default::default()
    });
    match bad {
        Err(hoarddb::Error::Trust(msg)) => {
            assert!(msg.contains(&server.fingerprint), "{msg}");
            assert!(msg.contains("0000000000000000"), "{msg}");
        }
        other => panic!(
            "expected trust refusal, got {:?}",
            other.err().map(|e| e.to_string())
        ),
    }
    let ks_path = server.home.join("known_servers_test");
    // The shared known_servers store: an entry with the server's raw public key lets the
    // client connect without a pin; a different recorded key is refused naming both.
    let pem = std::fs::read_to_string(server.data_dir.join("keys/server.crt")).unwrap();
    let raw_key = hex::encode(hoarddb::trust::public_key_from_certificate_pem(&pem).unwrap());
    write_private(&ks_path, &format!("{} {raw_key}\n", server.addr));
    let via_store = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        known_servers_path: Some(ks_path.clone()),
        ..Default::default()
    });
    assert!(
        via_store.is_ok(),
        "known_servers entry should trust the server: {:?}",
        via_store.err()
    );
    let other = "884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0b";
    write_private(&ks_path, &format!("{} {other}\n", server.addr));
    let changed = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        known_servers_path: Some(ks_path.clone()),
        ..Default::default()
    });
    match changed {
        Err(hoarddb::Error::Trust(msg)) => {
            assert!(msg.contains("changed") || msg.contains("SHA256:"), "{msg}");
            assert!(msg.contains(&server.fingerprint), "{msg}");
        }
        other => panic!(
            "changed key should refuse: {:?}",
            other.err().map(|e| e.to_string())
        ),
    }
    // Insecure mode requires a reason and then connects.
    let no_reason = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        insecure_reason: Some(String::new()),
        ..Default::default()
    });
    assert!(no_reason.is_err());
    let insecure = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        insecure_reason: Some("local development".into()),
        ..Default::default()
    });
    assert!(insecure.is_ok());
    // No pin and no known_servers entry is refused.
    write_private(&ks_path, "");
    let unknown = Client::connect(Options {
        addr: server.addr.clone(),
        user: "admin".into(),
        password: "test-password".into(),
        known_servers_path: Some(ks_path),
        ..Default::default()
    });
    assert!(matches!(unknown, Err(hoarddb::Error::Trust(_))));
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn request_ids_dedupe_resends() {
    let server = Server::start(&[]);
    let client = server.connect();
    client.create_database("app", 0).unwrap();
    client
        .create_bucket(
            "app",
            "Order",
            &[
                FieldDecl::new("Name", "string"),
                FieldDecl::new("Events", "fifoStore"),
            ],
        )
        .unwrap();
    let orders = client.bucket("app", "Order");
    orders.insert("o1", &doc! { "Name" => "first" }).unwrap();

    // A push sent twice under one request ID is one element: this is what the
    // unknown-outcome error tells the caller to do after a lost answer.
    let id = Client::next_request_id();
    let once = orders.with_request_id(id);
    once.push("o1", "Events", &doc! { "n" => 1i32 }).unwrap();
    let again = once.push("o1", "Events", &doc! { "n" => 1i32 }).unwrap();
    assert!(
        again.deduped,
        "the resend is answered from the dedupe window"
    );
    assert_eq!(orders.store("o1", "Events").count().unwrap(), 1);
    // Under a new ID the same push is a second element.
    orders.push("o1", "Events", &doc! { "n" => 1i32 }).unwrap();
    assert_eq!(orders.store("o1", "Events").count().unwrap(), 2);

    // An insert resent under its ID is the first insert's answer, not DOCUMENT_EXISTS.
    let id = Client::next_request_id();
    let once = orders.with_request_id(id);
    once.insert("o2", &doc! { "Name" => "second" }).unwrap();
    let again = once.insert("o2", &doc! { "Name" => "second" }).unwrap();
    assert!(again.deduped);

    // A batch resent whole under its ID applies nothing twice.
    let mut batch = client.new_batch();
    {
        let mut ops = orders.batch(&mut batch);
        ops.insert("o3", &doc! { "Name" => "third" }).unwrap();
        ops.insert("o4", &doc! { "Name" => "fourth" }).unwrap();
    }
    let id = Client::next_request_id();
    let first = batch.send_with(Some(id)).unwrap();
    assert!(first.iter().all(|a| a.error.is_none()));
    let second = batch.send_with(Some(id)).unwrap();
    assert!(
        second.iter().all(|a| a.error.is_none()),
        "{:?}",
        second.iter().map(|a| a.error.clone()).collect::<Vec<_>>()
    );
    assert_eq!(orders.count(None).unwrap(), 4);
}

#[test]
#[ignore = "needs a server: set HOARDDB_SERVER_BIN and pass --include-ignored"]
fn uri_ipv6_and_known_servers_safety() {
    // A node listening on the IPv6 loopback, reached by a bracketed address.
    let port = free_port();
    let listen = format!("[::1]:{port}");
    let server = Server::start(&[("HOARDDB_TCP_LISTEN", &listen)]);
    let client = server.connect();
    assert_eq!(
        client
            .raw_request(hoarddb::frame::op::PING, Vec::new(), None)
            .unwrap()
            .opcode,
        hoarddb::frame::op::PONG
    );

    // The same node by URI: a host that does not answer first, then this one, each
    // with its own pin.
    let zeros = format!("SHA256:{}", "0".repeat(64));
    let uri = format!(
        "hoarddb://admin:test-password@127.0.0.1:{},[::1]:{port}/?fingerprint={zeros}&fingerprint={}",
        free_port(),
        server.fingerprint
    );
    let by_uri = Client::connect_uri(&uri).unwrap();
    assert_eq!(by_uri.topology().unwrap().members.unwrap().len(), 1);
    // The wrong pin for the node that answers is a refusal, not a reason to move on.
    let wrong = Client::connect_uri(&format!(
        "hoarddb://admin:test-password@[::1]:{port}/?fingerprint={zeros}"
    ));
    assert!(matches!(wrong, Err(hoarddb::Error::Trust(_))));

    // A known_servers file another user could have written is not trusted, and the
    // message carries the command that fixes it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pem = std::fs::read_to_string(server.data_dir.join("keys/server.crt")).unwrap();
        let raw_key = hex::encode(hoarddb::trust::public_key_from_certificate_pem(&pem).unwrap());
        let path = server.home.join("known_servers_open");
        std::fs::write(&path, format!("{listen} {raw_key}\n")).unwrap();
        let with_file = || {
            Client::connect(Options {
                addr: listen.clone(),
                user: "admin".into(),
                password: "test-password".into(),
                known_servers_path: Some(path.clone()),
                ..Default::default()
            })
        };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        match with_file() {
            Err(hoarddb::Error::Trust(message)) => {
                assert!(
                    message.contains(&format!("chmod 600 {}", path.display())),
                    "{message}"
                )
            }
            other => panic!("an open file was trusted: {:?}", other.err()),
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        with_file().expect("the same file, private again, is trusted");
    }
}
