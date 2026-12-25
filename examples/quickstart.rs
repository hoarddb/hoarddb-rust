// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0.

//! Runnable quickstart for the hoardDB Rust driver.
//!
//! ```bash
//! HOARDDB_ROOT_PASSWORD='choose-a-long-password' hoarddb-server
//! export HOARDDB_ADDR=localhost:7433
//! export HOARDDB_ROOT_PASSWORD='choose-a-long-password'
//! export HOARDDB_FINGERPRINT='SHA256:...'   # from the server's first log line
//! cargo run --example quickstart
//! ```
//!
//! It prints `Ada has 1 purchase`. A second run fails with CONFLICT because the
//! database `app` already exists.

use hoarddb::{doc, Client, FieldDecl, Options};

fn main() {
    let addr = std::env::var("HOARDDB_ADDR").unwrap_or_else(|_| "localhost:7433".to_string());
    let user = std::env::var("HOARDDB_ROOT_USER").unwrap_or_else(|_| "admin".to_string());
    let password = std::env::var("HOARDDB_ROOT_PASSWORD").expect("set HOARDDB_ROOT_PASSWORD");
    let fingerprint = std::env::var("HOARDDB_FINGERPRINT")
        .ok()
        .filter(|s| !s.is_empty());
    let insecure_reason = std::env::var("HOARDDB_INSECURE_REASON")
        .ok()
        .filter(|s| !s.is_empty());

    let client = Client::connect(Options {
        addr,
        user,
        password,
        fingerprint,
        insecure_reason,
        ..Default::default()
    })
    .expect("connect to the ring");

    if let Err(e) = client.create_database("app", 0) {
        eprintln!("create database: {e}");
        std::process::exit(1);
    }
    client
        .create_bucket(
            "app",
            "User",
            &[
                FieldDecl::new("Name", "string"),
                FieldDecl::new("Purchases", "fifoStore"),
            ],
        )
        .expect("create bucket User");

    let users = client.bucket("app", "User");
    let ada = users.entity("ada");
    ada.insert(&doc! { "Name" => "Ada" }).expect("insert ada");
    let purchases = ada.store("Purchases");
    purchases
        .push(&doc! { "item" => "coffee" })
        .expect("push purchase");
    let profile = ada.get().expect("get ada");
    let waiting = purchases.count().expect("count purchases");
    println!(
        "{} has {} purchase",
        profile.get("Name").and_then(|v| v.as_str()).unwrap_or("?"),
        waiting
    );
}
