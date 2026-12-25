// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! What ships around the code: the manifest, SECURITY.md, NOTICE, README and
//! the test data. Each check here stood for a finding of the pre-publish review.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(root().join(relative)).unwrap_or_else(|e| panic!("{relative}: {e}"))
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn internal_documents_are_not_packaged() {
    let manifest = read("Cargo.toml");
    let exclude = manifest
        .lines()
        .find(|line| line.starts_with("exclude"))
        .expect("Cargo.toml has an exclude list: internal-docs/ must not reach crates.io");
    assert!(exclude.contains("\"internal-docs/\""), "{exclude}");
}

#[test]
fn the_security_policy_ships() {
    let policy = read("SECURITY.md");
    assert!(policy.contains("Report a vulnerability"), "{policy}");
    assert!(policy.contains("hoarddb-rust"), "{policy}");
}

#[test]
fn the_notice_names_every_locked_dependency() {
    let notice = read("NOTICE");
    let listed: Vec<&str> = notice
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let lock = read("Cargo.lock");
    let missing: Vec<&str> = lock
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .filter(|name| *name != "hoarddb" && !listed.contains(name))
        .collect();
    assert!(missing.is_empty(), "NOTICE does not list: {missing:?}");
    let subtle = notice
        .lines()
        .find(|line| line.trim_start().starts_with("subtle "))
        .expect("subtle is listed");
    assert!(subtle.contains("BSD-3-Clause"), "{subtle}");
}

#[test]
fn the_readme_says_a_batch_is_one_frame() {
    let readme = read("README.md");
    assert!(
        !readme.contains("split into frames"),
        "the driver refuses a 256th operation; it never splits a batch"
    );
    assert!(
        readme.contains("256th"),
        "the README states the batch limit"
    );
}

#[test]
fn every_test_data_file_is_read_by_a_test() {
    let tests: String = file_names(&root().join("tests"))
        .iter()
        .filter(|name| name.ends_with(".rs") && *name != "packaging.rs")
        .map(|name| read(&format!("tests/{name}")))
        .chain([read("tests/common/mod.rs")])
        .collect();
    let unread: Vec<String> = file_names(&root().join("testdata"))
        .into_iter()
        .filter(|name| !tests.contains(name.as_str()))
        .collect();
    assert!(unread.is_empty(), "no test reads testdata/{unread:?}");
}
