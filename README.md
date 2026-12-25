# hoarddb-rust: the Rust driver for hoardDB

The Rust client driver for [hoardDB](https://github.com/hoarddb), a distributed
database organised as a ring of nodes where each database holds buckets, each
bucket declares fields, and every document carries its own queues, keyed stores,
heaps and blobs. The driver connects to a ring over TLS 1.3, verifies the node's
ed25519 key by fingerprint before sending a password, and speaks the
challenge-response login and the ring wire protocol.

- Licensed under Apache 2.0. See `LICENSE` and `NOTICE`.
- Ring (cluster) mode only.
- No dependency on the server's source; the contract is the frozen vectors in
  `testdata/`.

## Quickstart

1. Start a hoardDB server (or download the published server binary). It prints
   its key fingerprint on the driver-listener log line:

```bash
HOARDDB_ROOT_PASSWORD='choose-a-long-password' hoarddb-server
```

```text
{"msg":"TCP driver listener listening","address":"127.0.0.1:7433","fingerprint":"SHA256:8c63...2796", ...}
```

2. In another terminal, export the address, password and fingerprint:

```bash
export HOARDDB_ADDR=localhost:7433
export HOARDDB_ROOT_PASSWORD='choose-a-long-password'
export HOARDDB_FINGERPRINT='SHA256:8c63...2796'
```

3. Run the bundled example:

```bash
cargo run --example quickstart
```

It creates database `app`, bucket `User` with a `Name` scalar field and a
`Purchases` `fifoStore` field, inserts Ada, pushes one purchase onto Ada's own
queue, reads Ada back and prints `Ada has 1 purchase`. A second run fails with
`CONFLICT` because `app` already exists.

For local development only, `HOARDDB_INSECURE_REASON='local test'` in the
environment of the example skips certificate-key verification (the option
always requires a non-empty reason). Never use that against a shared server.

## Using the library

```rust
use hoarddb::{doc, Client, FieldDecl, Options};

fn main() -> Result<(), hoarddb::Error> {
    let client = Client::connect(Options {
        addr: "127.0.0.1:7433".into(),
        user: "admin".into(),
        password: "choose-a-long-password".into(),
        fingerprint: Some("SHA256:...".into()),
        ..Default::default()
    })?;

    client.create_database("app", 0)?; // rf 0 means the server default of 1
    client.create_bucket(
        "app",
        "User",
        &[
            FieldDecl::new("Name", "string"),
            FieldDecl::new("Purchases", "fifoStore"),
        ],
    )?;

    let users = client.bucket("app", "User");
    let ada = users.entity("ada");
    ada.insert(&doc! { "Name" => "Ada" })?;
    ada.store("Purchases").push(&doc! { "item" => "coffee" })?;
    let profile = ada.get()?;
    println!("{}", profile.get("Name").and_then(|v| v.as_str()).unwrap_or("?"));
    Ok(())
}
```

You can also connect with a URI. `Client::connect_uri` tries the hosts in the
order given and uses the first that answers: a transport failure, an
`AUTH_FAIL` `INTERNAL` or `PROTOCOL_MISMATCH` moves on to the next host, while
`CREDENTIALS` (the password was refused) and a wrong pin stop the attempt.
`Client::connect_env` reads the URI from `HOARDDB_URI`. A password the URI leaves
out is read from `HOARDDB_ROOT_PASSWORD`.

```rust
let client = hoarddb::Client::connect_uri(
    "hoarddb://admin:choose-a-long-password@127.0.0.1:7433/?fingerprint=SHA256:...",
)?;
```

`Client::bucket` and `Bucket::entity` and `Entity::store` are cheap handles; they
do no I/O until a method is called. The bucket id, declaration version and field
ids are fetched from `describe_bucket` on first use and kept. The driver reads
them again, once per call, when the server answers `SCHEMA_NOT_CURRENT`, when
the server no longer knows the bucket's ID (the bucket was dropped and created
again), and when a call names a field the kept declaration does not have
(another client may have added it). A field that is still missing after that
is an error and nothing is sent.

`alter_bucket` adds and drops fields. It refuses a `FieldDecl` that carries an
aggregate or an expiry path: the server takes those only in `create_bucket`.

### What the driver speaks

- **Databases and buckets:** `create_database`, `alter_database`, `sync_database`,
  `describe_database`, `show_databases`, `create_bucket`, `alter_bucket`,
  `drop_bucket` (with the required `confirm`), `describe_bucket`, `show_buckets`.
- **Documents:** `insert`, `upsert`, `update`, `delete`, `get`, `get_fields`,
  `list`, `count`, `get_many`, and batches.
- **Stores:** `fifoStore`/`lifoStore` (`push`, `pop`, `pop_n`, `peek`, `list`,
  `count`, `claim`, `ack`, `release`, `extend`, `lease_get`);
  `hashStore`/`btreeStore` (`put`, `store_get`, `take`, `inc`, `inc_after`, `list`,
  `count`); `heapStore` (`push_heap`, `peek`, `list`, `count`); `blobStore`
  (`count` only).
- **Users:** `create_user`, `alter_user_*`, `drop_user`, `grant_role`,
  `revoke_role`, `show_users`, `describe_user`. Credentials are derived on the
  client with Argon2id; the plaintext password is never sent and is wiped after
  the first derivation.
- **Cluster:** `topology`, `describe_node`, `raw_request` for any ring opcode.

### Trust

`Client::connect` refuses to send anything until the TLS server certificate's
ed25519 key matches:

1. `Options::fingerprint` (compare constant-time; a mismatch names both keys), or
2. an entry in `Options::known_servers_path` (default
   `~/.hoarddb/known_servers`; parsing, canonical host form and save rules are
   frozen in `testdata/trust-vectors/v1.json`), or
3. `Options::insecure_reason`: explicit local-development bypass that requires a
   non-empty reason and logs a warning on every connection.

A pin is checked first, so a wrong pin refuses the connection even when an
insecure reason is also set. Only an ed25519 key can be pinned.

The driver reads `known_servers` only when no other user could have changed it.
The file must be a regular file, not a symbolic link, owned by you or root, and
neither it nor its directory may be group- or world-writable. The refusal names
the fix, for example `chmod 600 ~/.hoarddb/known_servers`.

ALPN is exactly `hoarddb/1` and the minimum protocol is TLS 1.3.

A wrong password is `Error::Auth` with reason `CREDENTIALS`. It ends the
session: every later call on that `Client` returns the same error without
another login, so a bad password cannot lock the account. After `RATE_LIMITED`
the driver waits 5 seconds before it logs in again. If a later challenge uses a
different salt or work factor (the password changed or the account was
recreated), the driver sends no proof and returns a retryable `Error::Trust` on
each dial; create a new `Client` with the new password (it does not keep a
two-sighting session-ending rule).

### Retries and the outcome of a write

Every call has `Options::request_timeout` (default 30 s) for everything it
does: reading the bucket's declaration, waiting for the connection while
another thread's call uses it, the send, and every later send. A call that
runs out of time before it could be sent says so and is not an unknown outcome.
Inside that time the driver resends as the retry rules allow:

- A read is sent again after a lost connection, and on `UNAVAILABLE`,
  `NO_QUORUM`, `LEASE_LAPSED`, `DECL_UNAVAILABLE` and `STOPPING`.
- `insert`, `upsert`, `delete`, `ack`, `release`, `extend`, `put`, an `update`
  of set, unset and rename, a batch, `create_database` and `create_bucket` are
  sent again under the same request ID. The owner applies one ID at most once.
- `push`, `pop`, `take`, `inc`, `claim` and other updates are sent again only
  when the server said `write_outcome: not_applied`. A second send could apply
  twice.
- `alter_*`, `drop_*`, `sync_database` and user changes are sent once.
- `NOT_OWNER` is followed once to the owner it names. A redirected owner
  connection does not use the configured single-node pin; with pin-only trust
  and no `known_servers` entry for the owner, the redirect fails closed and the
  original `NOT_OWNER` is returned. `STALE_EPOCH` and `SCHEMA_NOT_CURRENT` are
  resent once after a refresh. `NOT_AUTHENTICATED` logs in again, and resends
  the request if it is a read.

When the driver cannot tell whether a write was applied, the call returns
`Error::UnknownOutcome`. `Error::is_unknown_outcome()` is true and
`Error::request_id()` is the ID the write went out under. Send it again under
that ID and it is applied at most once, while the owner still remembers the ID:

```rust
match users.push("ada", "Purchases", &doc! { "item" => "coffee" }) {
    Err(e) if e.is_unknown_outcome() => {
        let id = e.request_id().expect("an unknown outcome carries its ID");
        users.with_request_id(id).push("ada", "Purchases", &doc! { "item" => "coffee" })?;
    }
    other => {
        other?;
    }
}
```

For an admin command, run the matching `describe_*` to see whether it took
effect.

A batch answers per operation. When a batch was answered, sent again (every
`UNAVAILABLE` answer said `not_applied`) and the second send failed, `send`
still returns the answers: an operation the first answer settled keeps that
answer, and an operation whose second send may have reached the server has
`write_outcome: unknown` in its error. Send the batch again under the same
request ID (`Batch::send_with`) or read the state back.

`pop`, `pop_n`, `take`, `claim` and `inc_after` return what the server sent
back. If an element of that answer cannot be decoded, the write is already
applied, and the error is `Error::UnknownOutcome` with the request ID rather
than a decode error.

### Connection, errors and limits

- A frame is at most 32 MiB. The driver refuses a larger request before it
  writes a byte.
- A `Client` uses one connection at a time and is safe to share between
  threads. A connection that lost an answer is closed and replaced.
- `Error` is `#[non_exhaustive]`: give a `match` on it a wildcard arm.
  `source()` of an unknown outcome is what happened last.
- Server refusals are `Error::Ring(RingError)` with the numeric code, the
  server's message, structured detail and optional `write_outcome`. Branch on
  `Error::is_not_found`, `Error::is_expired`, `ring_code` and `write_outcome`,
  never on message text.
- Replies are decoded strictly: an unmodelled top-level member is refused
  (`Error::Decode`, or `UnknownOutcome` for a write) rather than ignored. This
  driver (0.1.0) targets hoardDB server v1.4.0 (wire protocol 1).
- A batch is one frame of at most 255 operations. Adding a 256th is refused:
  split the work into batches of 255 or fewer. A batch is not a transaction.
- `Debug` output of `Options`, a parsed URI and the session keys never shows
  the password or a key. `Uri` still serializes its `password` field for the
  frozen URI vectors: never serialize a `Uri` parsed from a user's string into
  logs; use `Uri::redacted()`.

## Tests

```bash
cargo test
```

This runs the frozen vectors in `testdata/`, the failure-path tests against a
scripted server inside the test process, and the packaging checks. It needs no
hoardDB server and reports the live tests as ignored. The crate is built and
tested on current stable Rust; no older minimum is promised.

The live tests start their own server from a binary you name:

```bash
HOARDDB_SERVER_BIN=/path/to/hoarddb-server cargo test --test live -- --include-ignored
```

## Layout

- `src/frame.rs` — 22-byte frame codec, request IDs, opcodes.
- `src/bson.rs` — BSON codec (types, decimal128, depth limit, datetime floor).
- `src/wire/` — strict ring request/reply/error codecs (`RING_LIST`,
  `RING_COUNT`, `RING_KEYED`, `RING_ADMIN`, `RING_TOPOLOGY`, `RING_BATCH`,
  `RING_GET_MANY`, `ERROR`, `AUTH_FAIL`).
- `src/auth.rs` — SCRAM-Argon2id derivation, challenge validation, credential.
- `src/trust.rs`, `src/uri.rs` — fingerprints, `known_servers`, URI parser.
- `src/conn.rs` — TLS transport, key check, login.
- `src/exchange.rs` — one request, its resends and the outcome of a write.
- `src/client.rs` — the public client API.

## Licence and clean room

Apache License 2.0; see `LICENSE`. Dependencies are permissively licensed (MIT,
Apache-2.0, ISC, BSD-3-Clause); see `NOTICE`. The driver was written from the frozen vectors in `testdata/` and running
hoardDB servers; it does not contain or derive from hoarddb-server source code.
