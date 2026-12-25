// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! hoardDB ring driver.

pub mod bson;
pub mod frame;
pub mod time;

pub use frame::{
    is_zero_id, new_request_id, read_frame, read_frame_from, Frame, FrameError, HEADER_LEN,
    MAX_FRAME_LENGTH, MAX_PAYLOAD,
};
pub mod auth;
pub mod client;
pub mod conn;
mod exchange;
pub mod rawdoc;
pub mod trust;
pub mod uri;
pub mod wire;
pub use client::{
    AggregateDecl, Batch, BatchAnswer, Bucket, BucketInfo, BucketPage, Client, DatabaseDescription,
    DatabaseInfo, DatabasePage, ElementPage, Entity, Entry, EntryPage, FieldDecl, FieldInfo,
    GetAnswer, Grant, Lease, LeaseChange, ListedBucket, ListedDatabase, Options, PageRequest,
    Store, Update, UserChange, UserDescription, UserRow, UsersPage, WriteResult,
};

pub use conn::Error;

// The scripted server of the integration tests, for the unit tests that need a live
// connection. It names this crate the way a program does.
#[cfg(test)]
extern crate self as hoarddb;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod scripted;
