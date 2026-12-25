// Copyright 2026 Boeger IT Sh.p.k
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! The `hoarddb://` connection URI.

use crate::trust;
use serde::ser::{Serialize, SerializeMap, Serializer};

#[derive(Clone, PartialEq, Eq)]
pub struct Uri {
    pub hosts: Vec<Host>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: Option<String>,
    pub bucket: Option<String>,
    pub params: Params,
    pub pin_for_host: Option<std::collections::BTreeMap<String, String>>,
    raw_hostlist: String,
    raw_path: String,
    raw_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub fingerprints: Vec<String>,
    pub client_name: Option<String>,
    pub dial_timeout_ms: u64,
}

/// Parse a `hoarddb://` URI into its materialised defaults. Errors never repeat the userinfo
/// or raw query text.
pub fn parse_uri(uri: &str) -> Result<Uri, String> {
    if uri.contains('#') {
        return Err("a URI fragment (#) is not part of a hoardDB URI".into());
    }
    let scheme_end = uri
        .find("://")
        .ok_or_else(|| "a hoarddb URI starts with a scheme such as hoarddb://".to_string())?;
    let scheme = &uri[..scheme_end];
    let lower_scheme = scheme.to_ascii_lowercase();
    if lower_scheme.starts_with("hoarddb+srv") {
        return Err("hoarddb+srv:// is refused by name: DNS SRV lookups are not supported".into());
    }
    if lower_scheme.starts_with("hoarddb+tls") {
        return Err(
            "hoarddb+tls:// is not a hoardDB scheme; TLS is unconditional, use hoarddb://".into(),
        );
    }
    if lower_scheme != "hoarddb" {
        return Err(format!(
            "scheme \"{scheme}\" is not a hoardDB scheme; use hoarddb://"
        ));
    }
    let rest = &uri[scheme_end + 3..];
    // An unencoded '@' in the path or query is never valid and could be a password typing error.
    let (before_query, query) = match rest.find('?') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(i) => (&before_query[..i], Some(&before_query[i..])),
        None => (before_query, None),
    };
    if path.is_some_and(|p| p.contains('@')) || query.is_some_and(|q| q.contains('@')) {
        return Err(
            "the URI holds an unencoded '@' after the authority; percent-encode it as %40".into(),
        );
    }
    let at_count = authority.bytes().filter(|&b| b == b'@').count();
    if at_count > 1 {
        return Err("the userinfo holds an unencoded '@'; percent-encode it as %40".into());
    }
    let (userinfo, hostlist) = match authority.rfind('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    let (username, password) = match userinfo {
        None => (None, None),
        Some(info) => match info.find(':') {
            Some(i) => (
                Some(percent_decode(&info[..i])?),
                Some(percent_decode(&info[i + 1..])?),
            ),
            None => (Some(percent_decode(info)?), None),
        },
    };
    let hosts = parse_hostlist(hostlist)?;
    let (database, bucket) = match path {
        None | Some("/") => (None, None),
        Some(p) => {
            let inner = p.strip_prefix('/').unwrap_or(p);
            let parts: Vec<&str> = inner.split('/').collect();
            if parts.len() > 2 {
                return Err("the URI path has more than two segments; a hoardDB path is /database or /database/bucket".into());
            }
            if parts.iter().any(|s| s.is_empty()) {
                return Err(
                    "the URI path has an empty segment; use /database or /database/bucket".into(),
                );
            }
            let db = Some(percent_decode(parts[0])?);
            let bk = if parts.len() == 2 {
                Some(percent_decode(parts[1])?)
            } else {
                None
            };
            (db, bk)
        }
    };
    let mut fingerprints = Vec::new();
    let mut client_name = None;
    let mut dial_timeout_ms = 10000u64;
    if let Some(q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_name, raw_value) = match pair.split_once('=') {
                Some((n, v)) => (n, v),
                None => (pair, ""),
            };
            let name = percent_decode(raw_name)?;
            let value = percent_decode(raw_value)?;
            match name.to_ascii_lowercase().as_str() {
                "fingerprint" => {
                    let fp = trust::parse_fingerprint(&value).map_err(|e| e.to_string())?;
                    fingerprints.push(fp);
                }
                "clientname" => client_name = Some(value),
                "dialtimeoutms" => {
                    dial_timeout_ms = value.parse::<u64>().map_err(|_| {
                        "dialTimeoutMs is not a number; it is milliseconds, for example dialTimeoutMs=3000".to_string()
                    })?;
                }
                "insecure" => {
                    return Err("insecure is not a URI parameter; insecure mode is the explicit --insecure option in code".into())
                }
                "authtoken" => {
                    return Err("authToken is not supported; hoardDB logs in with a challenge-response exchange and has no login token".into())
                }
                "replicaset" => {
                    return Err("replicaSet is not supported; hoardDB is a ring database and has no replica sets".into())
                }
                "w" => {
                    return Err("w is not a URI parameter; write concern is a code option".into())
                }
                "tls" | "ssl" | "sslverify" => {
                    return Err(format!("{name} is not a URI parameter; TLS is unconditional in hoarddb://"));
                }
                "srv" => return Err("srv is not a URI parameter; DNS SRV lookups are not supported".into()),
                "readpreference" => return Err("readPreference is not supported".into()),
                "journal" => return Err("journal is not a URI parameter".into()),
                "authsource" | "authmechanism" => return Err(format!("{name} is not a URI parameter")),
                "retrywrites" => return Err("retryWrites is not a URI parameter".into()),
                "directconnection" => return Err("directConnection is not a URI parameter".into()),
                _ => {
                    return Err("unknown URI parameter; accepted parameters are fingerprint, clientName and dialTimeoutMs".into())
                }
            }
        }
    }
    if !fingerprints.is_empty() && fingerprints.len() != 1 && fingerprints.len() != hosts.len() {
        return Err(format!(
            "{} fingerprints were given for {} host(s); give one fingerprint that applies to every host or one per host",
            fingerprints.len(),
            hosts.len()
        ));
    }
    let pin_for_host = if hosts.len() > 1 && !fingerprints.is_empty() {
        let mut map = std::collections::BTreeMap::new();
        for (i, host) in hosts.iter().enumerate() {
            let pin = if fingerprints.len() == 1 {
                &fingerprints[0]
            } else {
                &fingerprints[i]
            };
            map.insert(host.host.clone(), pin.clone());
        }
        Some(map)
    } else {
        None
    };
    let raw_hostlist = hostlist.to_string();
    let raw_path = path.unwrap_or("").to_string();
    let raw_query = query.map(|q| format!("?{q}")).unwrap_or_default();
    Ok(Uri {
        hosts,
        username,
        password,
        database,
        bucket,
        params: Params {
            fingerprints,
            client_name,
            dial_timeout_ms,
        },
        pin_for_host,
        raw_hostlist,
        raw_path,
        raw_query,
    })
}

fn parse_hostlist(text: &str) -> Result<Vec<Host>, String> {
    if text.is_empty() {
        return Err("the URI names no host; add host[:port] after hoarddb://".into());
    }
    let mut hosts = Vec::new();
    for entry in text.split(',') {
        if entry.is_empty() {
            return Err("the host list has an empty host".into());
        }
        hosts.push(parse_hostport(entry)?);
    }
    Ok(hosts)
}

fn parse_hostport(text: &str) -> Result<Host, String> {
    if let Some(rest) = text.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| "an IPv6 host is missing its closing ]".to_string())?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = match after {
            "" => 7433u16,
            other => match other.strip_prefix(':') {
                Some(p) => parse_port(p)?,
                None => return Err("text after the closing ] of a host".into()),
            },
        };
        return Ok(Host {
            host: host.to_string(),
            port,
        });
    }
    if text.matches(':').count() > 1 {
        return Err("an IPv6 address in the URI must be written in [brackets]".into());
    }
    if text.is_empty() {
        return Err("an empty host is not allowed".into());
    }
    let (host, port) = match text.split_once(':') {
        Some((h, p)) => {
            if h.is_empty() {
                return Err("the host is empty".into());
            }
            (h, parse_port(p)?)
        }
        None => (text, 7433u16),
    };
    Ok(Host {
        host: host.to_string(),
        port,
    })
}

fn parse_port(text: &str) -> Result<u16, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "port {text:?} is not a number; a port is 1 to 65535"
        ));
    }
    let n: u32 = text
        .parse()
        .map_err(|_| "port is not a number".to_string())?;
    if n == 0 || n > 65535 {
        return Err(format!("port {n} is outside 1 to 65535"));
    }
    Ok(n as u16)
}

fn percent_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("a percent-escape is cut short; write %XX".into());
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => return Err("a percent-escape is not valid hex; write %XX".into()),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "a percent-encoded value is not UTF-8".into())
}

/// Prints the URI's parts without its password.
impl std::fmt::Debug for Uri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Uri")
            .field("hosts", &self.hosts)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("database", &self.database)
            .field("bucket", &self.bucket)
            .field("params", &self.params)
            .field("pin_for_host", &self.pin_for_host)
            .finish()
    }
}

impl Uri {
    /// Render the URI with the password replaced by `***`.
    pub fn redacted(&self) -> String {
        let mut out = String::from("hoarddb://");
        if let Some(user) = &self.username {
            out.push_str(user);
            if self.password.is_some() {
                out.push_str(":***");
            }
            out.push('@');
        }
        out.push_str(&self.raw_hostlist);
        out.push_str(&self.raw_path);
        out.push_str(&self.raw_query);
        out
    }

    /// The pin for one host of the list: the only fingerprint when one was given, or
    /// the one at the host's position when there is one per host. A host is its name
    /// and its port, so two nodes on one address keep their own pins. (The
    /// `pin_for_host` field has the shape the URI vectors freeze, keyed by name alone.)
    pub fn pin_for_host(&self, host: &str, port: u16) -> Option<&str> {
        let index = self
            .hosts
            .iter()
            .position(|h| h.host == host && h.port == port)?;
        match self.params.fingerprints.len() {
            1 => Some(&self.params.fingerprints[0]),
            n if n == self.hosts.len() => Some(&self.params.fingerprints[index]),
            _ => None,
        }
    }
}

impl Serialize for Host {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("host", &self.host)?;
        map.serialize_entry("port", &self.port)?;
        map.end()
    }
}

impl Serialize for Params {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("fingerprints", &self.fingerprints)?;
        map.serialize_entry("clientName", &self.client_name)?;
        map.serialize_entry("dialTimeoutMs", &self.dial_timeout_ms)?;
        map.end()
    }
}

impl Serialize for Uri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map =
            serializer.serialize_map(Some(if self.pin_for_host.is_some() { 7 } else { 6 }))?;
        map.serialize_entry("hosts", &self.hosts)?;
        map.serialize_entry("username", &self.username)?;
        map.serialize_entry("password", &self.password)?;
        map.serialize_entry("database", &self.database)?;
        map.serialize_entry("bucket", &self.bucket)?;
        map.serialize_entry("params", &self.params)?;
        if let Some(pins) = &self.pin_for_host {
            map.serialize_entry("pin_for_host", pins)?;
        }
        map.end()
    }
}
