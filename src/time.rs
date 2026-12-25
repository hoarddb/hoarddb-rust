// Copyright 2026 Boeger IT Sh.p.k
// Licensed under the Apache License, Version 2.0.

//! RFC 3339 instant parsing with the BSON datetime floor rule.

/// Parse an RFC 3339 instant such as `1969-12-31T23:59:59.9995Z` into milliseconds since the
/// Unix epoch, flooring sub-millisecond digits toward negative infinity (frozen vectors).
pub fn parse_instant_ms(text: &str) -> Result<i64, String> {
    // An instant is ASCII, and the fields below are cut out by byte position: a
    // wider character would put a cut inside it.
    if !text.is_ascii() {
        return Err("instant holds a character outside ASCII".into());
    }
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return Err("instant too short".into());
    }
    let year: i64 = text[0..4].parse().map_err(|_| "year")?;
    let month: u32 = text[5..7].parse().map_err(|_| "month")?;
    let day: u32 = text[8..10].parse().map_err(|_| "day")?;
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return Err("date separators".into());
    }
    let hour: u32 = text[11..13].parse().map_err(|_| "hour")?;
    let minute: u32 = text[14..16].parse().map_err(|_| "minute")?;
    let second: u32 = text[17..19].parse().map_err(|_| "second")?;
    if bytes[13] != b':' || bytes[16] != b':' {
        return Err("time separators".into());
    }
    let mut pos = 19;
    // Fraction: digits after '.', possibly arbitrary length.
    let mut frac_digits: Vec<u8> = Vec::new();
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            frac_digits.push(bytes[pos] - b'0');
            pos += 1;
        }
        if frac_digits.is_empty() {
            return Err("empty fraction".into());
        }
    }
    // Take the first three fraction digits, padded; remember if any later digit is nonzero.
    let mut ms: i64 = 0;
    for i in 0..3 {
        let d = *frac_digits.get(i).unwrap_or(&0) as i64;
        ms = ms * 10 + d;
    }
    let sub_ms = frac_digits.iter().skip(3).any(|&d| d != 0);
    // Zone.
    if pos >= bytes.len() {
        return Err("missing zone".into());
    }
    let offset_seconds: i64 = match bytes[pos] {
        b'Z' | b'z' => {
            if pos + 1 != bytes.len() {
                return Err("text after Z".into());
            }
            0
        }
        b'+' | b'-' => {
            let sign = if bytes[pos] == b'+' { 1 } else { -1 };
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return Err("bad offset".into());
            }
            let oh: i64 = text[pos + 1..pos + 3].parse().map_err(|_| "offset hour")?;
            let om: i64 = text[pos + 4..pos + 6]
                .parse()
                .map_err(|_| "offset minute")?;
            sign * (oh * 3600 + om * 60)
        }
        _ => return Err("bad zone".into()),
    };
    if !(1..=12).contains(&month) || day < 1 || hour > 23 || minute > 59 || second > 60 {
        return Err("field out of range".into());
    }
    let days = days_from_civil(year, month, day);
    let secs =
        days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64 - offset_seconds;
    let _ = sub_ms;
    // `days_from_civil` is the floor day and `secs` the floor second, so
    // `secs * 1000 + ms` is already the floor toward negative infinity; the
    // remaining sub-millisecond digits only confirm the direction for the vector.
    Ok(secs * 1000 + ms)
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
