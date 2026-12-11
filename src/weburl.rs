//! The registry's websiteUrl check (validators.go validateWebsiteURL at
//! 5e7f5d0), with the parts of Go's net/url `url.Parse` it relies on ported
//! byte for byte: Go's parse errors become the registry's "invalid-website-url".
//! Go 1.26 rules, since the registry's go.mod says `go 1.26.0`
//! (urlstrictcolons is on: a second colon in an http(s) host is an error).

/// The registry's verdict on a websiteUrl: one message per issue, empty when it
/// passes. An empty websiteUrl passes (the field is optional).
pub fn website_url_problems(u: &str) -> Vec<String> {
    let mut out = Vec::new();
    if u.is_empty() {
        return out;
    }
    let parsed = match parse(u) {
        Ok(p) => p,
        Err(e) => {
            out.push(format!("invalid websiteUrl: {e}"));
            return out;
        }
    };
    if parsed.scheme.is_empty() {
        out.push(format!("must be absolute (include scheme): {u}"));
    }
    if parsed.scheme != "https" {
        out.push(format!("must use https scheme: {u}"));
    }
    if parsed.scheme == "https" && hostname(&parsed.host).is_empty() {
        out.push("must include a host".to_string());
    }
    if let Some(i) = u.find(['"', '\'', '<', '>', ' ', '\t', '\n', '\r']) {
        out.push(format!(
            "contains an invalid character {:?} at position {i}: {u}",
            u.as_bytes()[i] as char
        ));
    }
    out
}

/// The registry's IsValidURL after its template stand-ins: Go's `url.Parse`
/// succeeds, the scheme is http or https, and Host (port included) isn't empty.
pub fn is_http_url_with_host(u: &str) -> bool {
    match parse(u) {
        Ok(p) => matches!(p.scheme.as_str(), "http" | "https") && !p.host.is_empty(),
        Err(_) => false,
    }
}

struct Parsed {
    scheme: String,
    /// The host as Go stores it: unescaped, port included, IPv6 in brackets.
    host: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

/// url.Parse: cut the fragment, parse the rest, then unescape the fragment.
fn parse(raw: &str) -> Result<Parsed, String> {
    let (u, frag) = raw.split_once('#').unwrap_or((raw, ""));
    let parsed = parse_inner(u)?;
    if !frag.is_empty() {
        unescape(frag, Mode::Fragment)?;
    }
    Ok(parsed)
}

fn parse_inner(raw: &str) -> Result<Parsed, String> {
    // Control characters are checked before the fragment is added back, so a
    // control character after '#' is not an error (as in Go).
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".into());
    }
    if raw == "*" {
        return Ok(Parsed {
            scheme: String::new(),
            host: String::new(),
        });
    }
    let (scheme, rest) = get_scheme(raw)?;
    let scheme = scheme.to_ascii_lowercase();
    let rest = if rest.ends_with('?') && rest.matches('?').count() == 1 {
        &rest[..rest.len() - 1]
    } else {
        rest.split_once('?').map_or(rest, |(r, _)| r)
    };
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            // A rootless path with a scheme is opaque: nothing more is parsed.
            return Ok(Parsed {
                scheme,
                host: String::new(),
            });
        }
        let segment = rest.split_once('/').map_or(rest, |(s, _)| s);
        if segment.contains(':') {
            return Err("first path segment in URL cannot contain colon".into());
        }
    }
    let mut host = String::new();
    let mut path = rest;
    if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let authority = &rest[2..];
        let (auth, p) = match authority.find('/') {
            Some(i) => (&authority[..i], &authority[i..]),
            None => (authority, ""),
        };
        host = parse_authority(&scheme, auth)?;
        path = p;
    }
    unescape(path, Mode::Path)?;
    Ok(Parsed { scheme, host })
}

fn get_scheme(raw: &str) -> Result<(&str, &str), String> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok(("", raw));
                }
            }
            b':' => {
                if i == 0 {
                    return Err("missing protocol scheme".into());
                }
                return Ok((&raw[..i], &raw[i + 1..]));
            }
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn parse_authority(scheme: &str, authority: &str) -> Result<String, String> {
    let at = authority.rfind('@');
    let host = parse_host(scheme, at.map_or(authority, |i| &authority[i + 1..]))?;
    if let Some(i) = at {
        let userinfo = &authority[..i];
        if !valid_userinfo(userinfo) {
            return Err("net/url: invalid userinfo".into());
        }
        match userinfo.split_once(':') {
            None => {
                unescape(userinfo, Mode::UserPassword)?;
            }
            Some((user, pass)) => {
                unescape(user, Mode::UserPassword)?;
                unescape(pass, Mode::UserPassword)?;
            }
        }
    }
    Ok(host)
}

fn parse_host(scheme: &str, host: &str) -> Result<String, String> {
    match host.rfind('[') {
        Some(i) if i > 0 => return Err("invalid IP-literal".into()),
        Some(_) => {
            let close = host.rfind(']').ok_or("missing ']' in host")?;
            let colon_port = &host[close + 1..];
            if !valid_optional_port(colon_port) {
                return Err(format!("invalid port {colon_port:?} after host"));
            }
            let port = unescape(colon_port, Mode::Host)?;
            let hostname = &host[1..close];
            let unescaped = match hostname.find("%25") {
                Some(z) => {
                    let mut h = unescape(&hostname[..z], Mode::Host)?;
                    h.extend(unescape(&hostname[z..], Mode::Zone)?);
                    h
                }
                None => unescape(hostname, Mode::Host)?,
            };
            let text = String::from_utf8(unescaped)
                .map_err(|_| "invalid host: not an IP address".to_string())?;
            match parse_addr(&text) {
                Err(e) => return Err(format!("invalid host: {e}")),
                Ok(true) => return Err("invalid IP-literal".into()),
                Ok(false) => {}
            }
            return Ok(format!("[{text}]{}", String::from_utf8_lossy(&port)));
        }
        None => {}
    }
    if let Some(i) = host.find(':') {
        let last = host.rfind(':').unwrap_or(i);
        // urlstrictcolons (Go 1.26): only http(s) keeps the first colon.
        let i = if last != i && scheme != "http" && scheme != "https" {
            last
        } else {
            i
        };
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {colon_port:?} after host"));
        }
    }
    let unescaped = unescape(host, Mode::Host)?;
    Ok(String::from_utf8_lossy(&unescaped).into_owned())
}

/// netip.ParseAddr, reduced to what url.Parse asks of it: Ok(true) for IPv4,
/// Ok(false) for IPv6 (with an optional non-empty zone), Err otherwise.
fn parse_addr(s: &str) -> Result<bool, String> {
    if s.is_empty() {
        return Err("ParseAddr(\"\"): unable to parse IP".into());
    }
    if s.contains(':') {
        let ip = match s.split_once('%') {
            Some((_, "")) => {
                return Err(format!("ParseAddr({s:?}): zone must be a non-empty string"));
            }
            Some((ip, _)) => ip,
            None => s,
        };
        ip.parse::<std::net::Ipv6Addr>()
            .map(|_| false)
            .map_err(|_| format!("ParseAddr({s:?}): not an IPv6 address"))
    } else if s.contains('.') {
        s.parse::<std::net::Ipv4Addr>()
            .map(|_| true)
            .map_err(|_| format!("ParseAddr({s:?}): not an IPv4 address"))
    } else {
        Err(format!("ParseAddr({s:?}): unable to parse IP"))
    }
}

fn valid_optional_port(p: &str) -> bool {
    p.is_empty() || (p.starts_with(':') && p[1..].bytes().all(|b| b.is_ascii_digit()))
}

fn valid_userinfo(s: &str) -> bool {
    s.chars().all(|r| {
        r.is_ascii_alphanumeric()
            || matches!(
                r,
                '-' | '.'
                    | '_'
                    | ':'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | '%'
                    | '@'
            )
    })
}

/// Go's encodeHost/encodeZone table: the ASCII bytes a host may hold unescaped.
fn host_byte_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:[]<>\"".contains(&c)
}

/// url's unescape: every '%' needs two hex digits; in a host only non-ASCII
/// bytes (or %25) may be escaped; host and zone bytes must be host bytes.
fn unescape(s: &str, mode: Mode) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len()
                    || !b[i + 1].is_ascii_hexdigit()
                    || !b[i + 2].is_ascii_hexdigit()
                {
                    let end = (i + 3).min(b.len());
                    return Err(format!(
                        "invalid URL escape {:?}",
                        String::from_utf8_lossy(&b[i..end])
                    ));
                }
                let v = (unhex(b[i + 1]) << 4) | unhex(b[i + 2]);
                let esc = &s[i..i + 3];
                if mode == Mode::Host && unhex(b[i + 1]) < 8 && esc != "%25" {
                    return Err(format!("invalid URL escape {esc:?}"));
                }
                if mode == Mode::Zone && esc != "%25" && v != b' ' && !host_byte_ok(v) {
                    return Err(format!("invalid URL escape {esc:?}"));
                }
                out.push(v);
                i += 3;
            }
            c => {
                if matches!(mode, Mode::Host | Mode::Zone) && c < 0x80 && !host_byte_ok(c) {
                    return Err(format!("invalid character {:?} in host name", c as char));
                }
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// url's Hostname: the host without its port, IPv6 without brackets.
fn hostname(host: &str) -> &str {
    let mut h = host;
    if let Some(c) = h.rfind(':')
        && valid_optional_port(&h[c..])
    {
        h = &h[..c];
    }
    if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
        h = &h[1..h.len() - 1];
    }
    h
}
