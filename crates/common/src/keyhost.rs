//! Names of the key origin of a ct-wrap web application (ADR-0029, `docs/wrap-key-origin.md`
//! in ct-agent).
//!
//! The application's host `app.example.org` has the key origin `app-keys.example.org`: the
//! first label with `-keys` appended, the rest unchanged, so it is a sibling (same site, covered
//! by the same wildcard certificate). The mapping is a function in both directions; the
//! provider (`ct-agent expose --web`), the worker's relay and this control plane all use it, so
//! nobody creates or configures a second name by hand. The function and its vectors
//! (`testdata/keyhost-vectors.tsv`) are identical to `wasm/shell/src/keyhost.rs` in ct-agent.

use std::fmt;

/// Suffix that marks a key origin's first label.
pub const KEYS_SUFFIX: &str = "-keys";
/// Longest first label of a DNS name.
const MAX_LABEL: usize = 63;
/// Longest first label of an application host: the key origin's label adds [`KEYS_SUFFIX`].
pub const MAX_APP_LABEL: usize = MAX_LABEL - KEYS_SUFFIX.len();

/// Why a host cannot be a ct-wrap application host (it has no key origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoKeyHost {
    /// An IPv4 address has no sibling to name.
    Address,
    /// A single label: there is no parent domain to put the sibling under.
    NoParent,
    /// The first label or a label of the parent is not a valid DNS label.
    BadLabel,
    /// The first label already ends in `-keys`: it would be ambiguous with a key origin.
    EndsInKeys,
    /// The first label is longer than [`MAX_APP_LABEL`]: the key origin's would exceed 63 bytes.
    TooLong,
}

impl fmt::Display for NoKeyHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address => f.write_str("an address has no key origin"),
            Self::NoParent => f.write_str("the host needs a first label and a parent domain for its key origin"),
            Self::BadLabel => f.write_str("the host has a label that is not valid for a key origin name"),
            Self::EndsInKeys => write!(f, "the first label of a web application host must not end in {KEYS_SUFFIX:?}: that ending names key origins"),
            Self::TooLong => write!(f, "the first label of a web application host may have at most {MAX_APP_LABEL} characters, so that its key origin still fits into 63"),
        }
    }
}

fn split_port(host: &str) -> (&str, &str) {
    match host.rfind(':') {
        Some(at) if host[at + 1..].bytes().all(|b| b.is_ascii_digit()) && at + 1 < host.len() => (&host[..at], &host[at..]),
        _ => (host, ""),
    }
}

fn valid_chars(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_label(label: &str) -> bool {
    label.len() <= MAX_LABEL && valid_chars(label)
}

/// The key origin's host for an application host (`name[:port]`), lower case, or the reason it
/// has none.
pub fn key_host_checked(app_host: &str) -> Result<String, NoKeyHost> {
    let app_host = app_host.to_ascii_lowercase();
    let (name, port) = split_port(&app_host);
    if name.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())) {
        return Err(NoKeyHost::Address);
    }
    let (label, rest) = name.split_once('.').ok_or(NoKeyHost::NoParent)?;
    if !valid_chars(label) {
        return Err(NoKeyHost::BadLabel);
    }
    if label.ends_with(KEYS_SUFFIX) {
        return Err(NoKeyHost::EndsInKeys);
    }
    if label.len() > MAX_APP_LABEL {
        return Err(NoKeyHost::TooLong);
    }
    if rest.is_empty() || rest.split('.').any(|l| !valid_label(l)) {
        return Err(NoKeyHost::BadLabel);
    }
    Ok(format!("{label}{KEYS_SUFFIX}.{rest}{port}"))
}

/// The key origin's host for an application host, or `None` if the host cannot have one.
pub fn key_host(app_host: &str) -> Option<String> {
    key_host_checked(app_host).ok()
}

/// The application host a key origin's host belongs to: the inverse of [`key_host`]. `None` if
/// `host` is not a key origin's host.
pub fn app_host(key_host_name: &str) -> Option<String> {
    let host = key_host_name.to_ascii_lowercase();
    let (name, port) = split_port(&host);
    let (label, rest) = name.split_once('.')?;
    let base = label.strip_suffix(KEYS_SUFFIX)?;
    let app = format!("{base}.{rest}{port}");
    (key_host(&app).as_deref() == Some(host.as_str())).then_some(app)
}

/// Whether two hosts would claim the same pair of names: equal, or one is the key origin of the
/// other. The control plane refuses a claim that collides with a host of somebody else.
pub fn collides(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    a == b
        || key_host(&a).is_some_and(|k| k == b)
        || key_host(&b).is_some_and(|k| k == a)
        || app_host(&a).is_some_and(|x| x == b)
        || app_host(&b).is_some_and(|x| x == a)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors shared with ct-agent's `keyhost.rs`: `key_host`/`app_host` lines map an input
    /// to an output or `-` (none); `collides` lines give two hosts and `true`/`false`.
    const VECTORS: &str = include_str!("../testdata/keyhost-vectors.tsv");

    fn opt(s: &str) -> Option<&str> {
        (s != "-").then_some(s)
    }

    #[test]
    fn the_shared_vectors_hold() {
        let mut n = 0;
        for line in VECTORS.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["key_host", input, want] => assert_eq!(key_host(input).as_deref(), opt(want), "key_host({input:?})"),
                ["app_host", input, want] => assert_eq!(app_host(input).as_deref(), opt(want), "app_host({input:?})"),
                ["collides", a, b, want] => assert_eq!(collides(a, b), *want == "true", "collides({a:?}, {b:?})"),
                _ => panic!("bad vector line {line:?}"),
            }
            n += 1;
        }
        assert!(n >= 30, "the vector file lost lines: {n}");
    }

    #[test]
    fn the_reason_names_the_rule_that_refused() {
        let long = format!("{}.example.org", "a".repeat(59));
        assert_eq!(key_host_checked("app-keys.example.org"), Err(NoKeyHost::EndsInKeys));
        assert_eq!(key_host_checked(&long), Err(NoKeyHost::TooLong));
        assert_eq!(key_host_checked("localhost"), Err(NoKeyHost::NoParent));
        assert_eq!(key_host_checked("10.0.0.1"), Err(NoKeyHost::Address));
        assert_eq!(key_host_checked("a_b.example.org"), Err(NoKeyHost::BadLabel));
        assert!(NoKeyHost::TooLong.to_string().contains("58"));
        assert!(NoKeyHost::EndsInKeys.to_string().contains("-keys"));
    }
}
