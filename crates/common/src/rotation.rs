//! Zero-downtime rotation of the shared operator secrets (#862 item 4).
//!
//! `CT_PORTAL_SESSION_KEY` and `CT_EDGE_ADMIN_TOKEN` each get a SEPARATE
//! `*_PREVIOUS` variable (not a list in the same variable, which would split any
//! existing key that happens to contain a comma). The contract, shared by the
//! control plane and the edge so it cannot drift:
//!
//! * the current value is used for everything NEW (signing, sending);
//! * the previous value, if set and non-empty, is accepted for **verification
//!   only** and is never used to sign or send;
//! * a previous value equal to the current one, or an unset/empty one, changes
//!   nothing;
//! * a previous value that is present but malformed, not valid Unicode, or present
//!   without a usable current value is an error: the process refuses to start
//!   (fail closed) instead of silently ignoring it.
//!
//! No function here ever puts a secret into an error message.

/// Read the optional environment variable `name`. Unset => `Ok(None)`; set but not
/// valid Unicode => `Err` (the caller refuses to start, it is never read as "unset").
pub fn read_env_opt(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is set but is not valid Unicode -- refusing to start")),
    }
}

/// Resolve `<ADMIN_TOKEN>_PREVIOUS`: a 64-hex admin token accepted for verification only.
///
/// `current_raw` / `previous_raw` are the raw values of `current_var` / `previous_var`
/// (`None` = unset). Returns `Ok(None)` when there is no previous token to honour
/// (unset, empty/whitespace, or identical to the current one), `Ok(Some(_))` when a
/// distinct, well-formed previous token must additionally be accepted, and `Err` when
/// startup must be refused. The same 64-hex rule applies to the previous value as to
/// the current one.
pub fn previous_admin_token(
    current_var: &str,
    current_raw: Option<&str>,
    previous_var: &str,
    previous_raw: Option<&str>,
) -> Result<Option<[u8; 32]>, String> {
    let Some(prev_s) = previous_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(previous) = crate::hex::decode_32(prev_s) else {
        return Err(format!(
            "{previous_var} is set but is not 64 hex characters -- refusing to start with a previous \
             admin token that could silently be ignored"
        ));
    };
    let current = current_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(crate::hex::decode_32)
        .ok_or_else(|| {
            format!("{previous_var} is set but {current_var} is unset or malformed -- refusing to start (a previous token needs a valid current one)")
        })?;
    if crate::ct::eq(&previous, &current) {
        return Ok(None);
    }
    Ok(Some(previous))
}

/// Resolve `CT_PORTAL_SESSION_KEY_PREVIOUS`: a session-signing key accepted for
/// verification only. A session key has no format beyond "non-empty" (the current key is
/// used verbatim, no trimming), and the previous one is held to exactly that rule.
/// `Ok(None)` when unset/empty or equal to the current key; `Err` when a previous key
/// is given without a current one (the current key would be a random per-process one,
/// which would make the previous key meaningless and hide an operator mistake).
pub fn previous_session_key(
    current_var: &str,
    current_raw: Option<&str>,
    previous_var: &str,
    previous_raw: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let Some(previous) = previous_raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(current) = current_raw.filter(|s| !s.is_empty()) else {
        return Err(format!("{previous_var} is set but {current_var} is unset -- refusing to start (a previous key needs a configured current one)"));
    };
    if crate::ct::eq(previous.as_bytes(), current.as_bytes()) {
        return Ok(None);
    }
    Ok(Some(previous.as_bytes().to_vec()))
}

/// Run `verify` under the current key and, when one is configured, the previous key.
/// BOTH are always evaluated (no short-circuit on the first match), so the time taken
/// does not reveal which of the two keys a presented credential matched. The result of
/// the current key wins if both somehow pass. The previous key is only ever passed to
/// `verify`, never used for signing.
pub fn verify_with_either<K: ?Sized, T>(current: &K, previous: Option<&K>, verify: impl Fn(&K) -> Option<T>) -> Option<T> {
    let by_current = verify(current);
    let by_previous = previous.and_then(&verify);
    by_current.or(by_previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CUR_VAR: &str = "CT_EDGE_ADMIN_TOKEN";
    const PREV_VAR: &str = "CT_EDGE_ADMIN_TOKEN_PREVIOUS";

    fn hex64(b: u8) -> String {
        crate::hex::encode(&[b; 32])
    }

    #[test]
    fn admin_previous_unset_or_empty_is_no_previous() {
        let cur = hex64(1);
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, None), Ok(None));
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some("")), Ok(None));
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some("  \n")), Ok(None));
        // Even with no current token at all: nothing to honour, behaviour as today.
        assert_eq!(previous_admin_token(CUR_VAR, None, PREV_VAR, None), Ok(None));
        assert_eq!(previous_admin_token(CUR_VAR, None, PREV_VAR, Some("")), Ok(None));
    }

    #[test]
    fn admin_previous_equal_to_current_is_no_previous() {
        let cur = hex64(7);
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some(&cur)), Ok(None));
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some(&format!(" {} ", cur.to_uppercase()))), Ok(None));
    }

    #[test]
    fn admin_previous_distinct_and_wellformed_is_returned() {
        let (cur, prev) = (hex64(1), hex64(2));
        assert_eq!(previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some(&prev)), Ok(Some([2u8; 32])));
    }

    #[test]
    fn admin_previous_malformed_fails_closed_without_echoing_the_value() {
        let cur = hex64(1);
        for bad in ["not-hex", "c2VjcmV0LWluLWJhc2U2NA==", &"ab".repeat(31), &"ab".repeat(33), &"zz".repeat(32), "é"] {
            let e = previous_admin_token(CUR_VAR, Some(&cur), PREV_VAR, Some(bad)).unwrap_err();
            assert!(e.contains(PREV_VAR), "{e}");
            assert!(!e.contains(bad), "the secret must never be echoed: {e}");
        }
    }

    #[test]
    fn admin_previous_without_a_valid_current_fails_closed() {
        let prev = hex64(2);
        assert!(previous_admin_token(CUR_VAR, None, PREV_VAR, Some(&prev)).is_err());
        assert!(previous_admin_token(CUR_VAR, Some(""), PREV_VAR, Some(&prev)).is_err());
        assert!(previous_admin_token(CUR_VAR, Some("garbage"), PREV_VAR, Some(&prev)).is_err());
    }

    #[test]
    fn session_previous_rules() {
        let c = "SESS_CUR";
        let p = "SESS_PREV";
        assert_eq!(previous_session_key(c, Some("cur"), p, None), Ok(None));
        assert_eq!(previous_session_key(c, Some("cur"), p, Some("")), Ok(None));
        assert_eq!(previous_session_key(c, None, p, Some("")), Ok(None));
        assert_eq!(previous_session_key(c, Some("cur"), p, Some("cur")), Ok(None), "previous == current");
        assert_eq!(previous_session_key(c, Some("cur"), p, Some("old")), Ok(Some(b"old".to_vec())));
        // Used verbatim, like the current key: no trimming.
        assert_eq!(previous_session_key(c, Some("cur"), p, Some(" old ")), Ok(Some(b" old ".to_vec())));
        for cur in [None, Some("")] {
            let e = previous_session_key(c, cur, p, Some("old")).unwrap_err();
            assert!(e.contains(p) && !e.contains("old\""), "{e}");
        }
    }

    #[test]
    fn verify_with_either_accepts_current_or_previous_and_rejects_others() {
        // Credential valid only under key `a`.
        let only_a = |k: &[u8]| (k == b"a".as_slice()).then_some(1u8);
        let only_b = |k: &[u8]| (k == b"b".as_slice()).then_some(2u8);
        assert_eq!(verify_with_either::<[u8], _>(b"a", Some(b"b"), only_a), Some(1));
        assert_eq!(verify_with_either::<[u8], _>(b"a", Some(b"b"), only_b), Some(2), "previous accepted");
        assert_eq!(verify_with_either::<[u8], _>(b"a", None, only_b), None, "no previous configured");
        assert_eq!(verify_with_either::<[u8], _>(b"c", Some(b"d"), only_a), None, "unrelated rejected");
    }

    #[test]
    fn verify_with_either_evaluates_both_keys_even_when_the_current_matches() {
        use std::cell::Cell;
        let calls = Cell::new(0u8);
        let r = verify_with_either::<[u8], _>(b"a", Some(b"b"), |k| {
            calls.set(calls.get() + 1);
            (k == b"a".as_slice()).then_some(())
        });
        assert_eq!(r, Some(()));
        assert_eq!(calls.get(), 2, "no short-circuit: both keys are always evaluated");
    }
}
