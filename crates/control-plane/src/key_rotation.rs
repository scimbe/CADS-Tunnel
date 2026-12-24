//! Verify-only previous secrets for zero-downtime rotation (#862 item 4).
//!
//! `CT_PORTAL_SESSION_KEY_PREVIOUS` and `CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS` (the compose and
//! k8s files map `CT_EDGE_ADMIN_TOKEN_PREVIOUS` onto the latter, exactly like the current
//! token) are parsed and validated once in `main` (fail closed, see
//! [`ct_common::rotation`]) and then installed here, once. The verification sites -- the
//! three session-key MAC checks and the one admin-token check -- consult them; nothing
//! that signs or sends ever does. A process-wide cell rather than a router parameter keeps
//! the rotation out of the ~100 constructor signatures that carry the current key, so the
//! previous secret cannot be forgotten at one of them.
use std::sync::OnceLock;

static PREVIOUS_SESSION_KEY: OnceLock<Vec<u8>> = OnceLock::new();
static PREVIOUS_ADMIN_TOKEN: OnceLock<[u8; 32]> = OnceLock::new();

/// Install the previous session key (once, at startup). `false` if one was already installed.
pub fn install_previous_session_key(key: Vec<u8>) -> bool {
    PREVIOUS_SESSION_KEY.set(key).is_ok()
}

/// Install the previous admin token (once, at startup). `false` if one was already installed.
pub fn install_previous_admin_token(token: [u8; 32]) -> bool {
    PREVIOUS_ADMIN_TOKEN.set(token).is_ok()
}

pub(crate) fn previous_session_key() -> Option<&'static [u8]> {
    PREVIOUS_SESSION_KEY.get().map(Vec::as_slice)
}

/// The previous admin token by value, for the one caller outside the crate that needs to key a MAC
/// with it (`client_addr`'s verify-only keys).
pub fn previous_admin_token_copy() -> Option<[u8; 32]> {
    PREVIOUS_ADMIN_TOKEN.get().copied()
}

pub(crate) fn previous_admin_token() -> Option<&'static [u8; 32]> {
    PREVIOUS_ADMIN_TOKEN.get()
}

/// Resolve and validate `CT_PORTAL_SESSION_KEY_PREVIOUS` against `CT_PORTAL_SESSION_KEY`.
pub fn session_key_previous_from_env() -> Result<Option<Vec<u8>>, String> {
    let current = ct_common::rotation::read_env_opt("CT_PORTAL_SESSION_KEY")?;
    let previous = ct_common::rotation::read_env_opt("CT_PORTAL_SESSION_KEY_PREVIOUS")?;
    ct_common::rotation::previous_session_key(
        "CT_PORTAL_SESSION_KEY",
        current.as_deref(),
        "CT_PORTAL_SESSION_KEY_PREVIOUS",
        previous.as_deref(),
    )
}

/// Resolve and validate `CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS` against `CT_CP_EDGE_ADMIN_TOKEN`.
pub fn admin_token_previous_from_env() -> Result<Option<[u8; 32]>, String> {
    let current = ct_common::rotation::read_env_opt("CT_CP_EDGE_ADMIN_TOKEN")?;
    let previous = ct_common::rotation::read_env_opt("CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS")?;
    ct_common::rotation::previous_admin_token(
        "CT_CP_EDGE_ADMIN_TOKEN",
        current.as_deref(),
        "CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS",
        previous.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // The one test that touches the process-wide cells; the unit tests of the verify paths
    // use the explicit `*_with` functions and so never depend on this state.
    #[test]
    fn install_is_once_only_and_visible_to_the_verifiers() {
        assert!(previous_session_key().is_none() || previous_session_key().is_some());
        assert!(install_previous_session_key(b"key-installed-by-the-key-rotation-test".to_vec()));
        assert!(!install_previous_session_key(b"second".to_vec()), "a second install is refused");
        assert_eq!(previous_session_key(), Some(b"key-installed-by-the-key-rotation-test".as_slice()));
        assert!(install_previous_admin_token([0xE7; 32]));
        assert!(!install_previous_admin_token([0xE8; 32]));
        assert_eq!(previous_admin_token(), Some(&[0xE7; 32]));
    }
}
