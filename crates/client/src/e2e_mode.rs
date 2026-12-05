//! `CT_CLIENT_E2E`: which end-to-end suite this client opens a tunnel with.
//!
//! The value uses the vocabulary of the mesh profile (`ct_common::ctwrap::mesh::MeshE2eMode`),
//! so one setting can be rolled out to agents and clients alike. A client only ever
//! initiates, so the four values come down to two openings:
//!
//! | value | opening |
//! |---|---|
//! | unset, `classic`, `pq-accept` | `Noise_IK`, byte-identical to a client without this setting |
//! | `pq-prefer`, `pq-required` | `ct-e2e/1` (X25519 and ML-KEM-768); no fallback |
//!
//! Any other value -- an empty string, a typo -- is a startup error. It must never be possible
//! to end up on the classic suite by mistyping the hybrid one.
//!
//! This module is compiled with and without the cargo feature `ct-wrap`. A client built
//! without the feature understands the setting and refuses the two values it cannot honour.

/// The opening a client sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientE2e {
    /// `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
    Classic,
    /// `ct-e2e/1`.
    CtE2e1,
}

impl ClientE2e {
    /// Stable label for the startup line.
    pub fn label(self) -> &'static str {
        match self {
            ClientE2e::Classic => "noise-ik",
            ClientE2e::CtE2e1 => "ct-e2e/1",
        }
    }
}

/// Parse a `CT_CLIENT_E2E` value (`None` when the variable is unset).
pub fn parse_client_e2e_value(raw: Option<&str>) -> Result<ClientE2e, String> {
    match raw {
        None | Some("classic") | Some("pq-accept") => Ok(ClientE2e::Classic),
        Some("pq-prefer") | Some("pq-required") => Ok(ClientE2e::CtE2e1),
        Some(other) => Err(format!(
            "unrecognized CT_CLIENT_E2E={other:?} -- expected one of \"classic\", \"pq-accept\", \"pq-prefer\", \
             \"pq-required\", or unset for the classic suite"
        )),
    }
}

/// Read `CT_CLIENT_E2E`. With the cargo feature `ct-wrap` off, a value that asks for
/// `ct-e2e/1` is an error rather than a silent classic tunnel.
pub fn parse_client_e2e() -> Result<ClientE2e, String> {
    let e2e = parse_client_e2e_value(std::env::var("CT_CLIENT_E2E").ok().as_deref())?;
    if e2e == ClientE2e::CtE2e1 && !cfg!(feature = "ct-wrap") {
        return Err("CT_CLIENT_E2E asks for ct-e2e/1, but this ct-client was built without the cargo feature \
                    \"ct-wrap\"; it will not open a classic tunnel instead"
            .to_string());
    }
    Ok(e2e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_values_come_down_to_two_openings() {
        assert_eq!(parse_client_e2e_value(None), Ok(ClientE2e::Classic));
        assert_eq!(parse_client_e2e_value(Some("classic")), Ok(ClientE2e::Classic));
        assert_eq!(parse_client_e2e_value(Some("pq-accept")), Ok(ClientE2e::Classic));
        assert_eq!(parse_client_e2e_value(Some("pq-prefer")), Ok(ClientE2e::CtE2e1));
        assert_eq!(parse_client_e2e_value(Some("pq-required")), Ok(ClientE2e::CtE2e1));
    }

    #[test]
    fn a_typo_is_an_error_and_never_the_classic_suite() {
        for bad in ["", "pq", "PQ-REQUIRED", "pq_required", "required", "pq-required ", "on", "1"] {
            let err = parse_client_e2e_value(Some(bad)).unwrap_err();
            assert!(err.contains(&format!("{bad:?}")), "the error names the bad value: {err}");
        }
    }

    /// The vocabulary is the mesh profile's: every mode parses here, and opens `ct-e2e/1`
    /// exactly when the mode initiates it.
    #[cfg(feature = "ct-wrap")]
    #[test]
    fn the_vocabulary_is_the_mesh_profiles() {
        use ct_common::ctwrap::mesh::MeshE2eMode;
        for mode in MeshE2eMode::ALL {
            let expected = if mode.initiates_pq() { ClientE2e::CtE2e1 } else { ClientE2e::Classic };
            assert_eq!(parse_client_e2e_value(Some(mode.as_str())), Ok(expected), "{mode}");
        }
    }
}
