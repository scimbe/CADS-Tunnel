//! `CT_CLIENT_E2E`: which end-to-end suite this client opens a tunnel with.
//!
//! The value uses the vocabulary of the mesh profile (`ct_common::ctwrap::mesh::MeshE2eMode`),
//! so one setting can be rolled out to agents and clients alike. A client only ever
//! initiates, so the four values come down to two openings:
//!
//! | value | opening |
//! |---|---|
//! | `classic`; unset without an Origin descriptor | `Noise_IK`, byte-identical to a client without this setting |
//! | `pq-accept`, until its deadline | `Noise_IK` |
//! | `pq-required`, `pq-prefer`; unset with `CT_CLIENT_PQ_ORIGIN`; `pq-accept` from its deadline on | `ct-e2e/1` (X25519 and ML-KEM-768); no fallback |
//!
//! `ct-e2e/1` is the default as soon as the Origin's descriptor is configured
//! (`CT_CLIENT_PQ_ORIGIN`): a client that was given the keys for the hybrid suite uses it
//! unless told otherwise by name. `pq-accept` and `pq-prefer` are the two steps of a rollout
//! and nothing to stay on: they need `CT_CLIENT_E2E_UNTIL=YYYY-MM-DD` (at most 90 days ahead),
//! the client prints a warning while one is in force, and from that day on it opens
//! `ct-e2e/1` only.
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

/// The longest a transition may be configured ahead: 90 days
/// (`ct_common::ctwrap::mesh::MAX_TRANSITION_SECS`).
pub const MAX_TRANSITION_SECS: u64 = 90 * 86_400;

/// Resolve the opening from `CT_CLIENT_E2E` (`mode`), `CT_CLIENT_E2E_UNTIL` (`until`) and
/// whether the Origin's descriptor is configured (`origin_pinned`), at the unix time `now`.
/// The second value is the warning to print while a transition is in force.
pub fn resolve_client_e2e(
    mode: Option<&str>,
    until: Option<&str>,
    origin_pinned: bool,
    now: u64,
) -> Result<(ClientE2e, Option<String>), String> {
    // Unknown values are refused first, whatever else is set.
    let configured = parse_client_e2e_value(mode)?;
    let transition = matches!(mode, Some("pq-accept") | Some("pq-prefer"));
    let deadline = match (transition, until) {
        (false, None) => None,
        (false, Some(_)) => {
            return Err(format!(
                "CT_CLIENT_E2E_UNTIL is set, but CT_CLIENT_E2E is {}: only the transitions pq-accept and pq-prefer have an end",
                mode.unwrap_or("unset")
            ))
        }
        (true, None) => {
            return Err(format!(
                "CT_CLIENT_E2E={} is a transition; say when it ends: CT_CLIENT_E2E_UNTIL=YYYY-MM-DD (at most {} days \
                 ahead). From that day on this client opens ct-e2e/1 only",
                mode.unwrap_or_default(),
                MAX_TRANSITION_SECS / 86_400
            ))
        }
        (true, Some(raw)) => {
            let at = ct_common::day::parse_deadline(raw)
                .ok_or_else(|| format!("CT_CLIENT_E2E_UNTIL={raw:?}: expected YYYY-MM-DD or unix seconds"))?;
            if at > now.saturating_add(MAX_TRANSITION_SECS) {
                return Err(format!(
                    "CT_CLIENT_E2E_UNTIL={raw}: a transition ends at most {} days from now",
                    MAX_TRANSITION_SECS / 86_400
                ));
            }
            Some(at)
        }
    };
    Ok(match (mode, deadline) {
        // The default: the hybrid suite as soon as the Origin's keys for it are configured.
        (None, _) if origin_pinned => (ClientE2e::CtE2e1, None),
        (Some("pq-accept"), Some(at)) if now >= at => (ClientE2e::CtE2e1, None),
        (Some(value), Some(at)) if now < at => (
            configured,
            Some(format!(
                "WARNING: CT_CLIENT_E2E={value} is a TRANSITION until {} ({} days left){}; ct-e2e/1 only from then on",
                ct_common::day::format_day(at),
                (at - now).div_ceil(86_400),
                if configured == ClientE2e::Classic { ": this client still opens the classic suite" } else { "" },
            )),
        ),
        _ => (configured, None),
    })
}

/// Read `CT_CLIENT_E2E` and `CT_CLIENT_E2E_UNTIL` ([`resolve_client_e2e`]) and print the
/// transition warning. With the cargo feature `ct-wrap` off, a configuration that asks for
/// `ct-e2e/1` is an error rather than a silent classic tunnel.
pub fn parse_client_e2e() -> Result<ClientE2e, String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (e2e, warning) = resolve_client_e2e(
        std::env::var("CT_CLIENT_E2E").ok().as_deref(),
        std::env::var("CT_CLIENT_E2E_UNTIL").ok().as_deref(),
        std::env::var_os("CT_CLIENT_PQ_ORIGIN").is_some(),
        now,
    )?;
    if let Some(warning) = warning {
        eprintln!("ct-client: {warning}");
    }
    if e2e == ClientE2e::CtE2e1 && !cfg!(feature = "ct-wrap") {
        return Err("CT_CLIENT_E2E asks for ct-e2e/1, but this ct-client was built without the cargo feature \
                    \"ct-wrap\"; it will not open a classic tunnel instead"
            .to_string());
    }
    Ok(e2e)
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    const NOW: u64 = 1_800_000_000; // 2027-01-15
    const END: &str = "2027-02-01";
    const END_UNIX: u64 = 1_801_440_000;

    #[test]
    fn the_hybrid_suite_is_the_default_once_the_origin_descriptor_is_configured() {
        assert_eq!(resolve_client_e2e(None, None, false, NOW), Ok((ClientE2e::Classic, None)), "no ct-wrap configuration: as ever");
        assert_eq!(resolve_client_e2e(None, None, true, NOW), Ok((ClientE2e::CtE2e1, None)));
        assert_eq!(resolve_client_e2e(Some("classic"), None, true, NOW), Ok((ClientE2e::Classic, None)), "classic by name only");
        assert_eq!(resolve_client_e2e(Some("pq-required"), None, false, NOW), Ok((ClientE2e::CtE2e1, None)));
    }

    #[test]
    fn a_transition_needs_its_end_and_opens_ct_e2e_1_only_from_that_day_on() {
        for mode in ["pq-accept", "pq-prefer"] {
            let err = resolve_client_e2e(Some(mode), None, true, NOW).unwrap_err();
            assert!(err.contains("CT_CLIENT_E2E_UNTIL=YYYY-MM-DD"), "{err}");
            assert!(resolve_client_e2e(Some(mode), Some("2027-04-16"), true, NOW).unwrap_err().contains("at most 90 days"));
            assert!(resolve_client_e2e(Some(mode), Some("tomorrow"), true, NOW).unwrap_err().contains("expected YYYY-MM-DD"));
        }
        // pq-accept: classic until the day, with a warning; the hybrid suite from then on.
        let (opening, warning) = resolve_client_e2e(Some("pq-accept"), Some(END), true, NOW).unwrap();
        assert_eq!(opening, ClientE2e::Classic);
        let warning = warning.unwrap();
        assert!(warning.contains("TRANSITION until 2027-02-01 (17 days left)") && warning.contains("still opens the classic suite"), "{warning}");
        assert_eq!(resolve_client_e2e(Some("pq-accept"), Some(END), true, END_UNIX - 1).unwrap().0, ClientE2e::Classic);
        assert_eq!(resolve_client_e2e(Some("pq-accept"), Some(END), true, END_UNIX), Ok((ClientE2e::CtE2e1, None)));
        assert_eq!(resolve_client_e2e(Some("pq-accept"), Some(END), false, END_UNIX + 86_400), Ok((ClientE2e::CtE2e1, None)), "also without a descriptor: it then fails closed at the descriptor");
        // pq-prefer opens the hybrid suite either way; the warning ends with the transition.
        let (opening, warning) = resolve_client_e2e(Some("pq-prefer"), Some(END), true, NOW).unwrap();
        assert_eq!(opening, ClientE2e::CtE2e1);
        assert!(warning.unwrap().contains("TRANSITION"));
        assert_eq!(resolve_client_e2e(Some("pq-prefer"), Some(END), true, END_UNIX), Ok((ClientE2e::CtE2e1, None)));
        // The two fixed modes have no end, and a typo is a typo with or without one.
        for mode in [Some("classic"), Some("pq-required"), None] {
            assert!(resolve_client_e2e(mode, Some(END), true, NOW).unwrap_err().contains("only the transitions"));
        }
        assert!(resolve_client_e2e(Some("pq"), Some(END), true, NOW).unwrap_err().contains("unrecognized"));
    }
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
