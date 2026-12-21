//! #936: one-shot deprecation notices for the *token-in-URL* request forms.
//!
//! A routing token is a bearer credential; carrying it in a URL path or query means it
//! lands in every proxy/LB/access log on the way (#666). The admin hops therefore gained
//! header forms (`x-ct-routing-token`) and keep the URL forms only so that a sender of an
//! older release keeps working during a mixed edge/control-plane rollout. A receiver that
//! still serves the URL form says so -- **once per (route, caller)**, never with the token:
//! the `route` is always the router's *pattern* (`/admin/tunnel-status/:token`), the caller
//! is the peer IP, and the set is bounded so a spoofing client cannot grow it.

use std::collections::HashSet;
use std::sync::Mutex;

/// Upper bound on remembered (route, caller) pairs. Past it every further caller is
/// folded into one `"other"` bucket per route, so the notice stays once-per-route-at-least
/// without unbounded memory.
const MAX_REMEMBERED: usize = 512;

/// Emits a deprecation notice the first time a (route, caller) pair is seen.
pub struct LegacyTokenWarn {
    component: &'static str,
    seen: Mutex<HashSet<(String, String)>>,
    sink: Box<dyn Fn(&str) + Send + Sync>,
}

impl LegacyTokenWarn {
    /// Notices go to stderr, prefixed with `component` (e.g. `ct-edge`).
    pub fn stderr(component: &'static str) -> Self {
        Self::with_sink(component, |line| eprintln!("{line}"))
    }

    /// Notices go to `sink` (tests capture them).
    pub fn with_sink(component: &'static str, sink: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self { component, seen: Mutex::new(HashSet::new()), sink: Box::new(sink) }
    }

    /// The notice line for `route` (a router pattern, never a concrete path) and `caller`.
    /// Contains neither a token nor a URL value.
    pub fn line(component: &str, route: &str, caller: &str) -> String {
        format!(
            "{component}: DEPRECATED token-in-URL request form {route} from {caller}; \
             send the routing token in the x-ct-routing-token header instead (#936) -- \
             the URL form is removed in a later release"
        )
    }

    /// Record one use of the legacy form; emits the notice iff this (route, caller) is new.
    /// Returns whether a notice was emitted.
    pub fn note(&self, route: &str, caller: &str) -> bool {
        let fresh = {
            let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
            let caller = if seen.len() >= MAX_REMEMBERED && !seen.contains(&(route.to_string(), caller.to_string())) {
                "other"
            } else {
                caller
            };
            seen.insert((route.to_string(), caller.to_string()))
        };
        if fresh {
            (self.sink)(&Self::line(self.component, route, caller));
        }
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn capture() -> (LegacyTokenWarn, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l2 = lines.clone();
        (LegacyTokenWarn::with_sink("ct-test", move |s| l2.lock().unwrap().push(s.to_string())), lines)
    }

    #[test]
    fn warns_once_per_route_and_caller() {
        let (w, lines) = capture();
        assert!(w.note("/admin/revoke/:token", "10.0.0.1"));
        assert!(!w.note("/admin/revoke/:token", "10.0.0.1"), "same pair: silent");
        assert!(w.note("/admin/revoke/:token", "10.0.0.2"), "other caller: warned");
        assert!(w.note("/admin/tunnel-status/:token", "10.0.0.1"), "other route: warned");
        assert_eq!(lines.lock().unwrap().len(), 3);
    }

    #[test]
    fn the_notice_names_the_pattern_and_the_header_never_a_token() {
        let (w, lines) = capture();
        w.note("/admin/revoke/:token", "10.0.0.1");
        let l = lines.lock().unwrap()[0].clone();
        assert!(l.contains("/admin/revoke/:token") && l.contains("x-ct-routing-token") && l.contains("#936"), "{l}");
    }

    #[test]
    fn the_remembered_set_is_bounded() {
        let (w, lines) = capture();
        for i in 0..(MAX_REMEMBERED + 200) {
            w.note("/r/:token", &format!("c{i}"));
        }
        // Everything past the cap shares one "other" bucket: one extra line, not 200.
        assert_eq!(lines.lock().unwrap().len(), MAX_REMEMBERED + 1);
    }
}
