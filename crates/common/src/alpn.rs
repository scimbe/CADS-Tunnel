//! ALPN protocol ids that both sides of the wire must agree on.
//!
//! They live here, not in the edge, so the client that offers an id and the edge front
//! door that routes on it use the *same* constant and cannot drift apart (#941).

/// ALPN id of the tunnel data plane on the unified `:443` front door (#31): a
/// ClientHello carrying it is routed to the edge TLS-TCP relay (`EdgeRelay`). The
/// client's TLS-TCP rung must offer it, otherwise the hello is classified by its SNI
/// as a browser tunnel instead.
pub const CT_EDGE_ALPN: &str = "ct-edge";
