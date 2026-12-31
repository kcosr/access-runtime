//! Canonical URL, authority, and request-target reconciliation.
//!
//! Inputs are treated as untrusted protocol evidence. Successful values have
//! one canonical spelling shared by policy, forwarding, and audit consumers.

mod authority;
mod url;

pub use authority::{
    AuthorityError, CanonicalConnectTarget, CanonicalRequestTarget, ConnectTargetEvidence,
    RequestAuthorityEvidence, RequestMethod, RequestTargetEvidence, reconcile_connect_sni,
    reconcile_connect_target, reconcile_request_target,
};
pub use http_access_types::{
    CanonicalAuthority, CanonicalUrl, HttpScheme, HttpVersion, IngressMode,
};
pub use url::{
    CompiledUrlPattern, NORMALIZATION_CONTRACT_VERSION, UrlError, canonicalize_http_authority,
    canonicalize_http_url, canonicalize_http_url_from_parts, canonicalize_tls_server_name,
};
