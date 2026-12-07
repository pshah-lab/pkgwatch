//! Plane 2 — local intelligence.
//!
//! * [`net`]: the only way to build an HTTP client is with a [`net::NetCapability`], which the
//!   CLI mints only when not `--offline`. Offline mode therefore cannot open sockets by construction.
//! * [`osv`]: OSV.dev `querybatch` + `vulns/{id}` over HTTP/2, with strict error semantics:
//!   200 `{}` = no match; 400 = this item is malformed; 5xx/transport = UNSCANNED (never clean).
//! * [`feeds`]: CISA KEV and FIRST EPSS ingestion (records EPSS `model_version`).
//! * [`groups`]: transitive alias merging (GHSA + PYSEC + CVE → one group).
//! * [`triage`]: discrete tier rules, first match wins, no arithmetic between signals.
//! * [`registry`]: npm / PyPI metadata (publish times, provenance claims, parent ranges) for
//!   remediation planning (D13); fail closed, public packages only.
//! * [`assess`]: the scan pipeline tying it together, including chained-fix re-checks.

pub mod assess;
pub mod feeds;
pub mod groups;
pub mod net;
pub mod osv;
pub mod registry;
pub mod triage;
