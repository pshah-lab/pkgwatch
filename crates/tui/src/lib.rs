//! Plane 4: the interactive five-view terminal UI (`pkgw tui`).
//!
//! * [`app`]: the pure state machine (`App::handle_key(KeyEvent) -> Vec<Effect>`) and
//!   [`app::perform`], which runs effects through a [`Host`].
//! * [`view`]: drawing, a pure function of the app state (testable with `TestBackend`).
//! * [`data`]: the [`Dashboard`] the views show and the [`Host`] boundary to the binary.
//! * [`term`]: raw mode / alternate screen, restored on every exit path including panics.
//!
//! Invariants: this crate starts no processes, opens no sockets and never mints a network
//! capability; mutation happens only through [`Host::apply`] / [`Host::rollback`], which the app
//! calls only after a typed fingerprint (apply) or an explicit `y` (rollback). Refreshing a staged
//! proposal ([`Host::refresh_proposal`]) only re-plans from the caches and then opens that same
//! typed-fingerprint confirmation. Every string drawn
//! goes through `pkgw_sanitize` (see [`text`]).

pub mod app;
pub mod data;
pub mod term;
pub mod text;
pub mod view;

pub use app::{App, Effect, ViewId, perform};
pub use data::{AuditEntry, Dashboard, FeedInfo, Host, ProposalInfo, ScanInfo, SnapshotInfo};
pub use term::run;
