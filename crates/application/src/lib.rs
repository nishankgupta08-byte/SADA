//! Use cases that coordinate domain rules and persistence.
//!
//! The application crate owns the transactional boundary and contains no HTTP
//! or SQL. It depends on [`sada_domain`] and pure rule crates only.

pub mod error;
pub mod ingest;
pub mod interfaces;
pub mod services;

pub use error::AppError;
pub use ingest::IngestService;
pub use interfaces::{
    Clock, CommitOutcome, IngestCommit, IngestResult, Store, StoreHandle, SystemClock,
};
pub use services::{
    acknowledge_notification, list_audit, list_incidents, list_intelligence, list_notifications,
    register_evidence, revoke_intelligence, store_intelligence, transition_incident, update_policy,
};
