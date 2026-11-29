//! Wire contract for the separate Zyrix adapter.
//!
//! This crate describes what crosses the trust boundary. It deliberately has no
//! Discord library, no bot token field, and no moderation verbs. The adapter
//! decides independently whether any local action is allowed; SADA only reports
//! and recommends.

pub mod contract;
pub mod retry;

pub use contract::{
    AcknowledgeNotification, Envelope, ErrorEnvelope, IngestResponse, API_VERSION,
    HEADER_API_VERSION, HEADER_KEY_ID, HEADER_REQUEST_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
pub use retry::{backoff_delay, RetryPolicy};
