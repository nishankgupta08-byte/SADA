//! Deterministic fixtures and an in-memory [`Store`] for application and HTTP
//! tests.
//!
//! The memory store follows the same contract as PostgreSQL: tenant-scoped
//! reads, idempotency conflicts, append-only audit chains, and one-shot
//! notification acknowledgement. It is not a production backend.

pub mod clock;
pub mod fixtures;
pub mod memory;

pub use clock::FixedClock;
pub use fixtures::{identity, ingest_envelope, policy, signed_headers};
pub use memory::{MemorySnapshot, MemoryStore};
