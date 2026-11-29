//! SADA PostgreSQL persistence.
//!
//! Runtime queries are used deliberately: builds do not require a live
//! `DATABASE_URL`. Every repository method is tenant-scoped, and ingest writes
//! go through one transaction in [`transactions::commit_ingest`].

pub mod connection;
pub mod repositories;
pub mod transactions;

pub use connection::{connect, migrate, PgStore};

pub const MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
