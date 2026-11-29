//! HTTP transport for SADA.
//!
//! This crate is deliberately thin: it authenticates, bounds input, translates
//! errors, and delegates all decisions to the application crate. No rule in
//! this crate can bypass the tenant authority established by the store.

pub mod auth;
pub mod error;
pub mod handlers;
pub mod router;
pub mod state;

pub use error::{error_response, ok_response, ApiError, ApiResult};
pub use router::build_router;
pub use state::AppState;
