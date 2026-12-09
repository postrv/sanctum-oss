//! Shared types, error types, and constants for Sanctum.
//!
//! This crate defines the foundational types used across all Sanctum crates:
//! threat classifications, configuration structures, error types, and
//! well-known filesystem paths.

pub mod audit;
pub mod auth;
pub mod config;
pub mod errors;
pub mod fs_safety;
pub mod ipc;
pub mod ipc_transport;
pub mod paths;
pub mod policy_loader;
pub mod threat;

mod windows_security;
