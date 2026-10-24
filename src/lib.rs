#![forbid(unsafe_code)]

//! Data types for explicit authority declarations.
//!
//! Constructing these types does not establish workload identity, authorize an
//! operation, or provide evidence of enforcement. Policy evaluation and runtime
//! enforcement are separate work.

pub mod authority;
