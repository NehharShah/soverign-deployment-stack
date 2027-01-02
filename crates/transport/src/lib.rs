#![forbid(unsafe_code)]
//! Experimental Linux host endpoint for Firecracker's Unix/vsock mediation.
//!
//! Host-supplied process bindings are trusted inputs. This is not a production
//! identity provider or authorization gateway. Other platforms are unsupported.

#[cfg(target_os = "linux")]
pub mod connector_fixture;
#[cfg(target_os = "linux")]
mod endpoint;
#[cfg(target_os = "linux")]
pub mod frame;
#[cfg(target_os = "linux")]
pub mod gateway;
#[cfg(target_os = "linux")]
mod http_fixture;
#[cfg(target_os = "linux")]
pub mod ingress;
#[cfg(target_os = "linux")]
pub use endpoint::{Binding, Endpoint, Stats};
