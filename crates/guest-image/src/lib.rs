#![forbid(unsafe_code)]
//! Controlled offline ext4 recipe. This does not approve runtime authority or
//! establish hostile-kernel containment. The builder and toolchain are trusted.

#[cfg(target_os = "linux")]
mod recipe;
#[cfg(target_os = "linux")]
pub use recipe::{Inputs, Payload, RuntimeApp, RuntimeLib, Tools, build, check_tree, stage};

use sha2::{Digest, Sha256};

/// Digest identifying exact artifact bytes, without implying provenance approval.
pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
