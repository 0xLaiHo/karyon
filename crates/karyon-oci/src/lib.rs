#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod cache;
pub mod puller;
pub mod unpack;

pub use cache::{CasImageStore, ImageStore, LayerPin, PreparedImage};
pub use puller::{
    CountingFakeRegistry, FetchedImage, FetchedLayer, HttpRegistryFetcher, OciPullLimits,
    RegistryAccessPolicy, RegistryFetcher, is_forbidden_registry_ip, parse_bearer_challenge,
    sha256_digest, verify_digest, write_sample_docker_archive,
};
pub use unpack::{
    UnpackLimits, UnpackStats, WhiteoutMode, build_tar_with_entries, build_tar_with_entry,
    unpack_oci_tar_layer, unpack_oci_tar_layer_with_limits,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum OciError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe path in OCI layer: {0}")]
    UnsafePath(String),
    #[error("invalid OCI/Docker archive: {0}")]
    InvalidArchive(String),
    #[error("digest mismatch: expected {expected}, actual {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("registry error: {0}")]
    Registry(String),
    #[error("registry access policy violation: {0}")]
    PolicyViolation(String),
    #[error("schema error: {0}")]
    Schema(#[from] karyon_schema::SchemaError),
}
