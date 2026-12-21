// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Package payload storage and identifier validation.
//!
//! WHY this lives in the core: the blob store is journal/filesystem logic with
//! no architecture or driver dependency, and the Agent Store lifecycle is a
//! platform-parity target. The full RAPP parser/verifier, the registry and the
//! revocation store stay in the architecture trees until their crypto
//! dependencies move; this module deliberately carries only the parts that do
//! not.

pub mod rapp;
pub mod store;

pub use rapp::{is_valid_package_id, RAPP_MAX_PACKAGE_ID_LEN};
pub use store::{
    CandidateArtifact, CandidateArtifactStore, CandidateError, CandidateOwner, PackageBlob,
    PackageBlobStore, PackagePayload, CANDIDATE_ARTIFACT_STORE, PACKAGE_BLOB_STORE,
    MAX_BLOB_SIZE, MAX_RUNTIME_ARTIFACT_SIZE, MAX_TOTAL_STORE_BYTES, MAX_TOTAL_CANDIDATE_BYTES,
};