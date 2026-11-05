//! Community-local key custody for the member vault.
//!
//! [`Keys`] owns a root, independent device key, purpose capabilities, signed lineage,
//! pairing, atomic rotation and passkey-PRF restoration. [`SecureStore`], [`Clock`],
//! [`Entropy`] and [`Authority`] are injected. No networking or filesystem adapter is
//! built in. Root and device secrets have no public getter or plaintext serialization.
//!
//! Owner transcripts retain their exact bytes: [`Keys::sign`] is Veilid VLD0
//! Ed25519ph with context `VLD0_SIGN`; [`Keys::sign_ed25519`] serves plain-Ed25519
//! formats. A [`KeyCertificate`] binds the purpose key to community, pseudonym, device
//! and epoch. Consumers must verify it against authenticated current [`Lineage`].
//!
//! See `docs/CONTRACT.md`, `docs/CONSTRUCTIONS.md` and `docs/SECURITY-REVIEW.md`.
//! Cryptographic custody is not proof of community membership or current eligibility.

mod error;
mod format;
pub use format::{DeviceFormat, SigningClass};
mod pairing;
pub use pairing::{PairingApproval, PairingPossession, PairingStep};
mod intent;
pub use intent::{AdmittedCommand, IntentAdmission, IntentGuard, IntentVerifier, intent_channel};
#[cfg(all(feature = "browser-tor", target_arch = "wasm32"))]
mod browser_tor;
mod keyring;
mod keys;
mod lineage;
#[cfg(all(feature = "browser-tor", target_arch = "wasm32"))]
pub use browser_tor::BrowserTorInitializer;
#[cfg(all(feature = "native-records", not(target_arch = "wasm32")))]
mod native_record;
#[cfg(all(feature = "native-tor", not(target_arch = "wasm32")))]
mod native_tor;
#[cfg(all(feature = "native-records", not(target_arch = "wasm32")))]
pub use cvln::{
    RecordInitializer as NativeRecordInitializer, core::DHTSchema as NativeRecordSchema,
};
#[cfg(all(feature = "native-tor", not(target_arch = "wasm32")))]
pub use native_tor::NativeTorInitializer;
pub mod passkey;
/// Original internal Wallet engine types; upper Wallet uses this exact dependency instance.
#[cfg(feature = "wallet-engine")]
pub use cwlt_engine as wallet_engine;
#[cfg(feature = "passport")]
pub use passkey::HolderSeed;
/// Device-side cause logging for flattened errors (development/test builds only).
pub(crate) mod cause;
mod node_cipher;
mod ports;
mod purpose;
mod record_cipher;
mod signing_ledger;
mod typed;
mod vld0;

/// Exact original Envelope types used by Keys, avoiding path/git type copies.
#[cfg(feature = "profile-envelope")]
pub use cnvl as envelope;
pub use error::Error;

#[cfg(feature = "profile-envelope")]
pub use keys::ProfileSigner;
pub use keys::{
    AccountDeviceAuthorization, AccountDevicePlan, Change, CheckpointBootstrap,
    CheckpointInspection, CheckpointInspector, CheckpointRecordCustody, CompletionIntent,
    DelegationOffer, DelegationRequest, DeviceAttestation, DeviceDelegation, DeviceInfo,
    Ed25519Signer, EnrollmentSeed, EphemeralTransport, InitialCheckpointProvenance,
    InitialLineageReader, KeyHandle, Keys, LineageReadCapability, LineageReadCustody,
    MAX_DELEGATED_PURPOSES, OperationId, PendingCompletion, PendingCreation, ProvisionalLineage,
    Receipt, RestoreRoot, SealedDelegation, State, TransportSession, UnenrolledCreation,
    Vld0Signer, delegate_removal_statement, inspect_checkpoint, wallet_birth_device_payload,
    wallet_birth_passport_payload,
};
pub use lineage::{
    Binding, DelegateChange, KeyCertificate, Lineage, PairingGrant, PairingRequest, RootEnvelope,
    Rotation,
};
pub use node_cipher::Vld0NodeCipher;
pub use ports::{
    Action, Authority, Authorization, Clock, Commit, CompletionAuthorization, DeviceSigning,
    Entropy, GenesisAuthorization, InitialActivationAuthorization, InitialActivationIntent,
    Locator, MAX_CHECKPOINT_BYTES, MAX_DEVICES, MAX_MESSAGE_BYTES, NodePurpose, SecureStore,
    SystemEntropy,
};
pub use purpose::{MAX_LABEL_BYTES, Purpose, Scope};
pub use record_cipher::{Vld0RecordCipher, Vld0RecordReader};
pub use signing_ledger::{SigningLedger, SigningPhase, StoredSignature, forget_wave_statement};
pub use typed::{BEST_KIND, CryptoKind, HashDigest, PublicKey, Signature, VLD0};
pub use vld0::{hash, validate_public_key, verify, verify_ed25519};

/// Secret material is wiped on drop; never serialized outside encrypted checkpoints.
pub(crate) type Secret = zeroize::Zeroizing<[u8; 32]>;

#[cfg(target_arch = "wasm32")]
#[cfg(test)]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

#[cfg(test)]
#[path = "../tests/unit/veilid_reference.rs"]
mod veilid_reference_tests;

#[cfg(test)]
#[path = "../tests/unit/profiling.rs"]
mod profiling;
