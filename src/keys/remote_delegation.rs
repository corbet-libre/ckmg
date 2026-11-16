//! Remote device delegation (A8 variant for the A11 CLI ceremony, decision D3): the delegation
//! key `K_d` is generated ON the delegated device (Claude's CLI); only its public key and a
//! one-time HPKE key of that device cross to the wallet. The wallet's full custody signs the
//! delegation into `lineage.delegates` exactly as [`Keys::delegate_device`] does and seals the
//! granted material (the epoch's Store cipher, the lineage and the member-purpose secrets) to
//! that HPKE key. The delegated device opens it with its own request into an ordinary
//! [`DeviceDelegation`].
//!
//! Nothing that crosses is secret on the way out ([`DelegationOffer`]: two public keys and the
//! delegate it replaces), and nothing that comes back opens without the delegated device's
//! request ([`SealedDelegation`]). The wallet never holds `K_d`; the delegated device never
//! holds the root, the identity, history, the checkpoint key, the PRF or anything derived from
//! it, exactly as for a local delegation.

use super::delegation::{Enrolled, checked_purposes, encode_material};
use super::*;

const OFFER_VERSION: u8 = 1;
const SEALED_VERSION: u8 = 1;
/// Leads the sealed plaintext (versioned, so another layout never parses as this one).
const MATERIAL_HEADER: &[u8] = b"ckmg.remote-delegation.v1\0";
/// HPKE associated data prefix; followed by `K_d` and the recipient key.
const SEAL_DOMAIN: &[u8] = b"ckmg.remote-delegation.seal.v1\0";
/// `Action::DelegateDevice` statement domain of a remote delegation: it digests `K_d`, the
/// recipient, the replaced delegate and the purpose allowlist, so the ceremony evidence
/// covers where the material goes.
const STATEMENT_DOMAIN: &[u8] = b"ckmg.remote-device-delegation.v1\0";
/// `Action::DelegateDevice` statement domain of a pure delegate removal: it names the key.
const REMOVAL_DOMAIN: &[u8] = b"ckmg.delegate-removal.v1\0";
/// HPKE base-mode overhead of [`vld0::seal_to`]: header, encapsulated key and tag.
const SEAL_OVERHEAD: usize = 5 + 32 + 16;

/// What the delegated device sends to the wallet: its fresh delegation key, the one-time
/// key the material is sealed to, and the delegation key it held before in the same
/// community (re-delegation), which the new revision drops. Public values only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationOffer {
    /// Format version (1).
    pub version: u8,
    /// The delegation key `K_d`, generated on the delegated device.
    pub device: PublicKey,
    /// The one-time HPKE recipient key of the delegated device.
    pub recipient: PublicKey,
    /// The delegate this delegation replaces in the same community, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<PublicKey>,
}

impl DelegationOffer {
    /// Refuse an unknown version, a key that is not a usable VLD0 key, and an offer whose
    /// keys coincide.
    pub fn check(&self) -> Result<(), Error> {
        if self.version != OFFER_VERSION {
            return Err(Error::Encoding);
        }
        vld0::validate_public_key(&self.device)?;
        vld0::validate_public_key(&self.recipient)?;
        if self.device == self.recipient || self.replaces == Some(self.device) {
            return Err(Error::InvalidKey);
        }
        if let Some(old) = &self.replaces {
            vld0::validate_public_key(old)?;
        }
        Ok(())
    }

    /// The `Action::DelegateDevice` statement of delegating `purposes` to this offer, which
    /// the wallet's single-use admission names together with `K_d` (decided 2026-11-05, Q1).
    pub fn statement(&self, purposes: &[Purpose]) -> Result<[u8; 32], Error> {
        let purposes = checked_purposes(purposes)?;
        digest(
            STATEMENT_DOMAIN,
            &(self.device, self.recipient, self.replaces, &purposes),
        )
    }

    fn associated_data(&self) -> Vec<u8> {
        [SEAL_DOMAIN, self.device.value(), self.recipient.value()].concat()
    }
}

/// The delegation material sealed to the delegated device's one-time key (HPKE base mode,
/// RFC 9180 through [`vld0::seal_to`]). Opaque: only [`DelegationRequest::open`] reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedDelegation {
    /// Format version (1).
    pub version: u8,
    /// The HPKE ciphertext.
    pub sealed: Vec<u8>,
}

/// The delegated device's side of a remote delegation in ONE community: `K_d` and the one-time
/// HPKE key, both from this device's entropy (never derived from a PRF). It signs only the
/// pairing possession of `K_d` (class `DelegateCandidate`) for its own community and opens only
/// material of that community sealed to its own offer, so one `K_d` never serves (and links)
/// two memberships. The community stays local: the offer does not carry it.
///
/// No `Clone`, `Debug` or serde; secrets are wiped on drop.
///
/// ```compile_fail
/// fn clone<T: Clone>() {}
/// clone::<ckmg::DelegationRequest>();
/// ```
///
/// ```compile_fail
/// fn debug<T: std::fmt::Debug>() {}
/// debug::<ckmg::DelegationRequest>();
/// ```
pub struct DelegationRequest {
    device: Secret,
    recipient: Secret,
    community: String,
    replaces: Option<PublicKey>,
}

impl DelegationRequest {
    /// A fresh request for `community`; `replaces` is this device's current delegation key
    /// there when it is delegated again.
    pub fn new(
        entropy: &mut impl Entropy,
        community: &str,
        replaces: Option<PublicKey>,
    ) -> Result<Self, Error> {
        crate::pairing::check_name(community)?;
        let request = Self {
            device: vld0::random_secret(entropy)?,
            recipient: vld0::random_secret(entropy)?,
            community: community.to_owned(),
            replaces,
        };
        request.offer().check()?;
        Ok(request)
    }

    /// The public offer the wallet signs and seals to.
    pub fn offer(&self) -> DelegationOffer {
        DelegationOffer {
            version: OFFER_VERSION,
            device: vld0::public_key(&self.device),
            recipient: vld0::public_key(&self.recipient),
            replaces: self.replaces,
        }
    }

    /// `K_d`'s pairing possession proof (`DeviceFormat::PairingPossession`, class
    /// `DelegateCandidate`): the typed message must name exactly this delegation key and this
    /// request's community. It grants nothing alone; the community requires the host-approved
    /// PENDING row of the same key.
    pub fn sign_possession(
        &self,
        possession: &crate::PairingPossession<'_>,
    ) -> Result<[u8; 64], Error> {
        if possession.community() != self.community
            || possession.device() != vld0::public_key(&self.device).value()
        {
            return Err(Error::Unauthorized);
        }
        crate::format::sign_payload(
            &self.device,
            crate::DeviceFormat::PairingPossession,
            crate::SigningClass::DelegateCandidate,
            Some(possession.community()),
            &possession.payload(),
        )
    }

    /// Open material sealed to this request into the delegation. Refuses a wrong version,
    /// anything not sealed to exactly this offer, a lineage that does not verify or does not
    /// list `K_d` as a delegate, a lineage of another community, `K_d` listed as a full
    /// device, a replaced delegate still listed, and every purpose list `delegate_device`
    /// would refuse.
    pub fn open(&self, sealed: &SealedDelegation) -> Result<DeviceDelegation, Error> {
        if sealed.version != SEALED_VERSION {
            return Err(Error::Encoding);
        }
        if sealed.sealed.len() > MAX_CHECKPOINT_BYTES + SEAL_OVERHEAD {
            return Err(Error::Limit);
        }
        let offer = self.offer();
        let plaintext = vld0::open(&self.recipient, &offer.associated_data(), &sealed.sealed)?;
        let material = plaintext
            .strip_prefix(MATERIAL_HEADER)
            .ok_or(Error::Encoding)?;
        let delegation = DeviceDelegation::from_material(self.device.clone(), material)?;
        let lineage = delegation.lineage();
        if lineage.binding.community() != self.community
            || lineage.devices.contains(&offer.device)
            || offer
                .replaces
                .is_some_and(|old| lineage.delegates.contains(&old))
        {
            return Err(Error::Unauthorized);
        }
        Ok(delegation)
    }
}

impl<S: SecureStore, C: Clock, R: Entropy, A: Authority> Keys<S, C, R, A> {
    /// Delegate to a REMOTE device (D3): enrol the offer's `K_d` in `lineage.delegates` by a
    /// root-signed revision + 1 (dropping the delegate it replaces, which must be a current
    /// delegate; any other key is refused) and seal the granted
    /// custody to the offer's recipient key. The same preconditions as
    /// [`Self::delegate_device`]: PRF-unlocked Authorized custody, no pending output, fresh
    /// `Action::DelegateDevice` authority over a statement that also names the recipient and
    /// the replaced delegate. The material is sealed before anything commits; the receipt is
    /// published and acknowledged as usual. `K_d` itself never exists here.
    pub async fn delegate_remote_device(
        &mut self,
        offer: &DelegationOffer,
        purposes: &[Purpose],
        evidence: &[u8],
    ) -> Result<(Receipt, SealedDelegation), Error> {
        self.writable()?;
        offer.check()?;
        let purposes = checked_purposes(purposes)?;
        self.loaded()?.material.root()?;
        let statement = offer.statement(&purposes)?;
        let Enrolled {
            candidate,
            lineage,
            store,
            purposes,
        } = self
            .delegate_revision(offer.device, offer.replaces, statement, &purposes, evidence)
            .await?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            MATERIAL_HEADER.len() + 70 + purposes.len() * 160,
        ));
        plaintext.extend_from_slice(MATERIAL_HEADER);
        encode_material(&mut plaintext, &store, &lineage, &purposes)?;
        let sealed = vld0::seal_to(
            &mut self.entropy,
            &offer.recipient,
            &offer.associated_data(),
            &plaintext,
        )?;
        let receipt = self.commit_delegate(candidate, &lineage).await?;
        Ok((
            receipt,
            SealedDelegation {
                version: SEALED_VERSION,
                sealed,
            },
        ))
    }
}

/// The `Action::DelegateDevice` statement of removing `delegate` from the lineage (a pure
/// delegate revocation, decided 2026-11-05, Q2).
pub fn delegate_removal_statement(delegate: &PublicKey) -> Result<[u8; 32], Error> {
    digest(REMOVAL_DOMAIN, delegate)
}

impl<S: SecureStore, C: Clock, R: Entropy, A: Authority> Keys<S, C, R, A> {
    /// Remove `delegate` from `lineage.delegates` by a root-signed revision + 1 that changes
    /// nothing else (a pure delegate revocation; the registry row is revoked through the
    /// community's own path). Fresh `Action::DelegateDevice` authority for `delegate` and
    /// [`delegate_removal_statement`]; a device, the root or an unlisted key is refused. The
    /// receipt is published and acknowledged as usual.
    pub async fn remove_delegate(
        &mut self,
        delegate: PublicKey,
        evidence: &[u8],
    ) -> Result<Receipt, Error> {
        self.writable()?;
        self.loaded()?.material.root()?;
        let statement = delegate_removal_statement(&delegate)?;
        self.authorize(
            Action::DelegateDevice,
            Some(delegate),
            Some(statement),
            evidence,
        )
        .await?;
        self.writable()?;
        let mut candidate = self.loaded()?.clone();
        let lineage = &mut candidate.metadata.lineage;
        if lineage.version != 2 || !lineage.delegates.contains(&delegate) {
            return Err(Error::Unauthorized);
        }
        lineage.delegates.retain(|key| *key != delegate);
        lineage.revision = lineage.revision.checked_add(1).ok_or(Error::Limit)?;
        lineage.signature = vld0::sign(candidate.material.root()?, &lineage.signed_bytes()?)?;
        let lineage = candidate.metadata.lineage.clone();
        self.commit_delegate(candidate, &lineage).await
    }
}

#[cfg(test)]
#[path = "../../tests/unit/remote_delegation.rs"]
mod tests;
