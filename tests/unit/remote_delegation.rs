//! Remote device delegation (A11, D3) with real Keys, real crypto and a synthetic test
//! authority. The authority below is a test adapter only; it is not production membership.
use super::*;
use futures::executor::block_on;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
};

const COMMUNITY: &str = "remote";
const CEREMONY: &[u8] = b"test ceremony";

#[derive(Clone, Default)]
struct Memory(Rc<RefCell<HashMap<Locator, Vec<u8>>>>);
impl SecureStore for Memory {
    async fn load(&mut self, location: &Locator) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.0.borrow().get(location).cloned())
    }
    async fn compare_exchange(
        &mut self,
        location: &Locator,
        expected: Option<[u8; 32]>,
        next: &[u8],
    ) -> Result<Commit, Error> {
        let mut data = self.0.borrow_mut();
        if data
            .get(location)
            .map(|value| *blake3::hash(value).as_bytes())
            != expected
        {
            return Ok(Commit::Conflict);
        }
        data.insert(*location, next.to_vec());
        Ok(Commit::Committed)
    }
}

#[derive(Clone)]
struct Time(Rc<Cell<u64>>);
impl Clock for Time {
    fn now(&mut self) -> Result<u64, Error> {
        Ok(self.0.get())
    }
}

/// Published current lineage, as the member's other devices would read it.
#[derive(Clone, Default)]
struct Current(Rc<RefCell<Option<Lineage>>>);
impl Current {
    fn publish(&self, receipt: &Receipt) {
        let lineage = match &receipt.change {
            Change::Created(lineage) | Change::DeviceDelegated(lineage) => lineage.clone(),
            _ => return,
        };
        lineage.verify().unwrap();
        *self.0.borrow_mut() = Some(lineage);
    }
}

/// Current-lineage authority: a listed device, and the ceremony evidence plus target and
/// statement for a delegation; a delegate is current for `Use` only.
struct Allow(Current);
impl Authority for Allow {
    async fn check(&mut self, request: Authorization<'_>) -> Result<(), Error> {
        let current = self.0.0.borrow();
        let Some(lineage) = current.as_ref() else {
            return if request.action == Action::Create {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            };
        };
        if request.binding != &lineage.binding
            || request.root != Some(lineage.root)
            || request.epoch != lineage.epoch
        {
            return Err(Error::Unauthorized);
        }
        let delegate = request.action == Action::Use && lineage.delegates.contains(&request.device);
        if !lineage.devices.contains(&request.device) && !delegate {
            return Err(Error::Revoked);
        }
        if request.action == Action::DelegateDevice
            && (request.evidence != CEREMONY
                || request.target.is_none()
                || request.statement.is_none())
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

type Machine = Keys<Memory, Time, crate::SystemEntropy, Allow>;

/// The wallet's full custody of one community (the existing device that confirms once).
struct Wallet {
    keys: Machine,
    time: Time,
    current: Current,
    prf: PrfOutput,
}

impl Wallet {
    async fn new() -> Self {
        Self::in_community(COMMUNITY).await
    }

    async fn in_community(community: &str) -> Self {
        let prf = PrfOutput::from_bytes(&[43; 32]).unwrap();
        let time = Time(Rc::new(Cell::new(1000)));
        let current = Current::default();
        let mut keys = Keys::new(
            Memory::default(),
            time.clone(),
            crate::SystemEntropy,
            Allow(current.clone()),
        );
        let receipt = keys
            .create_scope(
                &prf,
                Binding::new(community, "member").unwrap(),
                DeviceInfo::new("wallet", b"credential").unwrap(),
                b"registration",
            )
            .await
            .unwrap();
        current.publish(&receipt);
        keys.acknowledge(receipt.operation).await.unwrap();
        Self {
            keys,
            time,
            current,
            prf,
        }
    }

    async fn delegate(
        &mut self,
        offer: &DelegationOffer,
        purposes: &[Purpose],
    ) -> (Receipt, SealedDelegation) {
        let (receipt, sealed) = self
            .keys
            .delegate_remote_device(offer, purposes, CEREMONY)
            .await
            .unwrap();
        self.current.publish(&receipt);
        self.keys.acknowledge(receipt.operation).await.unwrap();
        (receipt, sealed)
    }

    /// Another Keys over the same published lineage: the CLI's own custody host.
    fn machine(&self) -> Machine {
        Keys::new(
            Memory::default(),
            self.time.clone(),
            crate::SystemEntropy,
            Allow(self.current.clone()),
        )
    }
}

fn member(label: &str) -> Purpose {
    Purpose::new(Scope::Member, label, 1).unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn cli(replaces: Option<PublicKey>) -> DelegationRequest {
    DelegationRequest::new(&mut crate::SystemEntropy, COMMUNITY, replaces).unwrap()
}

macro_rules! shared {
    ($name:ident, $body:block) => {
        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn $name() {
            block_on(async $body);
        }
    };
}

shared!(
    a_remote_delegation_enrols_the_cli_key_and_opens_only_with_its_own_request,
    {
        let mut w = Wallet::new().await;
        let before = w.keys.lineage().await.unwrap();
        let request = cli(None);
        let offer = request.offer();
        // Only public keys cross: K_d and the one-time recipient key, both fresh.
        assert_ne!(offer.device, offer.recipient);
        assert_eq!(offer.device, vld0::public_key(&request.device));
        let board = member("board");
        let (receipt, sealed) = w.delegate(&offer, &[board.clone(), member("chat")]).await;
        let Change::DeviceDelegated(lineage) = &receipt.change else {
            panic!("a delegation revision");
        };
        lineage.verify().unwrap();
        assert_eq!(lineage.revision, before.revision + 1);
        assert!(lineage.delegates == vec![offer.device]);
        assert!(lineage.devices == before.devices && !lineage.devices.contains(&offer.device));
        assert_eq!((lineage.root, lineage.epoch), (before.root, before.epoch));

        // The CLI opens it into an ordinary delegation of ITS key.
        let delegation = request.open(&sealed).unwrap();
        assert_eq!(delegation.device_public_key(), offer.device);
        assert!(delegation.lineage() == lineage);
        assert_eq!(
            delegation.purposes().cloned().collect::<Vec<_>>(),
            vec![board.clone(), member("chat")]
        );
        // Delegated custody on the CLI matches the wallet's full custody, with 0 ceremonies.
        let full = w.keys.key(board.clone()).await.unwrap();
        let mut delegated = w.machine();
        delegated.unlock_delegated(&delegation).unwrap();
        assert_eq!(delegated.state(), State::Delegated);
        let handle = delegated.key(board).await.unwrap();
        assert_eq!(handle.certificate().key, full.certificate().key);
        assert_eq!(handle.certificate().device, offer.device);
        // The session signature is K_d's (DeviceSession tag, class Delegate).
        let signature = delegation.sign_device_session(b"session").unwrap();
        let message = [crate::DeviceFormat::DeviceSession.tag(), b"session"].concat();
        vld0::verify_ed25519(offer.device.value(), &message, &signature).unwrap();

        // Sealed to the CLI's one-time key only: another request, a tampered or a
        // re-versioned seal opens nothing.
        assert_eq!(cli(None).open(&sealed).err(), Some(Error::Open));
        let mut tampered = sealed.clone();
        let last = tampered.sealed.len() - 1;
        tampered.sealed[last] ^= 1;
        assert_eq!(request.open(&tampered).err(), Some(Error::Open));
        let mut other = sealed.clone();
        other.version = 2;
        assert_eq!(request.open(&other).err(), Some(Error::Encoding));
        // The same material bound to another K_d (the associated data names both keys) opens
        // nothing either: a request with the same recipient but another delegation key.
        let swapped = DelegationRequest {
            device: vld0::random_secret(&mut crate::SystemEntropy).unwrap(),
            recipient: request.recipient.clone(),
            community: COMMUNITY.into(),
            replaces: None,
        };
        assert_eq!(swapped.open(&sealed).err(), Some(Error::Open));
    }
);

shared!(
    the_cli_never_receives_the_prf_the_root_or_anything_derived_from_them,
    {
        let mut w = Wallet::new().await;
        let request = cli(None);
        let offer = request.offer();
        let board = member("board");
        let (_, sealed) = w.delegate(&offer, &[board.clone(), member("chat")]).await;
        let material = w.keys.open.as_ref().unwrap().material.clone();
        let mut forbidden: Vec<(&str, Vec<u8>)> = vec![
            ("prf", [43u8; 32].to_vec()),
            (
                "ring key",
                passkey::ring_key(&w.prf, COMMUNITY).unwrap().to_vec(),
            ),
            (
                "vault location",
                passkey::vault_location(&w.prf, COMMUNITY)
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            ),
            (
                "prf device seed",
                passkey::device_seed(&w.prf, COMMUNITY).unwrap().to_vec(),
            ),
            (
                "prf store cipher",
                passkey::store_cipher(&w.prf, COMMUNITY)
                    .unwrap()
                    .secret()
                    .to_vec(),
            ),
            ("root", material.root.as_ref().unwrap().to_vec()),
            ("identity", material.identity.as_ref().unwrap().to_vec()),
            ("device", material.device.to_vec()),
        ];
        let (record_owner, record_read) = passkey::record_material(&w.prf, COMMUNITY).unwrap();
        forbidden.push(("record owner", record_owner.to_vec()));
        forbidden.push(("record read", record_read.to_vec()));
        for (_, root) in &material.history {
            forbidden.push(("history root", root.to_vec()));
        }
        // Everything the CLI receives: the sealed message on the wire and what it opens.
        let wire = serde_json::to_vec(&sealed).unwrap();
        let plaintext =
            vld0::open(&request.recipient, &offer.associated_data(), &sealed.sealed).unwrap();
        let resume = request.open(&sealed).unwrap().to_sealed_bytes().unwrap();
        for (name, value) in &forbidden {
            assert_eq!(value.len(), 32, "{name}");
            for (what, bytes) in [
                ("wire", &wire[..]),
                ("plaintext", &plaintext[..]),
                ("resume", &resume[..]),
            ] {
                assert!(!contains(bytes, value), "{name} reached the CLI ({what})");
            }
        }
        // The wallet never held K_d: its secret is not in what the wallet sealed.
        assert!(!contains(&plaintext, request.device.as_slice()));
        // Positive controls: the delegated purpose secret IS in the opened material, and
        // the offer the wallet received holds only the two public keys.
        let secret = purpose_secret(w.keys.loaded().unwrap(), &board, false).unwrap();
        assert!(contains(&plaintext, secret.as_slice()));
        assert!(!contains(&wire, secret.as_slice()));
        let offered = serde_json::to_vec(&offer).unwrap();
        for secret in [&request.device, &request.recipient] {
            assert!(!contains(&offered, secret.as_slice()));
        }
    }
);

shared!(a_bad_offer_or_missing_evidence_changes_nothing, {
    let mut w = Wallet::new().await;
    let before = w.keys.lineage().await.unwrap();
    let request = cli(None);
    let good = request.offer();
    let wallet_device = before.devices[0];
    let mut versioned = good.clone();
    versioned.version = 2;
    let mut same = good.clone();
    same.recipient = good.device;
    let mut self_replacing = good.clone();
    self_replacing.replaces = Some(good.device);
    let mut weak = good.clone();
    weak.device = PublicKey::new(VLD0, [0; 32]);
    let mut device_replacing = good.clone();
    device_replacing.replaces = Some(wallet_device);
    let mut full_device = good.clone();
    full_device.device = wallet_device;
    for (offer, error) in [
        (versioned, Error::Encoding),
        (same, Error::InvalidKey),
        (self_replacing, Error::InvalidKey),
        (weak, Error::InvalidKey),
        // A re-delegation never removes a full device.
        (device_replacing, Error::Unauthorized),
        // The wallet's own device is never enrolled as a delegate.
        (full_device, Error::Unauthorized),
    ] {
        assert_eq!(
            w.keys
                .delegate_remote_device(&offer, &[member("board")], CEREMONY)
                .await
                .err(),
            Some(error),
            "{offer:?}"
        );
    }
    // A device purpose is never delegated; without the ceremony evidence nothing is
    // enrolled (the refused authority locks custody, so it goes last).
    assert_eq!(
        w.keys
            .delegate_remote_device(
                &good,
                &[Purpose::new(Scope::Device, "board", 1).unwrap()],
                CEREMONY
            )
            .await
            .err(),
        Some(Error::InvalidPurpose)
    );
    // No ceremony evidence, no delegation; a reserved or device purpose is refused.
    assert_eq!(
        w.keys
            .delegate_remote_device(&good, &[member("board")], b"no ceremony")
            .await
            .err(),
        Some(Error::Unauthorized)
    );
    w.keys.unlock(&w.prf, COMMUNITY).await.unwrap();
    assert!(w.keys.lineage().await.unwrap() == before);
    assert!(w.current.0.borrow().as_ref() == Some(&before));
    // The same K_d is never enrolled twice.
    w.delegate(&good, &[member("board")]).await;
    assert_eq!(
        w.keys
            .delegate_remote_device(&good, &[member("board")], CEREMONY)
            .await
            .err(),
        Some(Error::Unauthorized)
    );
});

shared!(
    re_delegation_drops_the_replaced_delegate_in_the_same_revision,
    {
        let mut w = Wallet::new().await;
        let first = cli(None);
        let (_, first_sealed) = w.delegate(&first.offer(), &[member("board")]).await;
        let old_delegation = first.open(&first_sealed).unwrap();
        let old = old_delegation.device_public_key();
        let second = cli(Some(old));
        let offer = second.offer();
        assert_eq!(offer.replaces, Some(old));
        let (receipt, sealed) = w.delegate(&offer, &[member("board")]).await;
        let Change::DeviceDelegated(lineage) = &receipt.change else {
            panic!("a delegation revision");
        };
        assert!(lineage.delegates == vec![offer.device]);
        let delegation = second.open(&sealed).unwrap();
        assert!(!delegation.lineage().delegates.contains(&old));
        // The replaced delegation no longer opens custody under the current lineage.
        let mut stale = w.machine();
        stale.unlock_delegated(&old_delegation).unwrap();
        assert_eq!(stale.key(member("board")).await.err(), Some(Error::Revoked));
        let mut current = w.machine();
        current.unlock_delegated(&delegation).unwrap();
        assert!(current.key(member("board")).await.is_ok());

        // A changed offer (the replaced key stripped on the way) is caught by the CLI: the
        // lineage it opens still lists the delegate it asked to replace.
        let third = cli(Some(offer.device));
        let mut stripped = third.offer();
        stripped.replaces = None;
        let (_, sealed) = w.delegate(&stripped, &[member("board")]).await;
        assert_eq!(third.open(&sealed).err(), Some(Error::Unauthorized));
    }
);

shared!(
    the_candidate_signs_only_the_pairing_possession_of_its_own_key,
    {
        let request = cli(None);
        let device = *request.offer().device.value();
        let possession =
            crate::PairingPossession::new(COMMUNITY, crate::PairingStep::Add, "challenge", &device)
                .unwrap();
        let signature = request.sign_possession(&possession).unwrap();
        vld0::verify_ed25519(&device, &possession.message(), &signature).unwrap();
        assert!(
            possession
                .message()
                .starts_with(crate::DeviceFormat::PairingPossession.tag())
        );
        // A possession naming any other key is refused.
        let other = *cli(None).offer().device.value();
        let foreign = crate::PairingPossession::new(
            COMMUNITY,
            crate::PairingStep::Activate,
            "challenge",
            &other,
        )
        .unwrap();
        assert_eq!(
            request.sign_possession(&foreign).err(),
            Some(Error::Unauthorized)
        );
    }
);

// Q2 (decided 2026-11-05): a delegation revision changes exactly one delegate over exactly
// the lineage it extends: one added (optionally replacing one), or one removed; never a
// device, the root, the epoch or the identity; never over a stale base.
shared!(
    a_delegation_revision_changes_one_delegate_and_never_a_device_or_the_root,
    {
        let mut w = Wallet::new().await;
        let base = w.keys.lineage().await.unwrap();
        let first = cli(None);
        let (receipt, sealed) = w.delegate(&first.offer(), &[member("board")]).await;
        let Change::DeviceDelegated(added) = receipt.change.clone() else {
            panic!("a delegation revision");
        };
        let k1 = first.offer().device;
        assert_eq!(
            added.delegate_change(&base),
            Ok(crate::DelegateChange::Added {
                key: k1,
                replaced: None
            })
        );
        let second = cli(Some(k1));
        let (receipt, _) = w.delegate(&second.offer(), &[member("board")]).await;
        let Change::DeviceDelegated(replaced) = receipt.change.clone() else {
            panic!("a delegation revision");
        };
        let k2 = second.offer().device;
        assert_eq!(
            replaced.delegate_change(&added),
            Ok(crate::DelegateChange::Added {
                key: k2,
                replaced: Some(k1)
            })
        );
        // Over a stale base (two revisions back) nothing counts.
        assert_eq!(replaced.delegate_change(&base), Err(Error::Unauthorized));
        let receipt = w.keys.remove_delegate(k2, CEREMONY).await.unwrap();
        w.current.publish(&receipt);
        w.keys.acknowledge(receipt.operation).await.unwrap();
        let Change::DeviceDelegated(removed) = receipt.change.clone() else {
            panic!("a delegation revision");
        };
        assert_eq!(
            removed.delegate_change(&replaced),
            Ok(crate::DelegateChange::Removed { key: k2 })
        );
        assert!(removed.delegates.is_empty() && removed.devices == base.devices);
        // Touching a device, the root, the epoch or the identity, adding two delegates or
        // changing nothing is refused.
        let device = cli(None).offer().device;
        let mut devices = added.clone();
        devices.devices.push(device);
        devices.devices.sort();
        let mut root = added.clone();
        root.root = cli(None).offer().device;
        let mut epoch = added.clone();
        epoch.epoch += 1;
        let mut identity = added.clone();
        identity.identity = Some(cli(None).offer().device);
        let mut two = added.clone();
        two.delegates.push(cli(None).offer().device);
        two.delegates.sort();
        let mut nothing = base.clone();
        nothing.revision += 1;
        for changed in [devices, root, epoch, identity, two, nothing] {
            assert_eq!(changed.delegate_change(&base), Err(Error::Unauthorized));
        }
        let _ = sealed;
    }
);

// A pure delegate removal (Q2): only a listed delegate, never a device or an unlisted key,
// and only under the ceremony evidence.
shared!(a_pure_delegate_removal_refuses_devices_and_unlisted_keys, {
    let mut w = Wallet::new().await;
    let device = w.keys.lineage().await.unwrap().devices[0];
    let request = cli(None);
    w.delegate(&request.offer(), &[member("board")]).await;
    assert_eq!(
        w.keys.remove_delegate(device, CEREMONY).await.err(),
        Some(Error::Unauthorized)
    );
    assert_eq!(
        w.keys
            .remove_delegate(cli(None).offer().device, CEREMONY)
            .await
            .err(),
        Some(Error::Unauthorized)
    );
    assert_eq!(
        w.keys
            .remove_delegate(request.offer().device, b"no ceremony")
            .await
            .err(),
        Some(Error::Unauthorized)
    );
});

// The next lineage record of a re-delegation and of a pure removal is prepared like any
// other revision (Q2: the replaced or removed delegate leaves `delegates`).
shared!(
    the_revision_record_of_a_re_delegation_or_a_removal_is_prepared,
    {
        let mut w = Wallet::new().await;
        let first = cli(None);
        w.delegate(&first.offer(), &[member("board")]).await;
        let previous = w.keys.lineage().await.unwrap();
        let second = cli(Some(first.offer().device));
        let (receipt, _) = w
            .keys
            .delegate_remote_device(&second.offer(), &[member("board")], CEREMONY)
            .await
            .unwrap();
        assert!(
            w.keys
                .prepare_lineage_revision_record(&receipt, &previous, b"evidence", &[])
                .await
                .is_ok()
        );
        w.current.publish(&receipt);
        w.keys.acknowledge(receipt.operation).await.unwrap();
        let previous = w.keys.lineage().await.unwrap();
        let receipt = w
            .keys
            .remove_delegate(second.offer().device, CEREMONY)
            .await
            .unwrap();
        assert!(
            w.keys
                .prepare_lineage_revision_record(&receipt, &previous, b"evidence", &[])
                .await
                .is_ok()
        );
    }
);

// Review a11 F6: a re-delegation replaces only a CURRENT delegate of the lineage. A key that
// is neither a device nor a listed delegate (another registry key of the member, or a delegate
// already removed) is refused, and the lineage stays as it was.
shared!(a_re_delegation_replaces_only_a_current_delegate, {
    let mut w = Wallet::new().await;
    let first = cli(None);
    w.delegate(&first.offer(), &[member("board")]).await;
    let before = w.keys.lineage().await.unwrap();
    let unlisted = cli(Some(cli(None).offer().device)).offer();
    assert_eq!(
        w.keys
            .delegate_remote_device(&unlisted, &[member("board")], CEREMONY)
            .await
            .err(),
        Some(Error::Unauthorized)
    );
    assert!(w.keys.lineage().await.unwrap() == before);
    let receipt = w
        .keys
        .remove_delegate(first.offer().device, CEREMONY)
        .await
        .unwrap();
    w.current.publish(&receipt);
    w.keys.acknowledge(receipt.operation).await.unwrap();
    let removed = w.keys.lineage().await.unwrap();
    let again = cli(Some(first.offer().device)).offer();
    assert_eq!(
        w.keys
            .delegate_remote_device(&again, &[member("board")], CEREMONY)
            .await
            .err(),
        Some(Error::Unauthorized)
    );
    assert!(w.keys.lineage().await.unwrap() == removed);
});

// Review a11 N1: one request serves ONE community. It signs no possession for another
// community and opens no delegation of another community, so one `K_d` never serves (and
// links) two memberships.
shared!(a_request_serves_only_its_own_community, {
    let request = cli(None);
    let device = *request.offer().device.value();
    let elsewhere =
        crate::PairingPossession::new("elsewhere", crate::PairingStep::Add, "challenge", &device)
            .unwrap();
    assert_eq!(
        request.sign_possession(&elsewhere).err(),
        Some(Error::Unauthorized)
    );
    let mut other = Wallet::in_community("elsewhere").await;
    let (_, sealed) = other.delegate(&request.offer(), &[member("board")]).await;
    assert_eq!(request.open(&sealed).err(), Some(Error::Unauthorized));
});
