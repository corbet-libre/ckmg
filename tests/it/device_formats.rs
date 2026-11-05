//! X3 H2, M2 and M3: every device-key signature is typed. A signer signs a message only if
//! it is led by one `DeviceFormat` tag that the signer's class allows; reserved purposes
//! stay internal; Profile custody never receives the device scalar.
use crate::support::*;
use ckmg::*;
use futures::executor::block_on;

/// The stamp-salt tag (crate-private in ckmg): no signer may accept it.
const SALT_TAG: &[u8] = b"cmsg.device-join.salt.v1\0";
const PAYLOAD: &[u8] = b"attacker-chosen payload";
/// `SHA-256(Ed25519(device(prf(1), "a"), SALT_TAG || u16(1) || "a" || device))`, recorded
/// from cmsg `derived_salt` over the former raw `SaltDerivation` signer (ckmg d1b9016).
const SALT_VECTOR: &str = "32ca4334474fafa03510cd8fc27cdb6bd8020a94bd74d3f84f7a5a431dfff15b";

struct Permit {
    guard: Guard,
    time: Time,
}
impl Authority for Permit {
    async fn check(&mut self, request: Authorization<'_>) -> Result<(), Error> {
        // Test-only: Profile custody is lent without the fixture's approval evidence.
        if request.action == Action::LendProfileCustody {
            return Ok(());
        }
        self.guard.check(request).await
    }
    fn check_device_signing_current(&mut self, _request: Authorization<'_>) -> Result<u64, Error> {
        Ok(self.time.0.get())
    }
}

/// Every reserved tag a former raw signer could reach: all formats and the salt.
fn tags() -> Vec<&'static [u8]> {
    let mut tags: Vec<&[u8]> = DeviceFormat::ALL
        .iter()
        .map(|format| format.tag())
        .collect();
    tags.push(SALT_TAG);
    tags
}

/// A tag and what a signer answered for `tag || PAYLOAD`.
// rustc 1.100 lint: used only by the profile-envelope test below.
#[cfg_attr(not(feature = "profile-envelope"), allow(dead_code))]
type Attempt = (&'static [u8], Result<[u8; 64], Error>);

fn tagged(tag: &[u8]) -> Vec<u8> {
    [tag, PAYLOAD].concat()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn tags_are_prefix_free_and_well_shaped() {
    let tags = tags();
    for tag in &tags {
        let terminator = tag[tag.len() - 1];
        let name = match tag[0] {
            // `["name",`
            b'[' => tag
                .strip_prefix(b"[\"")
                .and_then(|rest| rest.strip_suffix(b"\","))
                .unwrap(),
            // `n name\0`, a postcard string: one length byte below `[` and the letters.
            n if n < b'[' => {
                assert_eq!(usize::from(n), tag.len() - 1, "{tag:?}");
                assert_eq!(terminator, 0, "{tag:?}");
                &tag[1..tag.len() - 1]
            }
            // `name\0` or `name\n`
            _ => {
                assert!(terminator == 0 || terminator == b'\n', "{tag:?}");
                &tag[..tag.len() - 1]
            }
        };
        assert!(name.first().is_some_and(u8::is_ascii_lowercase), "{tag:?}");
        assert!(
            name.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(b)),
            "{tag:?}"
        );
    }
    for (i, a) in tags.iter().enumerate() {
        for (j, b) in tags.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{a:?} prefixes {b:?}");
            }
        }
    }
    for format in DeviceFormat::ALL {
        assert_eq!(DeviceFormat::of(&tagged(format.tag())), Some(format));
    }
    assert_eq!(DeviceFormat::of(&tagged(SALT_TAG)), None);
    assert_eq!(DeviceFormat::of(PAYLOAD), None);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_admission_signs_only_admitted_formats_led_by_their_tag() {
    block_on(async {
        let store = Memory::default();
        let time = Time::default();
        let guard = Guard::default();
        let mut created = machine(&store, &time, &guard, 31);
        create(&mut created, &guard, &prf(1), &binding("a")).await;
        let device = created.device_public_key().await.unwrap();
        drop(created);
        let mut keys = Keys::new(
            store.clone(),
            time.clone(),
            Random::new(32),
            Permit {
                guard: guard.clone(),
                time: time.clone(),
            },
        );
        keys.unlock(&prf(1), "a").await.unwrap();
        for format in DeviceFormat::ALL {
            for tag in tags() {
                let message = tagged(tag);
                let result = keys
                    .sign_device_ed25519_current(format, &message, 1200)
                    .await;
                if tag == format.tag() && format.allowed(SigningClass::Admitted) {
                    let signature = result.unwrap();
                    verify_ed25519(device.value(), &message, &signature).unwrap();
                } else {
                    assert_eq!(
                        result,
                        Err(Error::Unauthorized),
                        "{format:?} signed {tag:?}"
                    );
                }
            }
            // A bare payload (no tag) is never signed.
            assert!(
                keys.sign_device_ed25519_current(format, PAYLOAD, 1200)
                    .await
                    .is_err()
            );
        }
        // The typed formats are never exact-admitted: join, pairing possession.
        assert!(!DeviceFormat::DeviceJoin.allowed(SigningClass::Admitted));
        assert!(!DeviceFormat::PairingPossession.allowed(SigningClass::Admitted));
        assert!(!DeviceFormat::WalletBirthDevice.allowed(SigningClass::Admitted));
        assert!(!DeviceFormat::WalletBirthPassport.allowed(SigningClass::Admitted));
        assert_eq!(keys.state(), State::Authorized);
    });
}

/// The owner status request is signed only through exact admission.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn account_status_is_allowed_in_the_admitted_class_only() {
    let tag = DeviceFormat::AccountStatus.tag();
    assert_eq!(tag, b"cfrm.account.status.v1\0");
    assert_eq!(
        DeviceFormat::of(&tagged(tag)),
        Some(DeviceFormat::AccountStatus)
    );
    assert!(DeviceFormat::AccountStatus.allowed(SigningClass::Admitted));
    for class in [
        SigningClass::Enrollment,
        SigningClass::Opening,
        SigningClass::Provenance,
        SigningClass::Profile,
        SigningClass::Delegate,
    ] {
        assert!(!DeviceFormat::AccountStatus.allowed(class), "{class:?}");
    }
}

/// The admin approval format is signed only through exact admission.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn admin_approval_is_allowed_in_the_admitted_class_only() {
    let tag = DeviceFormat::AdminApproval.tag();
    assert_eq!(tag, b"cvld.admin-approval.v1\0");
    assert_eq!(
        DeviceFormat::of(&tagged(tag)),
        Some(DeviceFormat::AdminApproval)
    );
    assert!(DeviceFormat::AdminApproval.allowed(SigningClass::Admitted));
    for class in [
        SigningClass::Enrollment,
        SigningClass::Opening,
        SigningClass::Provenance,
        SigningClass::Profile,
        SigningClass::Delegate,
    ] {
        assert!(!DeviceFormat::AdminApproval.allowed(class), "{class:?}");
    }
}

#[cfg(feature = "profile-envelope")]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn profile_signer_signs_only_profile_formats_and_holds_no_device_scalar() {
    block_on(async {
        let store = Memory::default();
        let time = Time::default();
        let guard = Guard::default();
        let mut created = machine(&store, &time, &guard, 33);
        create(&mut created, &guard, &prf(1), &binding("a")).await;
        drop(created);
        let mut keys = Keys::new(
            store.clone(),
            time.clone(),
            Random::new(36),
            Permit {
                guard: guard.clone(),
                time: time.clone(),
            },
        );
        keys.unlock(&prf(1), "a").await.unwrap();
        let lineage = keys.lineage().await.unwrap();
        let (device, hpke, certificate, results) = keys
            .with_profile_custody(|signer, custody| {
                assert_eq!(signer.hpke_public_key(), custody.public_key());
                let results: Vec<Attempt> = tags()
                    .into_iter()
                    .map(|tag| (tag, signer.sign(&tagged(tag))))
                    .collect();
                assert!(signer.sign(PAYLOAD).is_err());
                (
                    *signer.public_key(),
                    signer.hpke_public_key(),
                    signer.hpke_certificate().clone(),
                    results,
                )
            })
            .await
            .unwrap();
        for (tag, result) in results {
            match DeviceFormat::of(&tagged(tag)) {
                Some(format) if format.allowed(SigningClass::Profile) => {
                    verify_ed25519(&device, &tagged(tag), &result.unwrap()).unwrap();
                }
                _ => assert_eq!(result, Err(Error::Unauthorized), "profile signed {tag:?}"),
            }
        }
        // M3: the Profile HPKE key is a certified Device-scope purpose key, not the device's
        // X25519 form (which opens its root envelopes).
        let device_x25519 = ed25519_dalek::VerifyingKey::from_bytes(&device)
            .unwrap()
            .to_montgomery()
            .to_bytes();
        assert_ne!(hpke, device_x25519);
        assert_eq!(certificate.device, PublicKey::new(VLD0, device));
        assert_eq!(certificate.purpose.scope(), Scope::Device);
        assert!(certificate.purpose.is_reserved());
        assert_eq!(
            ed25519_dalek::VerifyingKey::from_bytes(certificate.key.value())
                .unwrap()
                .to_montgomery()
                .to_bytes(),
            hpke
        );
        certificate.verify(&lineage, &certificate.purpose).unwrap();
        // Generic derivation never reaches the Profile purpose.
        assert_eq!(
            keys.key(certificate.purpose.clone()).await.unwrap_err(),
            Error::InvalidPurpose
        );
    });
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn opening_signs_only_the_session_and_the_salt_equals_cmsg() {
    block_on(async {
        let device = passkey::device_public_key(&prf(1), "a").unwrap();
        let mut salted = 1u16.to_be_bytes().to_vec();
        salted.extend_from_slice(b"a");
        salted.extend_from_slice(device.value());
        let salt = passkey::device_salt(&prf(1), "a", &salted).unwrap();
        assert_eq!(hex(&salt), SALT_VECTOR);
        // Keys derives the same salt from the same device key.
        let store = Memory::default();
        let time = Time::default();
        let guard = Guard::default();
        let mut keys = machine(&store, &time, &guard, 35);
        create(&mut keys, &guard, &prf(1), &binding("a")).await;
        assert_eq!(keys.device_public_key().await.unwrap(), device);
        assert_eq!(keys.device_salt(&salted).await.unwrap(), salt);
        // The opening's only signature is the session; it is led by the session tag.
        let session = passkey::sign_device_session(&prf(1), "a", PAYLOAD).unwrap();
        verify_ed25519(
            device.value(),
            &tagged(DeviceFormat::DeviceSession.tag()),
            &session,
        )
        .unwrap();
    });
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn reserved_purposes_stay_internal() {
    block_on(async {
        let store = Memory::default();
        let time = Time::default();
        let guard = Guard::default();
        let mut keys = machine(&store, &time, &guard, 34);
        create(&mut keys, &guard, &prf(1), &binding("a")).await;
        for label in [
            "vault.checkpoint",
            "vault.checkpoint.chunk.0",
            "ckmg.anything",
        ] {
            assert!(
                Purpose::new(Scope::Member, label, 0).is_err(),
                "Purpose::new accepted {label}"
            );
            let smuggled = wire_purpose(Scope::Member, label);
            assert!(smuggled.is_reserved());
            assert_eq!(
                keys.key(smuggled).await.unwrap_err(),
                Error::InvalidPurpose,
                "key() derived reserved {label}"
            );
        }
        assert!(Purpose::new(Scope::Device, "tor.onion", 0).is_err());
        let onion = keys
            .key(NodePurpose::TorOnion.purpose(0).unwrap())
            .await
            .unwrap();
        assert!(onion.certificate().purpose.is_reserved());
        assert_eq!(
            keys.sign_ed25519(&onion, b"application bytes").await,
            Err(Error::InvalidPurpose),
            "the onion seed signed application bytes"
        );
        assert!(!purpose(Scope::Member, "profile").is_reserved());
    });
}

/// The delegation key's class signs the community session and nothing else; no other class
/// signs a format only the delegation class admits (there is none).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn delegate_class_signs_only_the_device_session() {
    for format in DeviceFormat::ALL {
        assert_eq!(
            format.allowed(SigningClass::Delegate),
            format == DeviceFormat::DeviceSession,
            "{format:?}"
        );
    }
}

/// A remote delegation key before its delegation exists (A11) signs the pairing possession of
/// its own key and nothing else; once delegated it is the `Delegate` class above.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn delegate_candidate_class_signs_only_the_pairing_possession() {
    for format in DeviceFormat::ALL {
        assert_eq!(
            format.allowed(SigningClass::DelegateCandidate),
            format == DeviceFormat::PairingPossession,
            "{format:?}"
        );
    }
}

/// The pairing formats: the approval is exact-admitted (Admitted only), the possession is signed
/// only by the typed opening signer (Opening) and the typed remote delegation candidate
/// (DelegateCandidate); each message is led by exactly its tag and
/// the signatures are valid for no other format.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pairing_formats_belong_to_their_one_class() {
    block_on(async {
        assert_eq!(
            DeviceFormat::PairingApproval.tag(),
            b"cvld.device-pairing-approval.v1\0"
        );
        assert_eq!(
            DeviceFormat::PairingPossession.tag(),
            b"cvld.device-pairing-possession.v1\0"
        );
        for class in [
            SigningClass::Enrollment,
            SigningClass::Opening,
            SigningClass::Provenance,
            SigningClass::Profile,
            SigningClass::Delegate,
        ] {
            assert!(!DeviceFormat::PairingApproval.allowed(class), "{class:?}");
        }
        assert!(DeviceFormat::PairingApproval.allowed(SigningClass::Admitted));
        for class in [
            SigningClass::Enrollment,
            SigningClass::Admitted,
            SigningClass::Provenance,
            SigningClass::Profile,
            SigningClass::Delegate,
        ] {
            assert!(!DeviceFormat::PairingPossession.allowed(class), "{class:?}");
        }
        assert!(DeviceFormat::PairingPossession.allowed(SigningClass::Opening));
        assert!(DeviceFormat::PairingPossession.allowed(SigningClass::DelegateCandidate));
        assert!(!DeviceFormat::PairingApproval.allowed(SigningClass::DelegateCandidate));

        let digest = [7u8; 32];
        let approval = PairingApproval::new("a", &digest).unwrap();
        assert_eq!(
            DeviceFormat::of(&approval.message()),
            Some(DeviceFormat::PairingApproval)
        );
        let device = passkey::device_public_key(&prf(1), "a").unwrap();
        let possession =
            PairingPossession::new("a", PairingStep::Add, "c", device.value()).unwrap();
        assert_eq!(
            DeviceFormat::of(&possession.message()),
            Some(DeviceFormat::PairingPossession)
        );

        // The host signs the approval through exact admission only, with its format set.
        let store = Memory::default();
        let time = Time::default();
        let guard = Guard::default();
        let mut created = machine(&store, &time, &guard, 41);
        create(&mut created, &guard, &prf(1), &binding("a")).await;
        drop(created);
        let mut keys = Keys::new(
            store.clone(),
            time.clone(),
            Random::new(42),
            Permit {
                guard: guard.clone(),
                time: time.clone(),
            },
        );
        keys.unlock(&prf(1), "a").await.unwrap();
        let signature = keys
            .sign_device_ed25519_current(DeviceFormat::PairingApproval, &approval.message(), 1200)
            .await
            .unwrap();
        verify_ed25519(device.value(), &approval.message(), &signature).unwrap();
        // The approval signature is not a possession, and Keys never signs a possession or
        // an approval under another format.
        assert!(verify_ed25519(device.value(), &possession.message(), &signature).is_err());
        for (format, message) in [
            (DeviceFormat::PairingPossession, possession.message()),
            (DeviceFormat::DeviceSession, approval.message()),
            (DeviceFormat::PairingApproval, possession.message()),
        ] {
            assert_eq!(
                keys.sign_device_ed25519_current(format, &message, 1200)
                    .await,
                Err(Error::Unauthorized),
                "{format:?}"
            );
        }

        // The guest's opening signs the typed possession for its own key and community only.
        let signed = passkey::sign_pairing_possession(&prf(1), "a", &possession).unwrap();
        verify_ed25519(device.value(), &possession.message(), &signed).unwrap();
        assert!(verify_ed25519(device.value(), &approval.message(), &signed).is_err());
        let other = PairingPossession::new("a", PairingStep::Add, "c", &[9; 32]).unwrap();
        assert_eq!(
            passkey::sign_pairing_possession(&prf(1), "a", &other),
            Err(Error::Unauthorized)
        );
        let elsewhere = PairingPossession::new("b", PairingStep::Add, "c", device.value()).unwrap();
        assert_eq!(
            passkey::sign_pairing_possession(&prf(1), "a", &elsewhere),
            Err(Error::Unauthorized)
        );
        // Add and activate are different messages.
        let activate =
            PairingPossession::new("a", PairingStep::Activate, "c", device.value()).unwrap();
        assert_ne!(activate.message(), possession.message());
        assert!(PairingApproval::new("", &digest).is_err());
        assert!(PairingPossession::new("a", PairingStep::Add, "", device.value()).is_err());
    });
}

/// A13: the wallet session renewal signature is a known answer, computed independently (Python
/// `cryptography`: HKDF-SHA256 salt `ckmg.passkey-prf.v1`, info `ckmg.device-lineage-seed.v1\0`
/// || "wallet" over PRF `[1; 32]`, then Ed25519 over the tagged message). K is
/// `device(prf(1), "wallet")`; the payload is cvld's `wallet_message` minus its tag for host
/// "wallet.example.test", account `[1; 16]`, family `[2; 32]`, nonce `[3; 32]` and issued
/// `1_800_000_000`.
const WALLET_SESSION_KEY: &str = "c8b10a3b981b2420770084f976ce828ee0d400e11df9ed11da7f2d1f24003b8f";
const WALLET_SESSION_KAT: &str = "2afa9ef027144f4e50bfdcf552b04a9dfddb8430b9bc6db807bad5b01781c4f9c0256ae6fb6687ee16512dc57b5b309875534e43465273f05398ecd2ecb7f10e";

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wallet_session_signature_is_a_known_answer_of_the_wallet_key_only() {
    assert_eq!(
        DeviceFormat::WalletSession.tag(),
        b"cvld.wallet-session.v1\0"
    );
    let host = "wallet.example.test";
    let mut payload = Vec::new();
    payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
    payload.extend_from_slice(host.as_bytes());
    payload.extend_from_slice(&[1; 16]);
    payload.extend_from_slice(&[2; 32]);
    payload.extend_from_slice(&[3; 32]);
    payload.extend_from_slice(&1_800_000_000u64.to_be_bytes());
    let key = passkey::device_public_key(&prf(1), "wallet").unwrap();
    assert_eq!(hex(key.value()), WALLET_SESSION_KEY);
    let signature = passkey::sign_wallet_session(&prf(1), &payload).unwrap();
    assert_eq!(hex(&signature), WALLET_SESSION_KAT);
    // The retained K (no PRF) answers the same.
    let retained = passkey::WalletSessionKey::new(&prf(1)).unwrap();
    assert_eq!(retained.public_key(), key);
    assert_eq!(retained.sign(&payload).unwrap(), signature);
    let message = [DeviceFormat::WalletSession.tag(), &payload].concat();
    assert_eq!(
        DeviceFormat::of(&message),
        Some(DeviceFormat::WalletSession)
    );
    verify_ed25519(key.value(), &message, &signature).unwrap();
    // Only the unlocked wallet opening signs it: no other class, and no community's key.
    for class in [
        SigningClass::Enrollment,
        SigningClass::Admitted,
        SigningClass::Provenance,
        SigningClass::Profile,
        SigningClass::Delegate,
    ] {
        assert!(!DeviceFormat::WalletSession.allowed(class), "{class:?}");
    }
    assert!(DeviceFormat::WalletSession.allowed(SigningClass::Opening));
    // The same payload under the community session tag is another signature by another key.
    let community = passkey::sign_device_session(&prf(1), "a", &payload).unwrap();
    assert!(verify_ed25519(key.value(), &message, &community).is_err());
    assert_ne!(passkey::device_public_key(&prf(1), "a").unwrap(), key);
}
