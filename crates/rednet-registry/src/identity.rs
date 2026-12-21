//! User identities, devices and key recovery (`docs/design.md` §3).
//!
//! Everything a user owns derives from a single 256-bit master secret,
//! written down as a 24-word mnemonic:
//! - the **master signing key** (the user's identity), kept offline,
//!   certifies devices and authorises sensitive operations;
//! - the **exchange key** (X25519) receives shared keys and recovery shares;
//! - the **tree key**, **chunking secret** and **dedup key** protect the
//!   user's files.
//!
//! Day-to-day operations are signed by **device keys**, certified by the
//! master key and revocable one by one.

use crypto_box::aead::OsRng;
use crypto_box::aead::rand_core::RngCore;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fills an array with OS randomness.
#[must_use]
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Identifier of a user: their master verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub [u8; 32]);

/// Identifier of a device: its verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

/// Public X25519 key used to send secrets to a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExchangeKey(pub [u8; 32]);

/// A detached ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sig(pub Vec<u8>);

impl Sig {
    fn of(signature: Signature) -> Self {
        Self(signature.to_bytes().to_vec())
    }
}

/// Checks `sig` by `key` over `message`.
#[must_use]
pub fn verify(key: &[u8; 32], message: &[u8], sig: &Sig) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(sig.0.as_slice()) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(&bytes))
        .is_ok()
}

/// Domain-separated message to sign.
fn signed_message(context: &str, payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(context.len() + 1 + payload.len());
    message.extend_from_slice(context.as_bytes());
    message.push(0);
    message.extend_from_slice(payload);
    message
}

/// A user's master secret. Wiped on drop, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret([u8; 32]);

impl core::fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MasterSecret(<redacted>)")
    }
}

impl MasterSecret {
    /// Generates a new random master secret.
    #[must_use]
    pub fn generate() -> Self {
        Self(random_bytes())
    }

    /// Wraps raw secret bytes (tests, recovery).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The 24-word mnemonic to write down.
    #[must_use]
    pub fn mnemonic(&self) -> String {
        // 32 bytes of entropy is always a valid BIP-39 length.
        bip39::Mnemonic::from_entropy(&self.0).map_or_else(|_| String::new(), |m| m.to_string())
    }

    /// Restores a master secret from its mnemonic.
    ///
    /// # Errors
    ///
    /// Fails if the words are not a valid 24-word mnemonic.
    pub fn from_mnemonic(words: &str) -> Result<Self, IdentityError> {
        let mnemonic = bip39::Mnemonic::parse(words).map_err(|_| IdentityError::InvalidMnemonic)?;
        let entropy = mnemonic.to_entropy();
        let bytes: [u8; 32] = entropy
            .try_into()
            .map_err(|_| IdentityError::InvalidMnemonic)?;
        Ok(Self(bytes))
    }

    fn derive(&self, context: &str) -> [u8; 32] {
        blake3::derive_key(context, &self.0)
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.derive("rednet 2026-12 user signing v1"))
    }

    /// The user's identity.
    #[must_use]
    pub fn user_id(&self) -> UserId {
        UserId(self.signing_key().verifying_key().to_bytes())
    }

    /// Secret half of the exchange key.
    #[must_use]
    pub fn exchange_secret(&self) -> crypto_box::SecretKey {
        crypto_box::SecretKey::from_bytes(self.derive("rednet 2026-12 user exchange v1"))
    }

    /// Public exchange key.
    #[must_use]
    pub fn exchange_key(&self) -> ExchangeKey {
        ExchangeKey(self.exchange_secret().public_key().to_bytes())
    }

    /// Key protecting the root of the user's file tree.
    #[must_use]
    pub fn tree_key(&self) -> [u8; 32] {
        self.derive("rednet 2026-12 user tree root v1")
    }

    /// Secret keying content-defined chunk boundaries.
    #[must_use]
    pub fn chunking_secret(&self) -> [u8; 32] {
        self.derive("rednet 2026-12 user chunking v1")
    }

    /// Key from which per-chunk deduplication keys derive.
    #[must_use]
    pub fn dedup_key(&self) -> [u8; 32] {
        self.derive("rednet 2026-12 user dedup v1")
    }

    /// Signs `payload` with the master key.
    #[must_use]
    pub fn sign(&self, context: &str, payload: &[u8]) -> Sig {
        Sig::of(self.signing_key().sign(&signed_message(context, payload)))
    }

    /// Certifies `device` as one of this user's devices.
    #[must_use]
    pub fn certify(&self, device: DeviceId, name: &str) -> DeviceCert {
        let mut cert = DeviceCert {
            user: self.user_id(),
            device,
            name: name.to_owned(),
            signature: Sig(Vec::new()),
        };
        cert.signature = self.sign(CERT_CONTEXT, &cert.payload());
        cert
    }

    /// Signed public profile of the user.
    #[must_use]
    pub fn profile(&self, name: &str) -> UserProfile {
        let mut profile = UserProfile {
            user: self.user_id(),
            name: name.to_owned(),
            exchange: self.exchange_key(),
            signature: Sig(Vec::new()),
        };
        profile.signature = self.sign(PROFILE_CONTEXT, &profile.payload());
        profile
    }
}

/// Checks a signature by user `user`'s master key.
#[must_use]
pub fn verify_user(user: UserId, context: &str, payload: &[u8], sig: &Sig) -> bool {
    verify(&user.0, &signed_message(context, payload), sig)
}

const CERT_CONTEXT: &str = "rednet 2026-12 device certificate v1";
const PROFILE_CONTEXT: &str = "rednet 2026-12 user profile v1";

/// Proof by a user's master key that a device is theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    /// Owner.
    pub user: UserId,
    /// Certified device.
    pub device: DeviceId,
    /// Human-readable name ("PC-salon").
    pub name: String,
    /// Master-key signature.
    pub signature: Sig,
}

impl DeviceCert {
    fn payload(&self) -> Vec<u8> {
        postcard::to_stdvec(&(&self.user, &self.device, &self.name)).unwrap_or_default()
    }

    /// Whether the certificate is signed by its user's master key.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        verify_user(self.user, CERT_CONTEXT, &self.payload(), &self.signature)
    }
}

/// Public, master-signed description of a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    /// The user.
    pub user: UserId,
    /// Display name.
    pub name: String,
    /// Key to send them secrets with.
    pub exchange: ExchangeKey,
    /// Master-key signature.
    pub signature: Sig,
}

impl UserProfile {
    fn payload(&self) -> Vec<u8> {
        postcard::to_stdvec(&(&self.user, &self.name, &self.exchange)).unwrap_or_default()
    }

    /// Whether the profile is signed by its user's master key.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        verify_user(self.user, PROFILE_CONTEXT, &self.payload(), &self.signature)
    }
}

/// A device's signing key. Wiped on drop, never printed.
#[derive(Clone)]
pub struct DeviceKey(SigningKey);

impl core::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DeviceKey({:?})", self.id())
    }
}

impl DeviceKey {
    /// Generates a new device key.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(random_bytes())
    }

    /// Restores a device key from its secret bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&bytes))
    }

    /// Secret bytes, to persist the key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The device identifier.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        DeviceId(self.0.verifying_key().to_bytes())
    }

    /// Signs `payload` in `context`.
    #[must_use]
    pub fn sign(&self, context: &str, payload: &[u8]) -> Sig {
        Sig::of(self.0.sign(&signed_message(context, payload)))
    }
}

/// Checks a signature by `device`.
#[must_use]
pub fn verify_device(device: DeviceId, context: &str, payload: &[u8], sig: &Sig) -> bool {
    verify(&device.0, &signed_message(context, payload), sig)
}

/// Encrypts `secret` so that only the holder of `to` can read it.
///
/// # Errors
///
/// Fails if encryption fails.
pub fn seal_to(to: ExchangeKey, secret: &[u8]) -> Result<Vec<u8>, IdentityError> {
    crypto_box::PublicKey::from_bytes(to.0)
        .seal(&mut OsRng, secret)
        .map_err(|_| IdentityError::Crypto)
}

/// Decrypts a secret sealed to this user.
///
/// # Errors
///
/// Fails if the box was not sealed to this user or was altered.
pub fn unseal(master: &MasterSecret, sealed: &[u8]) -> Result<Vec<u8>, IdentityError> {
    master
        .exchange_secret()
        .unseal(sealed)
        .map_err(|_| IdentityError::Crypto)
}

/// One recovery share, sealed to the member who keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedShare {
    /// Member keeping the share.
    pub holder: UserId,
    /// Share encrypted to the holder's exchange key.
    pub sealed: Vec<u8>,
}

/// Splits a master secret into shares for `holders`, any `threshold` of
/// which rebuild it (`docs/design.md` §3, social recovery).
///
/// # Errors
///
/// Fails if the threshold is zero or above the number of holders.
pub fn split_for_recovery(
    master: &MasterSecret,
    threshold: u8,
    holders: &[UserProfile],
) -> Result<Vec<SealedShare>, IdentityError> {
    if threshold == 0 || usize::from(threshold) > holders.len() || holders.len() > 255 {
        return Err(IdentityError::InvalidThreshold);
    }
    let dealer = blahaj::Sharks(threshold).dealer(master.as_bytes());
    holders
        .iter()
        .zip(dealer)
        .map(|(holder, share)| {
            let mut bytes = Vec::from(&share);
            let sealed = seal_to(holder.exchange, &bytes);
            bytes.zeroize();
            Ok(SealedShare {
                holder: holder.user,
                sealed: sealed?,
            })
        })
        .collect()
}

/// A holder opens their sealed share, to hand it to the recovering user.
///
/// # Errors
///
/// Fails if the share was not sealed to `holder`.
pub fn open_share(holder: &MasterSecret, share: &SealedShare) -> Result<Vec<u8>, IdentityError> {
    unseal(holder, &share.sealed)
}

/// Rebuilds a master secret from `threshold` opened shares.
///
/// # Errors
///
/// Fails if there are too few or inconsistent shares.
pub fn recover(threshold: u8, opened: &[Vec<u8>]) -> Result<MasterSecret, IdentityError> {
    let shares: Vec<blahaj::Share> = opened
        .iter()
        .map(|bytes| blahaj::Share::try_from(bytes.as_slice()))
        .collect::<Result<_, _>>()
        .map_err(|_| IdentityError::InvalidShares)?;
    let mut secret = blahaj::Sharks(threshold)
        .recover(&shares)
        .map_err(|_| IdentityError::InvalidShares)?;
    let bytes: [u8; 32] = secret
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidShares)?;
    secret.zeroize();
    Ok(MasterSecret(bytes))
}

/// Identity failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// Not a valid 24-word mnemonic.
    #[error("invalid recovery phrase")]
    InvalidMnemonic,
    /// Encryption or decryption failed.
    #[error("cryptographic operation failed")]
    Crypto,
    /// Threshold must be between 1 and the number of holders.
    #[error("invalid recovery threshold")]
    InvalidThreshold,
    /// Shares are too few or inconsistent.
    #[error("recovery shares are insufficient or inconsistent")]
    InvalidShares,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> MasterSecret {
        MasterSecret::from_bytes([1; 32])
    }

    #[test]
    fn mnemonic_has_24_words_and_restores_the_same_identity() {
        let master = MasterSecret::generate();

        let words = master.mnemonic();
        let restored = MasterSecret::from_mnemonic(&words).expect("valid");

        assert_eq!(words.split_whitespace().count(), 24);
        assert_eq!(restored.user_id(), master.user_id());
        assert_eq!(restored.tree_key(), master.tree_key());
    }

    #[test]
    fn mistyped_mnemonic_is_rejected() {
        let mut words: Vec<String> = alice().mnemonic().split(' ').map(str::to_owned).collect();
        words.swap(0, 1);

        assert_eq!(
            MasterSecret::from_mnemonic(&words.join(" ")).map(|m| m.user_id()),
            Err(IdentityError::InvalidMnemonic)
        );
    }

    #[test]
    fn derived_keys_are_independent() {
        let master = alice();

        let keys = [
            master.tree_key(),
            master.chunking_secret(),
            master.dedup_key(),
        ];

        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[1], keys[2]);
        assert_ne!(keys[0], *master.as_bytes());
    }

    #[test]
    fn device_certificate_is_valid_only_for_its_user() {
        let device = DeviceKey::generate();
        let mut cert = alice().certify(device.id(), "PC-salon");
        assert!(cert.is_valid());

        cert.user = MasterSecret::from_bytes([2; 32]).user_id();

        assert!(!cert.is_valid());
    }

    #[test]
    fn tampered_profile_is_invalid() {
        let mut profile = alice().profile("Alice");
        assert!(profile.is_valid());

        profile.exchange = MasterSecret::from_bytes([9; 32]).exchange_key();

        assert!(!profile.is_valid());
    }

    #[test]
    fn device_signature_does_not_verify_in_another_context() {
        let device = DeviceKey::generate();
        let sig = device.sign("rednet test a", b"payload");

        assert!(verify_device(
            device.id(),
            "rednet test a",
            b"payload",
            &sig
        ));
        assert!(!verify_device(
            device.id(),
            "rednet test b",
            b"payload",
            &sig
        ));
    }

    #[test]
    fn only_the_recipient_can_unseal() {
        let bob = MasterSecret::from_bytes([2; 32]);
        let sealed = seal_to(bob.exchange_key(), b"folder key").expect("seal");

        assert_eq!(unseal(&bob, &sealed).as_deref(), Ok(&b"folder key"[..]));
        assert_eq!(unseal(&alice(), &sealed), Err(IdentityError::Crypto));
    }

    #[test]
    fn three_of_five_friends_recover_a_lost_master_secret() {
        let lost = alice();
        let friends: Vec<MasterSecret> = (10..15)
            .map(|b| MasterSecret::from_bytes([b; 32]))
            .collect();
        let profiles: Vec<UserProfile> = friends.iter().map(|f| f.profile("friend")).collect();

        let shares = split_for_recovery(&lost, 3, &profiles).expect("split");
        let opened: Vec<Vec<u8>> = [0, 2, 4]
            .iter()
            .map(|&i| open_share(&friends[i], &shares[i]).expect("open"))
            .collect();

        assert_eq!(recover(3, &opened).map(|m| m.user_id()), Ok(lost.user_id()));
    }

    #[test]
    fn two_shares_are_not_enough_for_a_threshold_of_three() {
        let friends: Vec<MasterSecret> = (10..15)
            .map(|b| MasterSecret::from_bytes([b; 32]))
            .collect();
        let profiles: Vec<UserProfile> = friends.iter().map(|f| f.profile("friend")).collect();
        let shares = split_for_recovery(&alice(), 3, &profiles).expect("split");

        let opened: Vec<Vec<u8>> = (0..2)
            .map(|i| open_share(&friends[i], &shares[i]).expect("open"))
            .collect();

        assert!(recover(3, &opened).is_err());
    }

    #[test]
    fn a_share_cannot_be_opened_by_another_member() {
        let friends: Vec<MasterSecret> = (10..13)
            .map(|b| MasterSecret::from_bytes([b; 32]))
            .collect();
        let profiles: Vec<UserProfile> = friends.iter().map(|f| f.profile("friend")).collect();
        let shares = split_for_recovery(&alice(), 2, &profiles).expect("split");

        assert_eq!(
            open_share(&friends[1], &shares[0]),
            Err(IdentityError::Crypto)
        );
    }

    #[test]
    fn impossible_thresholds_are_refused() {
        let profiles = vec![alice().profile("a")];

        assert_eq!(
            split_for_recovery(&alice(), 0, &profiles),
            Err(IdentityError::InvalidThreshold)
        );
        assert_eq!(
            split_for_recovery(&alice(), 2, &profiles),
            Err(IdentityError::InvalidThreshold)
        );
    }
}
