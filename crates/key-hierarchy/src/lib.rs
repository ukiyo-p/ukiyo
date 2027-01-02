//! Client-side key hierarchy and versioned epoch key management.
//!
//! `docs/architecture/security-architecture.md` records the conceptual
//! hierarchy — account root material, device keys, personal vault keys, shared
//! album keys and epochs, per-object DEKs, authenticated key envelopes — and
//! `docs/decisions/ADR-0004-crypto-boundaries.md` records who may create the
//! shared keys. This crate turns both into types, so an implementation cannot
//! quietly skip a rule:
//!
//! - **Owner-only epoch generation** (ADR-0004, decision 1). An [`AlbumKeyring`]
//!   binds one owner device when the album is created and accepts a new epoch
//!   only with an [`EpochEndorsement`] that device signed and no other.
//! - **Independent epochs on every membership change** (ADR-0004, decision 2).
//!   [`WrappingKey::random`] is the only way an epoch key is made: it draws from
//!   the operating system and takes no previous key, so a rotated epoch is never a
//!   function of material a removed member held.
//! - **Out-of-band device authorization before wrapping** (ADR-0004, decision 3).
//!   A key can only be wrapped to an [`AuthorizedDevice`], and the only
//!   constructor for that type is a fingerprint comparison that fails closed.
//! - **Versioned wrapping.** Every [`KeyEnvelope`] records the recipient context
//!   and the wrapping key version protecting it, and both are authenticated data,
//!   so an envelope cannot be moved between contexts or versions.
//!   [`KeyEnvelope::rewrap`] re-records them.
//! - **One ciphertext, many authorized contexts.** A [`KeyGrant`] holds a
//!   secret's envelopes indexed by context, so an object can be readable from a
//!   vault, an album epoch and a device at once, and a rotation re-wraps the grant
//!   instead of re-encrypting the object.
//!
//! Every primitive delegates to [`crypto`], the vetted layer (#37): Argon2id,
//! HKDF-SHA256, XChaCha20-Poly1305, Ed25519, X25519, SHA-256. There is no custom
//! cryptography here, and nothing in this crate opens a socket, a file or a
//! database — key handling stays client-side, and the only values a server would
//! relay are [`DeviceIdentity`] public keys and encoded [`KeyEnvelope`]s, which
//! carry no key material of their own.
//!
//! **Not here.** Per-object DEK generation stays in `crypto::DataEncryptionKey`
//! (#60), whose documented contract forbids handing out key bytes. Object
//! encryption and the DEK-to-envelope path are #17, which is where that
//! crate-internal accessor is deferred; until then this crate wraps 32-byte
//! secrets, which is the shape a DEK has.

use std::collections::BTreeMap;
use std::fmt;

use crypto::{
    CryptoError, KEY_LEN, NONCE_LEN, SIGNATURE_LEN, derive_key_from_password, derive_subkey,
    generate_nonce, generate_x25519_keypair, random_bytes, sha256, sign, verify,
    x25519_shared_secret,
};

/// Protocol label for vault key derivation, so a vault key never equals a root.
const VAULT_LABEL: &[u8] = b"ukiyo/vault-key/v1";
/// Protocol label for device fingerprints, so a digest is never mistaken for one.
const FINGERPRINT_LABEL: &[u8] = b"ukiyo/device-fingerprint/v1";
/// Protocol label for the bytes an owner device signs over.
const ENDORSEMENT_LABEL: &[u8] = b"ukiyo/epoch-endorsement/v1";
/// Protocol label for envelope associated data.
const ENVELOPE_LABEL: &[u8] = b"ukiyo/key-envelope/v1";
/// Protocol label for the key agreement expansion.
const AGREEMENT_LABEL: &[u8] = b"ukiyo/device-agreement/v1";

/// Which device holds a key pair.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeviceId(pub String);
/// Which album an epoch key belongs to.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AlbumId(pub String);
/// Which personal vault a vault key protects.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VaultId(pub String);

/// The generation of a wrapping key, recorded by every envelope it protects.
///
/// Album epochs and device key rotations are both versions, so an envelope always
/// names *which* key of a recipient opened it, not merely who the recipient is.
/// That is what makes a re-wrap observable instead of silent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct WrappingVersion(pub u64);

impl WrappingVersion {
    /// The version the next membership change must use. Epochs never repeat, and
    /// a saturating step means an exhausted counter stops being accepted rather
    /// than wrapping to an epoch that already exists.
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// A recipient that may be given a wrapped key.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WrappingKind {
    /// A personal vault key derived from the account root.
    Vault(VaultId),
    /// One album epoch key, held by every member admitted to that epoch.
    Album(AlbumId),
    /// A single device, reached through key agreement.
    Device(DeviceId),
}

impl WrappingKind {
    fn tag(&self) -> u8 {
        match self {
            Self::Vault(_) => 1,
            Self::Album(_) => 2,
            Self::Device(_) => 3,
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Vault(VaultId(id)) | Self::Album(AlbumId(id)) | Self::Device(DeviceId(id)) => id,
        }
    }
}

/// One authorized context: a recipient together with the wrapping key version it
/// is authorized under.
///
/// Two epochs of one album are different contexts although the recipient is the
/// same, which is what makes prospective revocation expressible: content granted
/// to epoch 1 is not granted to epoch 2 until it is re-wrapped.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ContextRef {
    pub recipient: WrappingKind,
    pub version: WrappingVersion,
}

/// Why a key operation was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HierarchyError {
    /// An envelope did not authenticate: its ciphertext, its recorded context, or
    /// the key offered is not what sealed it.
    AuthenticationFailed,
    /// The randomness source could not supply a key, so none was generated.
    EntropyUnavailable,
    /// The fingerprint the owner observed is not this device's, so the device was
    /// never authorized out of band (ADR-0004, decision 3).
    FingerprintMismatch {
        device: DeviceId,
        expected: DeviceFingerprint,
        observed: DeviceFingerprint,
    },
    /// A value was not the length its purpose requires.
    InvalidLength,
    /// A peer public key contributes no entropy, so agreement would yield a
    /// predictable wrapping key.
    NonContributoryKeyAgreement,
    /// An endorsement was signed by, or names, something other than this album's
    /// bound owner (ADR-0004, decision 1).
    NotKeyOwner {
        album: AlbumId,
        bound: DeviceId,
        claimed: DeviceId,
    },
    /// The grant holds nothing for that context.
    UnissuedContext(ContextRef),
    /// An endorsement named a version other than the next one the album accepts.
    VersionMismatch {
        expected: WrappingVersion,
        found: WrappingVersion,
    },
    /// The key and the envelope name different contexts, so opening would use a
    /// key the envelope was never sealed under.
    WrappingMismatch {
        envelope: ContextRef,
        key: ContextRef,
    },
}

impl From<CryptoError> for HierarchyError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::AuthenticationFailed => Self::AuthenticationFailed,
            CryptoError::RandomnessUnavailable => Self::EntropyUnavailable,
            CryptoError::InvalidLength => Self::InvalidLength,
            // A key the primitive rejects is indistinguishable from a wrong one
            // from here, and both mean "this does not open".
            CryptoError::InvalidKey => Self::AuthenticationFailed,
            CryptoError::NonContributoryKeyAgreement => Self::NonContributoryKeyAgreement,
        }
    }
}

/// Length-prefixed encoding, so an identifier containing a separator byte cannot
/// be read as two fields, and a version cannot be shifted into an id.
fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

fn push_version(out: &mut Vec<u8>, version: WrappingVersion) {
    out.extend_from_slice(&version.0.to_be_bytes());
}

/// The agreement key used is always the recipient identity's own, so the version
/// an envelope claims has to be that identity's version; otherwise a stale
/// identity yields an envelope labelled with a generation it was not sealed under.
fn require_identity_version(
    recipient: &DeviceIdentity,
    version: WrappingVersion,
) -> Result<(), HierarchyError> {
    if recipient.version != version {
        return Err(HierarchyError::VersionMismatch {
            expected: recipient.version,
            found: version,
        });
    }
    Ok(())
}

fn push_context(out: &mut Vec<u8>, recipient: &WrappingKind, version: WrappingVersion) {
    out.push(recipient.tag());
    push_field(out, recipient.id().as_bytes());
    push_version(out, version);
}

/// The account root: the material every personal vault key comes from.
///
/// Either drawn at random or stretched from a passphrase with Argon2id. It is not
/// `Clone` and prints redacted, so root material cannot be copied into a cache or
/// a log line by accident. There is no recovery path here for a lost root and a
/// lost passphrase: `security-architecture.md` requires recovery to be
/// threat-modelled and tested separately, which is not this issue's scope.
pub struct AccountRoot {
    bytes: [u8; KEY_LEN],
}

impl AccountRoot {
    /// A fresh root from the operating system's randomness source.
    pub fn generate() -> Result<Self, HierarchyError> {
        Ok(Self { bytes: draw_key()? })
    }

    /// The root for a passphrase and salt.
    ///
    /// Deterministic by design: the same passphrase has to reopen the same vault
    /// keys. The salt is stored beside the derivation, never taken from the
    /// passphrase, so two accounts using one password still differ.
    pub fn from_passphrase(password: &[u8], salt: &[u8]) -> Result<Self, HierarchyError> {
        Ok(Self {
            bytes: derive_key_from_password(password, salt)?,
        })
    }
}

impl fmt::Debug for AccountRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountRoot(<redacted>)")
    }
}

/// Draw 256 bits, refusing the all-zero value.
///
/// A source that reports success without supplying entropy would otherwise make a
/// publicly known key a wrapping key. A genuine all-zero draw is probability
/// 2^-256, so the rejection costs one comparison and nothing else.
fn draw_key() -> Result<[u8; KEY_LEN], HierarchyError> {
    let bytes = random_bytes::<KEY_LEN>();
    if bytes == [0u8; KEY_LEN] {
        return Err(HierarchyError::EntropyUnavailable);
    }
    Ok(bytes)
}

/// A 32-byte key that may wrap another key.
///
/// Built only by derivation ([`vault`](Self::vault), [`for_device`](Self::for_device),
/// [`from_agreement`](Self::from_agreement)) or by a fresh draw
/// ([`random`](Self::random)) — never from caller-supplied bytes. That is the
/// point: ADR-0004 requires epochs generated independently, and a constructor
/// taking bytes would let a caller hand in one derived from a key a revoked
/// member still holds.
///
/// `Clone` because one epoch key is handed to every envelope of every object in
/// that album; a copy of 32 bytes is unavoidable, while a copy of the *root* is
/// not, which is why [`AccountRoot`] is not `Clone`. `Debug` is redacted either
/// way, because `Debug` is what a panic message prints.
#[derive(Clone, Eq, PartialEq)]
pub struct WrappingKey {
    context: ContextRef,
    bytes: [u8; KEY_LEN],
}

impl WrappingKey {
    fn new(recipient: WrappingKind, version: WrappingVersion, bytes: [u8; KEY_LEN]) -> Self {
        Self {
            context: ContextRef { recipient, version },
            bytes,
        }
    }

    /// A fresh key for one context, drawn independently of every other key.
    ///
    /// The only way to obtain an album epoch key. It takes no seed, so a rotation
    /// cannot be made reproducible from material a removed member still holds.
    pub fn random(
        recipient: WrappingKind,
        version: WrappingVersion,
    ) -> Result<Self, HierarchyError> {
        Ok(Self::new(recipient, version, draw_key()?))
    }

    /// The personal vault key for one vault, derived from the account root.
    ///
    /// HKDF-SHA256 with the vault id as salt and a purpose label as info, so two
    /// vaults under one root never share a key, and a vault key never equals the
    /// root or an album epoch of the same name.
    pub fn vault(
        root: &AccountRoot,
        vault: &VaultId,
        version: WrappingVersion,
    ) -> Result<Self, HierarchyError> {
        let mut bytes = [0u8; KEY_LEN];
        derive_subkey(&root.bytes, vault.0.as_bytes(), VAULT_LABEL, &mut bytes)?;
        if bytes == [0u8; KEY_LEN] {
            return Err(HierarchyError::EntropyUnavailable);
        }
        Ok(Self::new(
            WrappingKind::Vault(vault.clone()),
            version,
            bytes,
        ))
    }

    /// The key that wraps content for one verified device, computed on the
    /// granting device.
    ///
    /// [`AuthorizedDevice`] is the proof that ADR-0004's out-of-band fingerprint
    /// check happened, so an unverified device key cannot reach this function.
    pub fn for_device(
        grantor: &DeviceKey,
        authorized: &AuthorizedDevice,
        version: WrappingVersion,
    ) -> Result<Self, HierarchyError> {
        require_identity_version(&authorized.identity, version)?;
        let recipient = authorized.identity.id.clone();
        let shared = x25519_shared_secret(
            &grantor.agreement_secret,
            &authorized.identity.agreement_public,
        )?;
        Self::agreement_key(recipient, grantor.identity.id.clone(), version, &shared)
    }

    /// The same key as [`for_device`](Self::for_device), computed on the device
    /// that receives the envelope.
    ///
    /// The receiving device never needs the grantor's secret, and the grantor
    /// never needs the recipient's: only published identities cross the wire.
    pub fn from_agreement(
        member: &DeviceKey,
        peer: &DeviceIdentity,
        version: WrappingVersion,
    ) -> Result<Self, HierarchyError> {
        require_identity_version(&member.identity, version)?;
        let recipient = member.identity.id.clone();
        let shared = x25519_shared_secret(&member.agreement_secret, &peer.agreement_public)?;
        Self::agreement_key(recipient, peer.id.clone(), version, &shared)
    }

    /// Expand an agreement result into a wrapping key.
    ///
    /// The salt is both device ids in a fixed order, so each side derives the same
    /// key without either one choosing which comes first, and the version is folded
    /// into the info label, so a device key rotation cannot reuse an old KEK.
    fn agreement_key(
        recipient: DeviceId,
        peer: DeviceId,
        version: WrappingVersion,
        shared: &[u8; KEY_LEN],
    ) -> Result<Self, HierarchyError> {
        let (first, second) = if recipient <= peer {
            (&recipient, &peer)
        } else {
            (&peer, &recipient)
        };
        let mut salt = Vec::new();
        push_field(&mut salt, first.0.as_bytes());
        push_field(&mut salt, second.0.as_bytes());
        let mut info = Vec::new();
        info.extend_from_slice(AGREEMENT_LABEL);
        push_version(&mut info, version);
        let mut bytes = [0u8; KEY_LEN];
        derive_subkey(shared, &salt, &info, &mut bytes)?;
        if bytes == [0u8; KEY_LEN] {
            return Err(HierarchyError::EntropyUnavailable);
        }
        Ok(Self::new(WrappingKind::Device(recipient), version, bytes))
    }

    /// Which context this key is the wrapping key of.
    pub fn context(&self) -> &ContextRef {
        &self.context
    }

    /// A one-way commitment to this key, safe to publish.
    ///
    /// An endorsement signs over it, so an owner's attestation binds the exact key
    /// it authorized instead of a promise about some version.
    pub fn commitment(&self) -> [u8; KEY_LEN] {
        sha256(&self.bytes)
    }
}

impl fmt::Debug for WrappingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "WrappingKey({}, v{}, <redacted>)",
            self.context.recipient.id(),
            self.context.version.0
        )
    }
}

/// What a device publishes: identity and key-agreement material, no secrets.
///
/// A server may store and relay this freely. It is not trusted on its own: the
/// only way it becomes able to receive a key is [`AuthorizedDevice::authorize`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    id: DeviceId,
    version: WrappingVersion,
    verifying_key: [u8; KEY_LEN],
    agreement_public: [u8; KEY_LEN],
}

impl DeviceIdentity {
    /// The fingerprint an owner reads out of band and compares (ADR-0004,
    /// decision 3).
    ///
    /// It covers both public keys plus the identifiers they belong to, so
    /// substituting either key, or the device id, or the version changes it.
    pub fn fingerprint(&self) -> DeviceFingerprint {
        let mut message = Vec::new();
        message.extend_from_slice(FINGERPRINT_LABEL);
        push_field(&mut message, self.id.0.as_bytes());
        push_version(&mut message, self.version);
        message.extend_from_slice(&self.verifying_key);
        message.extend_from_slice(&self.agreement_public);
        DeviceFingerprint(sha256(&message))
    }

    pub fn id(&self) -> &DeviceId {
        &self.id
    }

    /// Which key generation this identity is; envelopes record it.
    pub fn version(&self) -> WrappingVersion {
        self.version
    }

    pub fn verifying_key(&self) -> &[u8; KEY_LEN] {
        &self.verifying_key
    }

    pub fn agreement_public(&self) -> &[u8; KEY_LEN] {
        &self.agreement_public
    }
}

/// A device's fingerprint: the value an owner verifies outside the server.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeviceFingerprint([u8; KEY_LEN]);

impl DeviceFingerprint {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for DeviceFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_string())
    }
}

impl fmt::Display for DeviceFingerprint {
    /// Hex in four-byte groups: comparable by eye, and the whole value is shown
    /// because a truncated one would let an attacker brute-force a prefix.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                formatter.write_str("-")?;
            }
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A device key pair: Ed25519 for attestation, X25519 for key agreement.
///
/// **No forward secrecy yet.** Agreement is static-static, so a device's long-term
/// agreement secret protects every envelope addressed to it. Per-message ephemeral
/// keys need an ephemeral keypair API, which `crypto` does not expose. Recorded
/// here rather than hidden because it is a real limit of this layer.
pub struct DeviceKey {
    identity: DeviceIdentity,
    signing_key: [u8; KEY_LEN],
    agreement_secret: [u8; KEY_LEN],
}

impl DeviceKey {
    /// A fresh device key pair.
    pub fn generate(id: DeviceId, version: WrappingVersion) -> Self {
        let (signing_key, verifying_key) = crypto::generate_ed25519_keypair();
        let (agreement_secret, agreement_public) = generate_x25519_keypair();
        Self {
            identity: DeviceIdentity {
                id,
                version,
                verifying_key,
                agreement_public,
            },
            signing_key,
            agreement_secret,
        }
    }

    /// What this device publishes.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    pub fn fingerprint(&self) -> DeviceFingerprint {
        self.identity.fingerprint()
    }

    /// Attest this device's own identity, the same check as any other's.
    ///
    /// The owner's device key is what binds every epoch, so its fingerprint is
    /// worth confirming too, and there is no reason for a shortcut.
    pub fn authorize_self(
        &self,
        observed: DeviceFingerprint,
    ) -> Result<AuthorizedDevice, HierarchyError> {
        AuthorizedDevice::authorize(&self.identity, observed)
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DeviceKey({}, <redacted>)", self.identity.id.0)
    }
}

/// A device whose fingerprint the owner confirmed out of band.
///
/// Holding one is the precondition for wrapping anything to that device, so the
/// ADR-0004 step cannot be skipped by forgetting to call something: its only
/// constructor compares and fails closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedDevice {
    identity: DeviceIdentity,
    observed: DeviceFingerprint,
}

impl AuthorizedDevice {
    /// Confirm `identity` against a fingerprint the owner obtained outside the
    /// server — a scanned QR code, or any channel the server does not control.
    ///
    /// A mismatch reports both fingerprints, because the substitution a compromised
    /// server or operator attempts is exactly a swap of one device key for another,
    /// and the operator has to be able to see which value differed.
    pub fn authorize(
        identity: &DeviceIdentity,
        observed: DeviceFingerprint,
    ) -> Result<Self, HierarchyError> {
        let expected = identity.fingerprint();
        if expected != observed {
            return Err(HierarchyError::FingerprintMismatch {
                device: identity.id.clone(),
                expected,
                observed,
            });
        }
        Ok(Self {
            identity: identity.clone(),
            observed,
        })
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// The fingerprint that was actually confirmed, not one recomputed later.
    pub fn confirmed_fingerprint(&self) -> DeviceFingerprint {
        self.observed
    }
}

/// The bytes an owner device signs to attest one epoch key.
///
/// One function so `sign` and `verify` can never drift apart, which would make
/// every endorsement fail to verify after a harmless-looking edit.
fn endorsement_message(
    album: &AlbumId,
    version: WrappingVersion,
    previous: Option<WrappingVersion>,
    commitment: &[u8; KEY_LEN],
) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(ENDORSEMENT_LABEL);
    push_field(&mut message, album.0.as_bytes());
    push_version(&mut message, version);
    match previous {
        None => message.push(0),
        Some(previous) => {
            message.push(1);
            push_version(&mut message, previous);
        }
    }
    message.extend_from_slice(commitment);
    message
}

/// An owner device's attestation of one album epoch key.
///
/// The signature covers the album, the version, the epoch it replaces, and a
/// commitment to the exact key bytes, so it cannot be moved to another album,
/// replayed for another version, or reused to install a different key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochEndorsement {
    signer: DeviceId,
    album: AlbumId,
    version: WrappingVersion,
    previous: Option<WrappingVersion>,
    commitment: [u8; KEY_LEN],
    signature: [u8; SIGNATURE_LEN],
}

impl EpochEndorsement {
    /// Attest `epoch` as this album's next version.
    ///
    /// Anyone can call this; it changes nothing on its own. The keyring only
    /// accepts an endorsement from the device bound when the album was created, so
    /// a member device signing one is refused rather than ignored silently.
    pub fn sign(
        owner: &DeviceKey,
        album: &AlbumId,
        epoch: &WrappingKey,
        previous: Option<WrappingVersion>,
    ) -> Self {
        let version = epoch.context().version;
        let commitment = epoch.commitment();
        let signature = sign(
            &owner.signing_key,
            &endorsement_message(album, version, previous, &commitment),
        );
        Self {
            signer: owner.identity.id.clone(),
            album: album.clone(),
            version,
            previous,
            commitment,
            signature,
        }
    }

    /// The context this endorsement installs.
    pub fn context(&self) -> ContextRef {
        ContextRef {
            recipient: WrappingKind::Album(self.album.clone()),
            version: self.version,
        }
    }

    pub fn signer(&self) -> &DeviceId {
        &self.signer
    }

    pub fn album(&self) -> &AlbumId {
        &self.album
    }

    pub fn version(&self) -> WrappingVersion {
        self.version
    }

    pub fn previous(&self) -> Option<WrappingVersion> {
        self.previous
    }

    fn verifies_under(&self, owner: &DeviceIdentity) -> bool {
        let message =
            endorsement_message(&self.album, self.version, self.previous, &self.commitment);
        verify(&owner.verifying_key, &message, &self.signature).is_ok()
    }
}

/// One album epoch: the key, and the owner device that attested it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochRecord {
    key: WrappingKey,
    attested_by: DeviceId,
    attestation: [u8; SIGNATURE_LEN],
}

impl EpochRecord {
    pub fn key(&self) -> &WrappingKey {
        &self.key
    }

    /// Which owner device authorized this epoch, so a rotation is attributable.
    pub fn attested_by(&self) -> &DeviceId {
        &self.attested_by
    }

    pub fn attestation(&self) -> &[u8; SIGNATURE_LEN] {
        &self.attestation
    }
}

/// The epoch keys of one shared album, and the owner they answer to.
///
/// A membership change is a rotation: [`rotate`](Self::rotate) records a new epoch
/// under a fresh random key. Old epochs stay reachable on purpose — revocation is
/// prospective, per `security-architecture.md` — so removing a member stops them
/// receiving *new* content without making existing content unrecoverable for
/// everyone else. Content leaves an old epoch by being re-wrapped
/// ([`KeyGrant::rewrap`]), not by deleting the epoch key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlbumKeyring {
    album: AlbumId,
    owner: DeviceIdentity,
    epochs: BTreeMap<WrappingVersion, EpochRecord>,
}

impl AlbumKeyring {
    /// Create an album's keyring, installing `epoch` as version 1 under
    /// `owner`'s attestation.
    ///
    /// The album comes from the epoch key, not from the endorsement: taking it
    /// from the endorsement would make the album check below a tautology, and an
    /// endorsement for one album could then stand up a keyring for another.
    pub fn create(
        owner: &DeviceKey,
        epoch: WrappingKey,
        endorsement: &EpochEndorsement,
    ) -> Result<Self, HierarchyError> {
        let WrappingKind::Album(album) = epoch.context().recipient.clone() else {
            return Err(HierarchyError::WrappingMismatch {
                envelope: endorsement.context(),
                key: epoch.context().clone(),
            });
        };
        let mut keyring = Self {
            album,
            owner: owner.identity.clone(),
            epochs: BTreeMap::new(),
        };
        if endorsement.version != WrappingVersion(1) || endorsement.previous.is_some() {
            return Err(HierarchyError::VersionMismatch {
                expected: WrappingVersion(1),
                found: endorsement.version,
            });
        }
        keyring.authorizes(endorsement)?;
        keyring.checks(&epoch, endorsement)?;
        keyring.install(epoch, endorsement);
        Ok(keyring)
    }

    /// The version the next membership change must use.
    pub fn next_version(&self) -> WrappingVersion {
        self.highest()
            .map_or(WrappingVersion(1), |version| version.next())
    }

    /// A fresh epoch key for the next version, drawn independently of every key
    /// this keyring already holds.
    pub fn new_epoch_key(&self) -> Result<WrappingKey, HierarchyError> {
        WrappingKey::random(WrappingKind::Album(self.album.clone()), self.next_version())
    }

    /// Record a new epoch.
    ///
    /// Fails closed unless the endorsement is this album's, names the version
    /// directly after the highest recorded one, attests the exact key offered, and
    /// carries the bound owner's signature. Nothing is recorded when it does not.
    pub fn rotate(
        &mut self,
        epoch: WrappingKey,
        endorsement: &EpochEndorsement,
    ) -> Result<&EpochRecord, HierarchyError> {
        self.authorizes(endorsement)?;
        let expected = self.next_version();
        if endorsement.version != expected || endorsement.previous != self.highest() {
            return Err(HierarchyError::VersionMismatch {
                expected,
                found: endorsement.version,
            });
        }
        self.checks(&epoch, endorsement)?;
        Ok(self.install(epoch, endorsement))
    }

    /// The newest epoch, which is what a new upload must be encrypted under.
    pub fn current(&self) -> Option<&EpochRecord> {
        self.highest().and_then(|version| self.epoch(version))
    }

    /// A specific epoch, so a reader holding older content can still resolve it.
    pub fn epoch(&self, version: WrappingVersion) -> Option<&EpochRecord> {
        self.epochs.get(&version)
    }

    /// Every recorded epoch version, oldest first.
    pub fn versions(&self) -> Vec<WrappingVersion> {
        self.epochs.keys().copied().collect()
    }

    pub fn album(&self) -> &AlbumId {
        &self.album
    }

    /// The device bound to this album as its key authority.
    pub fn owner(&self) -> &DeviceIdentity {
        &self.owner
    }

    fn highest(&self) -> Option<WrappingVersion> {
        self.epochs.keys().next_back().copied()
    }

    /// Whether `endorsement` came from this album's bound owner.
    fn authorizes(&self, endorsement: &EpochEndorsement) -> Result<(), HierarchyError> {
        let refusal = || HierarchyError::NotKeyOwner {
            album: self.album.clone(),
            bound: self.owner.id.clone(),
            claimed: endorsement.signer.clone(),
        };
        if endorsement.album != self.album || endorsement.signer != self.owner.id {
            return Err(refusal());
        }
        if !endorsement.verifies_under(&self.owner) {
            return Err(HierarchyError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Whether `epoch` is the key `endorsement` attests, for the context this
    /// keyring serves.
    fn checks(
        &self,
        epoch: &WrappingKey,
        endorsement: &EpochEndorsement,
    ) -> Result<(), HierarchyError> {
        if epoch.context() != &endorsement.context() {
            return Err(HierarchyError::WrappingMismatch {
                envelope: endorsement.context(),
                key: epoch.context().clone(),
            });
        }
        if epoch.commitment() != endorsement.commitment {
            // A signature over a different key: the endorsement cannot be reused to
            // install one the owner never saw.
            return Err(HierarchyError::AuthenticationFailed);
        }
        Ok(())
    }

    fn install(&mut self, epoch: WrappingKey, endorsement: &EpochEndorsement) -> &EpochRecord {
        let version = endorsement.version;
        self.epochs.insert(
            version,
            EpochRecord {
                key: epoch,
                attested_by: endorsement.signer.clone(),
                attestation: endorsement.signature,
            },
        );
        self.epochs
            .get(&version)
            .expect("the record just inserted is present")
    }
}

/// One authenticated key envelope: a wrapped key plus the context that can open it.
///
/// The recipient and version are authenticated data, not merely metadata, so
/// editing either — the way an attacker would try to downgrade a grant to an epoch
/// a removed member still holds — destroys the tag. An encoded envelope carries no
/// key material, which is what lets a server store and relay it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyEnvelope {
    recipient: WrappingKind,
    version: WrappingVersion,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl KeyEnvelope {
    /// Wrap `secret` under `wrapping`.
    ///
    /// A fresh random nonce per envelope. Under one wrapping key a repeated nonce
    /// is the one way to lose confidentiality, and a version is reused across
    /// every object in an album, so nonces come from [`generate_nonce`] and are
    /// stored beside the ciphertext.
    pub fn seal(wrapping: &WrappingKey, secret: &[u8; KEY_LEN]) -> Result<Self, HierarchyError> {
        let nonce = generate_nonce();
        let ciphertext = crypto::seal(
            &wrapping.bytes,
            &nonce,
            secret,
            &Self::associated_data(&wrapping.context.recipient, wrapping.context.version),
        )?;
        Ok(Self {
            recipient: wrapping.context.recipient.clone(),
            version: wrapping.context.version,
            nonce,
            ciphertext,
        })
    }

    /// Recover the wrapped key, authenticating against `wrapping`.
    ///
    /// The recorded context is compared first, so handing over the wrong key
    /// reports which two contexts were involved instead of a bare tag failure that
    /// an operator cannot act on.
    pub fn open(&self, wrapping: &WrappingKey) -> Result<Vec<u8>, HierarchyError> {
        if wrapping.context() != &self.context() {
            return Err(HierarchyError::WrappingMismatch {
                envelope: self.context(),
                key: wrapping.context().clone(),
            });
        }
        Ok(crypto::open(
            &wrapping.bytes,
            &self.nonce,
            &self.ciphertext,
            &Self::associated_data(&self.recipient, self.version),
        )?)
    }

    /// Recover the wrapped key as a fixed-size secret.
    ///
    /// Envelopes carry keys, so a payload of any other length is not one.
    pub fn open_key(&self, wrapping: &WrappingKey) -> Result<[u8; KEY_LEN], HierarchyError> {
        let secret = self.open(wrapping)?;
        secret.try_into().map_err(|_| HierarchyError::InvalidLength)
    }

    /// Re-protect this envelope under `to`, recording the new context.
    ///
    /// This is what a membership change costs: the object's ciphertext is untouched
    /// and only the key's wrapping changes, so rotating an album does not rewrite
    /// the archive.
    pub fn rewrap(&self, from: &WrappingKey, to: &WrappingKey) -> Result<Self, HierarchyError> {
        let secret = self.open_key(from)?;
        Self::seal(to, &secret)
    }

    /// Which context may open this envelope.
    pub fn context(&self) -> ContextRef {
        ContextRef {
            recipient: self.recipient.clone(),
            version: self.version,
        }
    }

    pub fn recipient(&self) -> &WrappingKind {
        &self.recipient
    }

    /// Which wrapping key version protects this envelope.
    pub fn version(&self) -> WrappingVersion {
        self.version
    }

    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    /// The opaque form a server stores.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![1];
        push_context(&mut out, &self.recipient, self.version);
        out.extend_from_slice(&self.nonce);
        push_field(&mut out, &self.ciphertext);
        out
    }

    /// Parse [`to_bytes`](Self::to_bytes), refusing anything malformed.
    ///
    /// A truncated or trailing buffer is [`HierarchyError::InvalidLength`], never a
    /// panic: envelope bytes arrive from a server, and a server that returns a
    /// short answer must produce an error rather than a crash in a client that is
    /// trying to read its own archive.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HierarchyError> {
        let (format, rest) = split(bytes, 1).ok_or(HierarchyError::InvalidLength)?;
        if format != [1] {
            return Err(HierarchyError::InvalidLength);
        }
        let (tag, rest) = split(rest, 1).ok_or(HierarchyError::InvalidLength)?;
        let (id, rest) = split_length_prefixed(rest).ok_or(HierarchyError::InvalidLength)?;
        let (version, rest) = split(rest, 8).ok_or(HierarchyError::InvalidLength)?;
        let (nonce, rest) = split(rest, NONCE_LEN).ok_or(HierarchyError::InvalidLength)?;
        let (ciphertext, rest) =
            split_length_prefixed(rest).ok_or(HierarchyError::InvalidLength)?;
        if !rest.is_empty() || ciphertext.len() < crypto::TAG_LEN {
            return Err(HierarchyError::InvalidLength);
        }
        let id = String::from_utf8(id.to_vec()).map_err(|_| HierarchyError::InvalidLength)?;
        let version = WrappingVersion(u64::from_be_bytes(
            version
                .try_into()
                .map_err(|_| HierarchyError::InvalidLength)?,
        ));
        let recipient = match tag[0] {
            1 => WrappingKind::Vault(VaultId(id)),
            2 => WrappingKind::Album(AlbumId(id)),
            3 => WrappingKind::Device(DeviceId(id)),
            _ => return Err(HierarchyError::InvalidLength),
        };
        Ok(Self {
            recipient,
            version,
            nonce: nonce
                .try_into()
                .map_err(|_| HierarchyError::InvalidLength)?,
            ciphertext: ciphertext.to_vec(),
        })
    }

    fn associated_data(recipient: &WrappingKind, version: WrappingVersion) -> Vec<u8> {
        let mut aad = Vec::new();
        aad.extend_from_slice(ENVELOPE_LABEL);
        push_context(&mut aad, recipient, version);
        aad
    }
}

/// Split the first `count` bytes off `bytes`, refusing to over-read.
fn split(bytes: &[u8], count: usize) -> Option<(&[u8], &[u8])> {
    (bytes.len() >= count).then(|| bytes.split_at(count))
}

/// Read one length-prefixed field, refusing a length the buffer cannot supply.
fn split_length_prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = split(bytes, 8)?;
    let length = usize::try_from(u64::from_be_bytes(length.try_into().ok()?)).ok()?;
    split(rest, length)
}

/// Every envelope that authorizes a context to read one ciphertext.
///
/// The same ciphertext, referenced by multiple authorized contexts: an object can
/// be readable from the owner's vault, from the album epoch it was uploaded under,
/// and from each member's device, all carrying the same key.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyGrant {
    contexts: BTreeMap<ContextRef, KeyEnvelope>,
}

impl KeyGrant {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the envelope for `wrapping`'s context, carrying `secret`.
    ///
    /// Issuing twice for one context replaces the entry rather than keeping two
    /// envelopes for one recipient, because a context with two answers leaves a
    /// reader unable to say which key the object is under.
    pub fn issue(
        &mut self,
        wrapping: &WrappingKey,
        secret: &[u8; KEY_LEN],
    ) -> Result<(), HierarchyError> {
        let envelope = KeyEnvelope::seal(wrapping, secret)?;
        self.contexts.insert(envelope.context(), envelope);
        Ok(())
    }

    /// Which contexts may read this ciphertext.
    pub fn contexts(&self) -> Vec<ContextRef> {
        self.contexts.keys().cloned().collect()
    }

    pub fn envelope(&self, context: &ContextRef) -> Option<&KeyEnvelope> {
        self.contexts.get(context)
    }

    /// Read the secret through one context's key.
    pub fn open(&self, wrapping: &WrappingKey) -> Result<[u8; KEY_LEN], HierarchyError> {
        let context = wrapping.context();
        self.contexts
            .get(context)
            .ok_or_else(|| HierarchyError::UnissuedContext(context.clone()))?
            .open_key(wrapping)
    }

    /// Move the entry for `from`'s context onto `to`.
    ///
    /// Used by a rotation: the object keeps its key, and only the context that
    /// reaches it changes.
    pub fn rewrap(&mut self, from: &WrappingKey, to: &WrappingKey) -> Result<(), HierarchyError> {
        let previous = from.context().clone();
        let envelope = self
            .contexts
            .get(&previous)
            .ok_or_else(|| HierarchyError::UnissuedContext(previous.clone()))?
            .clone();
        let rewrapped = envelope.rewrap(from, to)?;
        self.contexts.remove(&previous);
        self.contexts.insert(rewrapped.context(), rewrapped);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: WrappingVersion = WrappingVersion(1);
    const SECOND: WrappingVersion = WrappingVersion(2);

    fn root() -> AccountRoot {
        AccountRoot::from_passphrase(b"correct horse battery staple", b"0123456789ab")
            .expect("root from passphrase")
    }

    fn owner_device() -> DeviceKey {
        DeviceKey::generate(DeviceId("owner".into()), FIRST)
    }

    fn member_device() -> DeviceKey {
        DeviceKey::generate(DeviceId("member".into()), FIRST)
    }

    fn secret(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    fn keyring(owner: &DeviceKey, album: &AlbumId) -> AlbumKeyring {
        let epoch = WrappingKey::random(WrappingKind::Album(album.clone()), FIRST).unwrap();
        let endorsement = EpochEndorsement::sign(owner, album, &epoch, None);
        AlbumKeyring::create(owner, epoch, &endorsement).unwrap()
    }

    fn vault_key(root: &AccountRoot, name: &str) -> WrappingKey {
        WrappingKey::vault(root, &VaultId(name.into()), FIRST).unwrap()
    }

    fn epoch_key(keyring: &AlbumKeyring, version: WrappingVersion) -> WrappingKey {
        keyring.epoch(version).unwrap().key().clone()
    }

    #[test]
    fn a_passphrase_reproduces_its_vault_key_and_a_different_salt_does_not() {
        let again =
            AccountRoot::from_passphrase(b"correct horse battery staple", b"0123456789ab").unwrap();
        let other =
            AccountRoot::from_passphrase(b"correct horse battery staple", b"ba9876543210").unwrap();
        assert_eq!(
            vault_key(&root(), "camera").bytes,
            vault_key(&again, "camera").bytes,
            "the same passphrase must reopen the same vault"
        );
        assert_ne!(
            vault_key(&root(), "camera").bytes,
            vault_key(&other, "camera").bytes,
            "the salt is part of the derivation, not a formality"
        );
    }

    #[test]
    fn vault_keys_are_per_vault_and_never_equal_their_root() {
        let root = root();
        let camera = vault_key(&root, "camera");
        let scan = vault_key(&root, "scan");
        assert_ne!(camera.bytes, scan.bytes);
        assert_ne!(
            camera.bytes, root.bytes,
            "domain separation, not coincidence"
        );
        assert_eq!(
            camera.context(),
            &ContextRef {
                recipient: WrappingKind::Vault(VaultId("camera".into())),
                version: FIRST,
            }
        );
    }

    #[test]
    fn key_material_prints_redacted() {
        let root = root();
        let key = vault_key(&root, "camera");
        let hex = root
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        for rendered in [
            format!("{root:?}"),
            format!("{key:?}"),
            format!("{:?}", root.bytes),
        ] {
            assert!(
                !rendered.contains(&hex),
                "a Debug line is what a panic prints"
            );
        }
        assert!(format!("{root:?}").contains("<redacted>"));
        assert!(format!("{key:?}").contains("<redacted>"));
    }

    #[test]
    fn a_device_is_authorized_only_by_the_fingerprint_the_owner_observed() {
        let member = member_device();
        let wrong = DeviceKey::generate(DeviceId("attacker".into()), FIRST);
        let authorized =
            AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap();
        assert_eq!(authorized.confirmed_fingerprint(), member.fingerprint());
        assert_eq!(
            authorized.identity(),
            member.identity(),
            "the confirmed identity is the one carried forward"
        );
        assert_eq!(
            AuthorizedDevice::authorize(member.identity(), wrong.fingerprint()),
            Err(HierarchyError::FingerprintMismatch {
                device: DeviceId("member".into()),
                expected: member.fingerprint(),
                observed: wrong.fingerprint(),
            })
        );
    }

    #[test]
    fn substituting_either_public_key_changes_the_fingerprint() {
        let member = member_device();
        let substituted = DeviceIdentity {
            agreement_public: generate_x25519_keypair().1,
            ..member.identity().clone()
        };
        assert_ne!(member.fingerprint(), substituted.fingerprint());
        assert_eq!(
            AuthorizedDevice::authorize(&substituted, member.fingerprint()),
            Err(HierarchyError::FingerprintMismatch {
                device: DeviceId("member".into()),
                expected: substituted.fingerprint(),
                observed: member.fingerprint(),
            }),
            "a server that swaps a device key cannot be handed an epoch key"
        );

        let rotated = DeviceIdentity {
            version: SECOND,
            ..member.identity().clone()
        };
        assert_ne!(member.fingerprint(), rotated.fingerprint());

        let renamed = DeviceIdentity {
            id: DeviceId("other".into()),
            ..member.identity().clone()
        };
        assert_ne!(member.fingerprint(), renamed.fingerprint());
    }

    #[test]
    fn a_wrapped_key_reaches_the_authorized_device_and_nobody_else() {
        let owner = owner_device();
        let member = member_device();
        let authorized =
            AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap();
        let secret = secret(7);
        let wrapping = WrappingKey::for_device(&owner, &authorized, FIRST).unwrap();
        let envelope = KeyEnvelope::seal(&wrapping, &secret).unwrap();
        assert_eq!(envelope.version(), FIRST);
        assert_eq!(
            envelope.context(),
            ContextRef {
                recipient: WrappingKind::Device(DeviceId("member".into())),
                version: FIRST,
            }
        );

        let received = WrappingKey::from_agreement(&member, owner.identity(), FIRST).unwrap();
        assert_eq!(envelope.open_key(&received).unwrap(), secret);

        let outsider = DeviceKey::generate(DeviceId("outsider".into()), FIRST);
        let outsider_key = WrappingKey::from_agreement(&outsider, owner.identity(), FIRST).unwrap();
        assert_eq!(
            envelope.open_key(&outsider_key),
            Err(HierarchyError::WrappingMismatch {
                envelope: envelope.context(),
                key: outsider_key.context().clone(),
            })
        );
    }

    #[test]
    fn agreement_derives_the_same_key_from_either_side() {
        let owner = owner_device();
        let member = member_device();
        let owner_authorized =
            AuthorizedDevice::authorize(owner.identity(), owner.fingerprint()).unwrap();
        // The member granting to the owner, and the owner reaching the same pair.
        let granted = WrappingKey::for_device(&member, &owner_authorized, FIRST).unwrap();
        let mirrored = WrappingKey::from_agreement(&owner, member.identity(), FIRST).unwrap();
        assert_eq!(granted.bytes, mirrored.bytes);
        assert_eq!(granted.context(), mirrored.context());
        assert_eq!(
            WrappingKey::for_device(
                &owner,
                &AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap(),
                FIRST
            )
            .unwrap()
            .bytes,
            WrappingKey::from_agreement(&member, owner.identity(), FIRST)
                .unwrap()
                .bytes,
            "and in the other direction too"
        );
    }

    #[test]
    fn a_device_key_rotation_changes_the_agreement_key() {
        let owner = owner_device();
        let member = member_device();
        let authorized =
            AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap();
        let first = WrappingKey::for_device(&owner, &authorized, FIRST).unwrap();
        let rotated_member = DeviceKey::generate(DeviceId("member".into()), SECOND);
        let rotated_authorized =
            AuthorizedDevice::authorize(rotated_member.identity(), rotated_member.fingerprint())
                .unwrap();
        let second = WrappingKey::for_device(&owner, &rotated_authorized, SECOND).unwrap();
        assert_ne!(first.bytes, second.bytes, "a version is not a label");
    }

    #[test]
    fn an_envelope_cannot_claim_a_version_its_recipient_identity_does_not_have() {
        let owner = owner_device();
        let member = member_device();
        let authorized =
            AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap();
        let mismatch = Err(HierarchyError::VersionMismatch {
            expected: FIRST,
            found: SECOND,
        });
        assert_eq!(
            WrappingKey::for_device(&owner, &authorized, SECOND).map(|key| key.bytes),
            mismatch,
            "a grantor holding a stale authorization cannot label a key with a newer version"
        );
        assert_eq!(
            WrappingKey::from_agreement(&member, owner.identity(), SECOND).map(|key| key.bytes),
            mismatch
        );
    }

    #[test]
    fn an_album_binds_the_owner_that_created_it() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let keyring = keyring(&owner, &album);
        assert_eq!(keyring.owner(), owner.identity());
        assert_eq!(keyring.album(), &album);
        assert_eq!(keyring.versions(), vec![FIRST]);
        assert_eq!(keyring.next_version(), SECOND);
        assert_eq!(
            keyring.current().unwrap().attested_by(),
            owner.identity().id()
        );
    }

    #[test]
    fn an_epoch_key_must_belong_to_the_album_being_created() {
        let owner = owner_device();
        let foreign =
            WrappingKey::random(WrappingKind::Vault(VaultId("camera".into())), FIRST).unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &AlbumId("family".into()), &foreign, None);
        assert_eq!(
            AlbumKeyring::create(&owner, foreign, &endorsement),
            Err(HierarchyError::WrappingMismatch {
                envelope: endorsement.context(),
                key: ContextRef {
                    recipient: WrappingKind::Vault(VaultId("camera".into())),
                    version: FIRST,
                },
            })
        );
    }

    #[test]
    fn only_the_bound_owner_can_rotate_an_epoch() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let impostor = member_device();
        let epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&impostor, &album, &epoch, keyring.highest());
        assert_eq!(
            keyring.rotate(epoch, &endorsement),
            Err(HierarchyError::NotKeyOwner {
                album: album.clone(),
                bound: DeviceId("owner".into()),
                claimed: DeviceId("member".into()),
            })
        );
        assert_eq!(keyring.versions(), vec![FIRST], "nothing was recorded");
    }

    #[test]
    fn a_tampered_endorsement_is_rejected() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let epoch = keyring.new_epoch_key().unwrap();
        let mut endorsement = EpochEndorsement::sign(&owner, &album, &epoch, keyring.highest());
        endorsement.signature[0] ^= 1;
        assert_eq!(
            keyring.rotate(epoch, &endorsement),
            Err(HierarchyError::AuthenticationFailed)
        );
        assert_eq!(keyring.versions(), vec![FIRST]);
    }

    #[test]
    fn a_membership_change_rotates_to_a_fresh_independent_epoch() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let first = epoch_key(&keyring, FIRST);
        let epoch = keyring.new_epoch_key().unwrap();
        let expected = epoch.context().clone();
        let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, keyring.highest());
        let recorded = keyring.rotate(epoch, &endorsement).unwrap();
        assert_eq!(recorded.attested_by(), owner.identity().id());
        let rotated = (recorded.key().bytes, recorded.key().context().clone());

        assert_eq!(keyring.versions(), vec![FIRST, SECOND]);
        assert_ne!(first.bytes, rotated.0, "a rotation is not a derivation");
        assert_eq!(rotated.1, expected);
        assert_eq!(keyring.current().unwrap().key().context(), &expected);
        // Prospective revocation: the old epoch survives the rotation, so content
        // already granted under it stays recoverable for everyone who could read it.
        assert!(keyring.epoch(FIRST).is_some());
    }

    #[test]
    fn two_rotations_from_the_same_state_make_different_keys() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut first = keyring(&owner, &album);
        let mut second = keyring(&owner, &album);
        for ring in [&mut first, &mut second] {
            let epoch = ring.new_epoch_key().unwrap();
            let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, ring.highest());
            ring.rotate(epoch, &endorsement).unwrap();
        }
        assert_ne!(
            first.epoch(SECOND).unwrap().key().bytes,
            second.epoch(SECOND).unwrap().key().bytes,
            "epoch keys come from the operating system, not from the album or the version"
        );
    }

    #[test]
    fn an_endorsement_for_a_stale_or_skipped_version_is_refused() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);

        // Skipping ahead: an endorsement names v3 while v2 is next.
        let skip =
            WrappingKey::random(WrappingKind::Album(album.clone()), WrappingVersion(3)).unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &skip, keyring.highest());
        assert_eq!(
            keyring.rotate(skip, &endorsement),
            Err(HierarchyError::VersionMismatch {
                expected: SECOND,
                found: WrappingVersion(3),
            })
        );
        assert_eq!(keyring.versions(), vec![FIRST]);

        // Stale replay: once the album has moved on, the endorsement that
        // installed v2 cannot install a second v2.
        let epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, keyring.highest());
        keyring.rotate(epoch.clone(), &endorsement).unwrap();
        assert_eq!(
            keyring.rotate(epoch, &endorsement),
            Err(HierarchyError::VersionMismatch {
                expected: WrappingVersion(3),
                found: SECOND,
            })
        );
        assert_eq!(keyring.versions(), vec![FIRST, SECOND]);
    }

    #[test]
    fn a_genesis_endorsement_that_names_a_previous_version_is_refused() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let epoch = WrappingKey::random(WrappingKind::Album(album.clone()), FIRST).unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, Some(FIRST));
        assert_eq!(
            AlbumKeyring::create(&owner, epoch, &endorsement),
            Err(HierarchyError::VersionMismatch {
                expected: FIRST,
                found: FIRST,
            })
        );
    }

    #[test]
    fn an_endorsement_cannot_install_a_different_key_under_the_same_version() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, keyring.highest());
        let swapped = keyring.new_epoch_key().unwrap();
        assert_eq!(
            keyring.rotate(swapped, &endorsement),
            Err(HierarchyError::AuthenticationFailed),
            "the endorsement binds one exact key"
        );
        assert_eq!(keyring.versions(), vec![FIRST]);
    }

    #[test]
    fn an_endorsement_does_not_transfer_across_albums() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let other = AlbumId("work".into());
        let epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &other, &epoch, keyring.highest());
        assert_eq!(
            keyring.rotate(epoch, &endorsement),
            Err(HierarchyError::NotKeyOwner {
                album: album.clone(),
                bound: DeviceId("owner".into()),
                claimed: DeviceId("owner".into()),
            }),
            "the signer is the bound owner, but the endorsement is for another album"
        );
        assert_eq!(keyring.versions(), vec![FIRST]);
    }

    #[test]
    fn creating_an_album_at_the_wrong_version_is_refused() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let epoch = WrappingKey::random(WrappingKind::Album(album.clone()), SECOND).unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &epoch, None);
        assert_eq!(
            AlbumKeyring::create(&owner, epoch, &endorsement),
            Err(HierarchyError::VersionMismatch {
                expected: FIRST,
                found: SECOND,
            })
        );
    }

    #[test]
    fn an_envelope_round_trips_and_carries_no_key_material() {
        let vault = vault_key(&root(), "camera");
        let secret = secret(3);
        let envelope = KeyEnvelope::seal(&vault, &secret).unwrap();
        assert_eq!(envelope.open_key(&vault).unwrap(), secret);
        assert_eq!(envelope.ciphertext_len(), KEY_LEN + crypto::TAG_LEN);
        let encoded = envelope.to_bytes();
        // The stored form is opaque to whoever relays it: no key bytes in it.
        let key_hex = vault
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let encoded_hex = encoded
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(!encoded_hex.contains(&key_hex));
        assert_eq!(KeyEnvelope::from_bytes(&encoded).unwrap(), envelope);
    }

    #[test]
    fn a_tampered_envelope_is_rejected() {
        let vault = vault_key(&root(), "camera");
        let envelope = KeyEnvelope::seal(&vault, &secret(4)).unwrap();

        let mut flipped = envelope.clone();
        flipped.ciphertext[0] ^= 1;
        assert_eq!(
            flipped.open(&vault),
            Err(HierarchyError::AuthenticationFailed)
        );

        let mut short = envelope.clone();
        short.ciphertext.truncate(crypto::TAG_LEN - 1);
        assert_eq!(short.open(&vault), Err(HierarchyError::InvalidLength));

        // The recorded context is authenticated data, so downgrading the version
        // field destroys the tag instead of quietly re-keying the object.
        let mut downgraded = envelope.clone();
        downgraded.version = WrappingVersion(0);
        assert_eq!(
            downgraded.open(&vault),
            Err(HierarchyError::WrappingMismatch {
                envelope: downgraded.context(),
                key: vault.context().clone(),
            })
        );
        assert!(matches!(
            KeyEnvelope::from_bytes(&downgraded.to_bytes()).and_then(|parsed| parsed.open(&vault)),
            Err(HierarchyError::WrappingMismatch { .. })
        ));
    }

    #[test]
    fn a_malformed_envelope_is_refused_without_panicking() {
        let vault = vault_key(&root(), "camera");
        let encoded = KeyEnvelope::seal(&vault, &secret(5)).unwrap().to_bytes();
        assert!(KeyEnvelope::from_bytes(&encoded[..encoded.len() - 1]).is_err());
        assert!(KeyEnvelope::from_bytes(&encoded[..8]).is_err());
        assert!(KeyEnvelope::from_bytes(&[]).is_err());
        assert!(KeyEnvelope::from_bytes(&[9]).is_err());
        let mut extended = encoded.clone();
        extended.push(0);
        assert!(KeyEnvelope::from_bytes(&extended).is_err());
        let mut unknown_format = encoded;
        unknown_format[0] = 2;
        assert_eq!(
            KeyEnvelope::from_bytes(&unknown_format),
            Err(HierarchyError::InvalidLength)
        );
    }

    #[test]
    fn an_envelope_cannot_be_moved_to_another_album_epoch() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let keyring = keyring(&owner, &album);
        let envelope = KeyEnvelope::seal(&epoch_key(&keyring, FIRST), &secret(5)).unwrap();
        let later = WrappingKey::random(WrappingKind::Album(album.clone()), SECOND).unwrap();
        assert_eq!(
            envelope.open(&later),
            Err(HierarchyError::WrappingMismatch {
                envelope: envelope.context(),
                key: later.context().clone(),
            })
        );
    }

    #[test]
    fn an_envelope_relabelled_to_another_album_does_not_open() {
        let owner = owner_device();
        let family = keyring(&owner, &AlbumId("family".into()));
        let work = keyring(&owner, &AlbumId("work".into()));
        let envelope = KeyEnvelope::seal(&epoch_key(&family, FIRST), &secret(6)).unwrap();
        // Same recipient kind and version, a different album id: only the tag and
        // the key differ, and the tag must notice.
        let relabelled = KeyEnvelope {
            ciphertext: envelope.ciphertext.clone(),
            nonce: envelope.nonce,
            version: envelope.version,
            recipient: WrappingKind::Album(AlbumId("work".into())),
        };
        assert_eq!(relabelled.version(), FIRST);
        assert_eq!(
            relabelled.open(&epoch_key(&work, FIRST)),
            Err(HierarchyError::AuthenticationFailed)
        );
    }

    #[test]
    fn rewrapping_records_the_new_version_and_retires_the_old_context() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let mut keyring = keyring(&owner, &album);
        let old_epoch = epoch_key(&keyring, FIRST);
        let envelope = KeyEnvelope::seal(&old_epoch, &secret(8)).unwrap();

        let new_epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &new_epoch, keyring.highest());
        keyring.rotate(new_epoch.clone(), &endorsement).unwrap();
        let rewrapped = envelope.rewrap(&old_epoch, &new_epoch).unwrap();

        assert_eq!(rewrapped.version(), SECOND);
        assert_eq!(rewrapped.open_key(&new_epoch).unwrap(), secret(8));
        assert_eq!(
            rewrapped.open(&old_epoch),
            Err(HierarchyError::WrappingMismatch {
                envelope: rewrapped.context(),
                key: old_epoch.context().clone(),
            })
        );
        // One key, two wrappings: the payload length is the object's key plus the
        // tag, unchanged by rotation.
        assert_ne!(envelope.ciphertext, rewrapped.ciphertext);
        assert_eq!(rewrapped.ciphertext_len(), envelope.ciphertext_len());
    }

    #[test]
    fn one_ciphertext_is_readable_from_every_authorized_context() {
        let owner = owner_device();
        let root = root();
        let member = member_device();
        let authorized =
            AuthorizedDevice::authorize(member.identity(), member.fingerprint()).unwrap();
        let vault = vault_key(&root, "camera");
        let epoch = epoch_key(&keyring(&owner, &AlbumId("family".into())), FIRST);
        let device = WrappingKey::for_device(&owner, &authorized, FIRST).unwrap();
        let secret = secret(9);

        let mut grant = KeyGrant::new();
        for wrapping in [&vault, &epoch, &device] {
            grant.issue(wrapping, &secret).unwrap();
        }
        assert_eq!(grant.contexts().len(), 3, "one ciphertext, three contexts");
        for wrapping in [&vault, &epoch, &device] {
            assert_eq!(grant.open(wrapping).unwrap(), secret);
        }

        let outsider = DeviceKey::generate(DeviceId("outsider".into()), FIRST);
        let outsider_key = WrappingKey::from_agreement(&outsider, owner.identity(), FIRST).unwrap();
        assert_eq!(
            grant.open(&outsider_key),
            Err(HierarchyError::UnissuedContext(
                outsider_key.context().clone()
            )),
            "a device that was never granted the object gets an answer, not a silent empty one"
        );
    }

    #[test]
    fn a_rotation_moves_a_grant_without_touching_the_other_contexts() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let vault = vault_key(&root(), "camera");
        let mut keyring = keyring(&owner, &album);
        let old_epoch = epoch_key(&keyring, FIRST);
        let secret = secret(11);

        let mut grant = KeyGrant::new();
        grant.issue(&vault, &secret).unwrap();
        grant.issue(&old_epoch, &secret).unwrap();

        let new_epoch = keyring.new_epoch_key().unwrap();
        let endorsement = EpochEndorsement::sign(&owner, &album, &new_epoch, keyring.highest());
        keyring.rotate(new_epoch.clone(), &endorsement).unwrap();
        grant.rewrap(&old_epoch, &new_epoch).unwrap();

        assert_eq!(grant.contexts().len(), 2);
        assert!(
            !grant.contexts().contains(old_epoch.context()),
            "the retired epoch no longer reaches the object"
        );
        assert_eq!(grant.open(&new_epoch).unwrap(), secret);
        assert_eq!(grant.open(&vault).unwrap(), secret);
        assert_eq!(
            grant.open(&old_epoch),
            Err(HierarchyError::UnissuedContext(old_epoch.context().clone()))
        );
    }

    #[test]
    fn rewrapping_a_grant_that_does_not_hold_the_context_reports_it() {
        let owner = owner_device();
        let album = AlbumId("family".into());
        let keyring = keyring(&owner, &album);
        let unused = WrappingKey::random(WrappingKind::Album(album.clone()), SECOND).unwrap();
        let mut grant = KeyGrant::new();
        grant
            .issue(&epoch_key(&keyring, FIRST), &secret(12))
            .unwrap();
        assert_eq!(
            grant.rewrap(&unused, &epoch_key(&keyring, FIRST)),
            Err(HierarchyError::UnissuedContext(unused.context().clone()))
        );
        assert_eq!(
            grant.contexts(),
            vec![epoch_key(&keyring, FIRST).context().clone()]
        );
    }

    #[test]
    fn issuing_the_same_context_twice_keeps_one_answer() {
        let owner = owner_device();
        let epoch = epoch_key(&keyring(&owner, &AlbumId("family".into())), FIRST);
        let mut grant = KeyGrant::new();
        grant.issue(&epoch, &secret(13)).unwrap();
        grant.issue(&epoch, &secret(14)).unwrap();
        assert_eq!(grant.contexts().len(), 1);
        assert_eq!(grant.open(&epoch).unwrap(), secret(14));
    }

    #[test]
    fn fresh_keys_never_repeat_and_never_come_out_all_zero() {
        let album = AlbumId("family".into());
        let mut drawn = Vec::new();
        for version in 1..=8 {
            let key =
                WrappingKey::random(WrappingKind::Album(album.clone()), WrappingVersion(version))
                    .unwrap();
            assert_ne!(key.bytes, [0u8; KEY_LEN]);
            drawn.push(key.bytes);
        }
        for (index, key) in drawn.iter().enumerate() {
            assert!(
                !drawn[index + 1..].contains(key),
                "two draws from the same context collided"
            );
        }
    }

    #[test]
    fn a_vault_key_and_an_epoch_key_of_the_same_name_are_not_interchangeable() {
        let owner = owner_device();
        let root = root();
        let vault = vault_key(&root, "same");
        let epoch = epoch_key(&keyring(&owner, &AlbumId("same".into())), FIRST);
        let envelope = KeyEnvelope::seal(&vault, &secret(15)).unwrap();
        assert_eq!(
            envelope.open(&epoch),
            Err(HierarchyError::WrappingMismatch {
                envelope: envelope.context(),
                key: epoch.context().clone(),
            })
        );
    }

    #[test]
    fn a_short_salt_never_stretches_a_passphrase() {
        let refused = AccountRoot::from_passphrase(b"password", b"tooshor");
        assert!(
            matches!(refused, Err(HierarchyError::InvalidLength)),
            "Argon2id needs at least 8 bytes of salt, and a root is never compared"
        );
    }
}
