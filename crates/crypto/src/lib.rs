//! Vetted cryptographic primitives for Ukiyo.
//!
//! Every operation delegates to an established, audited implementation, so this
//! crate contains no custom cryptography. The primitives follow the candidates
//! named in `docs/architecture/security-architecture.md`: Argon2id, HKDF-SHA256,
//! XChaCha20-Poly1305, Ed25519, X25519 and SHA-256. Device key wrapping uses
//! HPKE (RFC 9180) in the one ciphersuite [ADR-0008] accepted. Keys are byte
//! arrays rather than the underlying crates' types so the interface stays stable
//! when an implementation is replaced.
//!
//! [ADR-0008]: https://github.com/ukiyo-p/ukiyo/blob/main/docs/decisions/ADR-0008-hpke-device-key-wrapping.md
use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload, generic_array::GenericArray};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{Deserializable, Serializable};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};
use signature::Signer;
use x25519_dalek::{PublicKey, StaticSecret};

/// Length in bytes of a 256-bit key, a derived key, and a SHA-256 digest.
pub const KEY_LEN: usize = 32;
/// Length in bytes of an XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;
/// Length in bytes of an Argon2id salt.
pub const SALT_LEN: usize = 16;
/// Length in bytes of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// Length in bytes of the Poly1305 tag appended to a ciphertext.
pub const TAG_LEN: usize = 16;

/// Argon2id memory cost in KiB, the current OWASP recommendation for passwords.
const ARGON2ID_M_COST: u32 = 19_456;
/// Argon2id iteration count.
const ARGON2ID_T_COST: u32 = 2;
/// Argon2id degree of parallelism.
const ARGON2ID_P_COST: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// A key was not a valid curve point, or a primitive rejected the key length.
    InvalidKey,
    /// Authentication failed, so the plaintext or signature is not trustworthy.
    AuthenticationFailed,
    /// A length was outside the range the primitive supports.
    InvalidLength,
    /// The peer's public key contributes no entropy, so it yields no secret.
    NonContributoryKeyAgreement,
    /// The randomness source could not supply bytes, so no key was generated.
    RandomnessUnavailable,
}

/// Cryptographically secure random bytes from the operating system.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// A fresh XChaCha20-Poly1305 nonce. Never reuse a nonce under the same key.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    random_bytes()
}

/// A fresh Argon2id salt.
pub fn generate_salt() -> [u8; SALT_LEN] {
    random_bytes()
}

/// A per-object data encryption key: [`KEY_LEN`] bytes, used directly as an
/// XChaCha20-Poly1305 key.
///
/// This is the generation contract the PRD's Security section requires
/// ("per-object random DEKs"), and the tests in this module pin each rule:
///
/// - **One key per object, single use.** A DEK is never shared between two
///   objects and never reused when an object is re-encrypted.
///   [`seal_object`](Self::seal_object) takes the key by value, so using it a
///   second time does not compile, and no public accessor returns the bytes, so
///   they cannot be fed to [`seal`] for another object either. A new revision
///   takes a new key from [`generate`](Self::generate).
/// - **Randomness only, never derivation.** A DEK comes from the operating
///   system source behind [`random_bytes`]. It is not derived from a password,
///   an account key, an album key or another DEK, because
///   `security-architecture.md` requires fresh keys to be generated
///   independently: a derivation path would let whoever holds the parent
///   recover every key below it.
/// - **No caller input.** [`generate`](Self::generate) takes no argument, so
///   there is no seed to supply, nothing to replay, and no way to ask for a
///   particular key. There is no constructor from bytes, and the type is
///   neither `Clone` nor `Copy`.
/// - **Fails closed.** When the randomness source cannot fill a key, or reports
///   success with all-zero output, generation reports
///   [`CryptoError::RandomnessUnavailable`] and no key exists. A partially
///   filled or all-zero buffer is never handed out as a DEK.
///
/// Unlike [`random_bytes`], generation reports a source failure instead of
/// panicking: a client that cannot make a key has to refuse the upload it was
/// about to encrypt, not abort.
///
/// **Wrapping is deferred to #17.** Client-side key wrapping (a versioned
/// envelope under a vault or album key) is not part of this type yet. Because
/// [`seal_object`](Self::seal_object) consumes the key and returns only
/// ciphertext, a DEK sealed through it cannot be wrapped until #17 lands and
/// adds its own crate-internal path to the key bytes.
///
/// **Not guaranteed here.** Nothing sanitizes the bytes when a DEK is dropped.
/// Zeroing key memory needs a zeroizing dependency this crate does not have.
pub struct DataEncryptionKey {
    bytes: [u8; KEY_LEN],
}

impl DataEncryptionKey {
    /// A fresh DEK from the operating system's randomness source.
    ///
    /// Call this once per object, and again for every revision of it.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_from_source(&mut OsRng)
    }

    /// Fill a new key from `source`, or report that the source failed.
    ///
    /// Private, and bounded to [`CryptoRng`]: a generator a caller chose would
    /// be the seed input the contract forbids, and a non-cryptographic one
    /// would not produce a key.
    fn generate_from_source<R>(source: &mut R) -> Result<Self, CryptoError>
    where
        R: RngCore + CryptoRng,
    {
        let mut bytes = [0u8; KEY_LEN];
        source
            .try_fill_bytes(&mut bytes)
            .map_err(|_| CryptoError::RandomnessUnavailable)?;
        // A source that reports success without supplying entropy would make
        // the publicly known zero key a DEK. A genuine all-zero draw has
        // probability 2^-256, so rejecting it costs nothing.
        if bytes == [0u8; KEY_LEN] {
            return Err(CryptoError::RandomnessUnavailable);
        }
        Ok(Self { bytes })
    }

    /// Encrypt one object under this key, consuming it.
    ///
    /// The key is taken by value, so a second object, or a second revision of
    /// the same object, cannot be sealed with it: the compiler rejects any
    /// further use. Generate a new key for each.
    ///
    /// Returns only the ciphertext, never key material. Use a fresh
    /// [`generate_nonce`] per call; [`seal`] documents the output layout.
    ///
    /// ```compile_fail,E0382
    /// use crypto::{generate_nonce, DataEncryptionKey};
    ///
    /// let key = DataEncryptionKey::generate().unwrap();
    /// let nonce = generate_nonce();
    /// let first = key.seal_object(&nonce, b"first object", b"object-1");
    /// // `key` was moved by the call above: reuse does not compile.
    /// let second = key.seal_object(&nonce, b"second object", b"object-2");
    /// ```
    pub fn seal_object(
        self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        seal(&self.bytes, nonce, plaintext, associated_data)
    }

    /// The key bytes, crate-private: no caller outside this crate can read a
    /// DEK, so none can feed the same bytes to [`seal`] for several objects.
    ///
    /// Unused outside tests until #17 adds wrapping.
    #[allow(dead_code)]
    pub(crate) fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for DataEncryptionKey {
    /// Redacted on purpose. `Debug` is what a log line, a panic message and a
    /// failed assertion print, and any of those would disclose the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DataEncryptionKey(<redacted>)")
    }
}

/// Derive a 256-bit key from a low-entropy password with Argon2id.
///
/// The salt must be at least 8 bytes; [`generate_salt`] is the intended source.
pub fn derive_key_from_password(
    password: &[u8],
    salt: &[u8],
) -> Result<[u8; KEY_LEN], CryptoError> {
    if salt.len() < 8 {
        return Err(CryptoError::InvalidLength);
    }
    let params = Params::new(
        ARGON2ID_M_COST,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidLength)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| CryptoError::InvalidLength)?;
    Ok(key)
}

/// Derive key material from existing key bytes with HKDF-SHA256.
///
/// `info` binds the output to its purpose, so subkeys derived for different
/// uses never collide. `okm` may be at most `255 * KEY_LEN` bytes.
pub fn derive_subkey(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), CryptoError> {
    if okm.len() > 255 * KEY_LEN {
        return Err(CryptoError::InvalidLength);
    }
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, okm)
        .map_err(|_| CryptoError::InvalidLength)
}

/// SHA-256 digest of arbitrary data.
pub fn sha256(data: &[u8]) -> [u8; KEY_LEN] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Encrypt and authenticate `plaintext`, binding `associated_data` to the tag.
///
/// The ciphertext is [`TAG_LEN`] bytes longer than the plaintext.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    cipher
        .encrypt(
            GenericArray::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::InvalidLength)
}

/// Decrypt and authenticate a ciphertext produced by [`seal`].
///
/// Any change to the ciphertext, the associated data, the key, or the nonce is
/// reported as [`CryptoError::AuthenticationFailed`] and yields no plaintext.
/// A ciphertext shorter than the Poly1305 tag is [`CryptoError::InvalidLength`]
/// (it cannot be a well-formed seal output, so no authentication is attempted).
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    cipher
        .decrypt(
            GenericArray::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// A fresh Ed25519 signing key and its verifying key.
pub fn generate_ed25519_keypair() -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let signing_key = SigningKey::from_bytes(&random_bytes());
    (
        signing_key.to_bytes(),
        signing_key.verifying_key().to_bytes(),
    )
}

/// The verifying key that corresponds to an Ed25519 signing key.
pub fn ed25519_verifying_key(signing_key: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    SigningKey::from_bytes(signing_key)
        .verifying_key()
        .to_bytes()
}

/// Sign a message with Ed25519.
pub fn sign(signing_key: &[u8; KEY_LEN], message: &[u8]) -> [u8; SIGNATURE_LEN] {
    SigningKey::from_bytes(signing_key).sign(message).to_bytes()
}

/// Verify an Ed25519 signature, rejecting non-canonical encodings.
pub fn verify(
    verifying_key: &[u8; KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(verifying_key).map_err(|_| CryptoError::InvalidKey)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// A fresh X25519 key agreement secret and its public key.
pub fn generate_x25519_keypair() -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let secret = StaticSecret::from(random_bytes());
    (secret.to_bytes(), PublicKey::from(&secret).to_bytes())
}

/// The public key that corresponds to an X25519 secret.
pub fn x25519_public_key(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Derive the shared secret two X25519 key pairs agree on.
///
/// A low-order peer public key contributes no entropy, so it is rejected rather
/// than allowed to produce a predictable shared secret.
pub fn x25519_shared_secret(
    secret: &[u8; KEY_LEN],
    their_public: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*their_public));
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryKeyAgreement);
    }
    Ok(shared.to_bytes())
}

/// The KEM ADR-0008 selects: `KEM_X25519_HKDF_SHA256` (0x0020).
type HpkeKem = hpke::kem::X25519HkdfSha256;
/// The KDF ADR-0008 selects: `KDF_HKDF_SHA256` (0x0001).
type HpkeKdf = hpke::kdf::HkdfSha256;
/// The AEAD slot ADR-0008 selects: `AEAD_EXPORT_ONLY` (0xFFFF). HPKE seals
/// nothing here; the envelope payload stays XChaCha20-Poly1305 under [`seal`]
/// and [`open`], with its 24-byte nonce and its existing additional data.
type HpkeAead = hpke::aead::ExportOnlyAead;

/// HPKE's sender context for this ciphersuite: the key schedule's exporter
/// secret, and nothing that can seal.
type HpkeSender = hpke::aead::AeadCtxS<HpkeAead, HpkeKdf, HpkeKem>;
/// HPKE's receiver context for this ciphersuite.
type HpkeReceiver = hpke::aead::AeadCtxR<HpkeAead, HpkeKdf, HpkeKem>;

/// Reports an HPKE failure with the variant this crate already uses for it.
///
/// A failed encapsulation or decapsulation is the same event
/// [`x25519_shared_secret`] reports: the peer point contributed no entropy.
fn from_hpke(error: hpke::HpkeError) -> CryptoError {
    match error {
        hpke::HpkeError::EncapError | hpke::HpkeError::DecapError => {
            CryptoError::NonContributoryKeyAgreement
        }
        hpke::HpkeError::IncorrectInputLength(..) | hpke::HpkeError::KdfOutputTooLong => {
            CryptoError::InvalidLength
        }
        _ => CryptoError::InvalidKey,
    }
}

/// One fresh HPKE ephemeral agreement toward one recipient, for one envelope.
///
/// This is the primitive ADR-0008 exists to add. The wrapping key it exports is
/// `Export(secret, label, 32)` over a key schedule built from an ephemeral
/// X25519 secret that belongs to nothing but this one envelope, so stealing a
/// device's long-term agreement key later does not reveal what was wrapped
/// today. The static-static agreement in [`x25519_shared_secret`] has no such
/// property; that is the difference, and it costs 32 transmitted bytes.
///
/// The contract, and where each part comes from:
///
/// - **Randomness only.** [`to_recipient`](Self::to_recipient) is the only way
///   to build one, and it draws the ephemeral secret from the CSPRNG. There is
///   no constructor from bytes and no seed parameter, because a caller-chosen
///   ephemeral is the one input that would undo the forward-secrecy purchase:
///   a sender who can replay an ephemeral can replay the key it exports.
/// - **Single use.** The ephemeral secret is created, consumed by `SetupBaseS`
///   and dropped inside [`to_recipient`](Self::to_recipient); what survives in
///   this type is the derived exporter secret, never the scalar itself. The
///   underlying key type is zeroize-on-drop, so the scalar is erased at that
///   point rather than left in freed memory.
/// - **One per envelope, never one per grant.** A `KeyGrant` that seals one
///   secret for several authorized devices builds one of these per envelope,
///   not one reused across the fan-out. Reuse leaks nothing about the secret,
///   but the ephemeral public value travels in the clear, so reusing it hands
///   anyone who reads the catalog a handle that links the whole fan-out to one
///   operation (ADR-0008 section 2).
/// - **Base mode only, and that is not an oversight.** Authenticated and PSK
///   modes are deliberately unreachable. `mode_auth` folds `DH(sk_s, pk_r)`
///   into the shared secret, so an adversary who later steals the sender's
///   long-term key can recompute that term from the recorded ephemeral public
///   value and recover the key - the exact exposure ADR-0008 removes. PSK modes
///   need a secret shared with the server, which `metadata-exposure.md` does not
///   trust for confidentiality.
/// - **No post-quantum hybrid, yet.** ADR-0008 section 4 defers ML-KEM on measured
///   size and maturity cost, with a named re-entry trigger: before
///   `PROTOCOL_VERSION` and `CryptoSuite` freeze at 1.0.0, or on any revision of
///   `docs/threat-model/threat-model.md` that puts a cryptographically relevant
///   quantum adversary in scope. `CryptoSuite` is the field that would say so.
///
/// The recipient side is [`receive_wrapping_key`], which needs only the
/// recipient's long-term agreement key and the ephemeral public value this type
/// hands back.
///
/// **Not decided here.** ADR-0008 leaves the crate boundary for wrapping policy
/// to #17: this type adds a key schedule and an export, and changes no envelope
/// format and no `WrappingKey` constructor.
pub struct EphemeralAgreement {
    ephemeral_public: [u8; KEY_LEN],
    sender: HpkeSender,
}

impl EphemeralAgreement {
    /// Runs `SetupBaseS` toward `recipient_public`, binding `context` as HPKE's
    /// `info`.
    ///
    /// `context` is the recipient context ADR-0008 names - wrapping kind,
    /// identifier, wrapping version - so the exported key is bound to the same
    /// bytes the envelope's additional authenticated data already names. It is
    /// not secret. A change to it yields a different key, which is what stops a
    /// ciphertext produced for one context from opening under another.
    ///
    /// A low-order `recipient_public` contributes no entropy to the shared
    /// secret, so it is reported as
    /// [`CryptoError::NonContributoryKeyAgreement`] and no agreement exists.
    pub fn to_recipient(
        recipient_public: &[u8; KEY_LEN],
        context: &[u8],
    ) -> Result<Self, CryptoError> {
        let recipient = <HpkeKem as hpke::Kem>::PublicKey::from_bytes(recipient_public.as_slice())
            .map_err(from_hpke)?;
        let base_mode: hpke::OpModeS<'_, HpkeKem> = hpke::OpModeS::Base;
        let (encapped, sender) = hpke::setup_sender::<HpkeAead, HpkeKdf, HpkeKem, _>(
            &base_mode, &recipient, context, &mut OsRng,
        )
        .map_err(from_hpke)?;

        let mut ephemeral_public = [0u8; KEY_LEN];
        <HpkeKem as hpke::Kem>::EncappedKey::write_exact(&encapped, &mut ephemeral_public);
        Ok(Self {
            ephemeral_public,
            sender,
        })
    }

    /// The 32-byte ephemeral public value (`enc` in RFC 9180) the envelope
    /// transmits ahead of the nonce. Public by design; the recipient needs it
    /// and nobody else learns anything from it.
    pub fn ephemeral_public(&self) -> &[u8; KEY_LEN] {
        &self.ephemeral_public
    }

    /// The 32-byte wrapping key HPKE's `Export` produces for `label`.
    ///
    /// `label` separates several exports of one key schedule. ADR-0008 section 2
    /// gives an agreement exactly one envelope, so one label per agreement is
    /// the normal case; passing the recipient context here as well as to
    /// [`to_recipient`](Self::to_recipient) would bind it twice for no gain.
    ///
    /// The result is caller-owned bytes, so treat it as key material: this
    /// crate cannot zero an array it has handed out, which is the same limit
    /// [`DataEncryptionKey`] records against itself.
    pub fn export(&self, label: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {
        let mut key = [0u8; KEY_LEN];
        self.sender.export(label, &mut key).map_err(from_hpke)?;
        Ok(key)
    }
}

impl fmt::Debug for EphemeralAgreement {
    /// Redacted on purpose. The exporter secret inside is key material, and
    /// `Debug` is what a log line, a panic message and a failed assertion
    /// print. The ephemeral public value is not secret, but showing it here
    /// would invite showing the exporter secret alongside it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EphemeralAgreement(<redacted>)")
    }
}

/// Recomputes the wrapping key [`EphemeralAgreement::export`] produced.
///
/// The receiving side needs the recipient's long-term agreement key, the
/// ephemeral public value the envelope carried, and the same `context` and
/// `label` the sender used. It never needs, and cannot be given, the sender's
/// ephemeral secret - that is the property ADR-0008 bought.
///
/// A mismatched `context` or `label` is not an error here: HPKE's key schedule
/// derives a different key from it silently. The envelope's own AEAD tag is what
/// turns that into a refusal, which is why the context belongs in the
/// additional authenticated data as well.
pub fn receive_wrapping_key(
    recipient_secret: &[u8; KEY_LEN],
    ephemeral_public: &[u8; KEY_LEN],
    context: &[u8],
    label: &[u8],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let secret = <HpkeKem as hpke::Kem>::PrivateKey::from_bytes(recipient_secret.as_slice())
        .map_err(from_hpke)?;
    let encapped = <HpkeKem as hpke::Kem>::EncappedKey::from_bytes(ephemeral_public.as_slice())
        .map_err(from_hpke)?;
    let base_mode: hpke::OpModeR<'_, HpkeKem> = hpke::OpModeR::Base;
    let receiver: HpkeReceiver =
        hpke::setup_receiver::<HpkeAead, HpkeKdf, HpkeKem>(&base_mode, &secret, &encapped, context)
            .map_err(from_hpke)?;

    let mut key = [0u8; KEY_LEN];
    receiver.export(label, &mut key).map_err(from_hpke)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::{
        CryptoError, DataEncryptionKey, EphemeralAgreement, KEY_LEN, NONCE_LEN, SIGNATURE_LEN,
        TAG_LEN, derive_key_from_password, derive_subkey, ed25519_verifying_key,
        generate_ed25519_keypair, generate_nonce, generate_salt, generate_x25519_keypair, open,
        receive_wrapping_key, seal, sha256, sign, verify, x25519_public_key, x25519_shared_secret,
    };
    use rand_core::{CryptoRng, Error as RandomnessError, RngCore};
    use std::collections::HashSet;
    use std::num::NonZeroU32;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).expect("valid hex"))
            .collect()
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        let bytes = hex(text);
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    #[test]
    fn sealed_plaintext_round_trips() {
        let key = [7u8; KEY_LEN];
        let nonce = generate_nonce();
        let plaintext = b"the archive manifest";

        let ciphertext = seal(&key, &nonce, plaintext, b"aad").unwrap();

        assert_ne!(ciphertext.as_slice(), &plaintext[..]);
        assert_eq!(ciphertext.len(), plaintext.len() + TAG_LEN);
        assert_eq!(open(&key, &nonce, &ciphertext, b"aad").unwrap(), plaintext);
    }

    #[test]
    fn a_modified_ciphertext_byte_is_rejected() {
        let key = [7u8; KEY_LEN];
        let nonce = generate_nonce();
        let mut ciphertext = seal(&key, &nonce, b"verified replica", b"aad").unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;

        assert_eq!(
            open(&key, &nonce, &ciphertext, b"aad"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn a_truncated_ciphertext_is_a_length_error() {
        let key = [7u8; KEY_LEN];
        let nonce = generate_nonce();

        assert_eq!(
            open(&key, &nonce, &[], b"aad"),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            open(&key, &nonce, &[0u8; TAG_LEN - 1], b"aad"),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn a_wrong_key_nonce_or_associated_data_fails_authentication() {
        let plaintext = b"verified replica";
        let ciphertext = seal(&[7u8; KEY_LEN], &[3u8; NONCE_LEN], plaintext, b"aad").unwrap();

        assert_eq!(
            open(&[8u8; KEY_LEN], &[3u8; NONCE_LEN], &ciphertext, b"aad"),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            open(&[7u8; KEY_LEN], &[4u8; NONCE_LEN], &ciphertext, b"aad"),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            open(&[7u8; KEY_LEN], &[3u8; NONCE_LEN], &ciphertext, b"other"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn password_derivation_depends_on_the_salt() {
        let password = b"correct horse battery staple";
        let salt = generate_salt();

        let first = derive_key_from_password(password, &salt).unwrap();
        let repeated = derive_key_from_password(password, &salt).unwrap();
        let other = derive_key_from_password(password, &generate_salt()).unwrap();

        assert_eq!(first, repeated);
        assert_ne!(first, other);
    }

    #[test]
    fn a_salt_shorter_than_argon2id_allows_is_rejected() {
        assert_eq!(
            derive_key_from_password(b"password", &[0u8; 4]),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn subkey_derivation_binds_output_to_its_purpose() {
        let ikm = [9u8; KEY_LEN];
        let salt = generate_salt();
        let mut object = [0u8; KEY_LEN];
        let mut album = [0u8; KEY_LEN];
        let mut object_again = [0u8; KEY_LEN];

        derive_subkey(&ikm, &salt, b"object-dek", &mut object).unwrap();
        derive_subkey(&ikm, &salt, b"album-key", &mut album).unwrap();
        derive_subkey(&ikm, &salt, b"object-dek", &mut object_again).unwrap();

        assert_eq!(object, object_again);
        assert_ne!(object, album);
    }

    #[test]
    fn subkey_derivation_rejects_a_longer_output_than_hkdf_supports() {
        let mut too_long = vec![0u8; 256 * KEY_LEN];

        assert_eq!(
            derive_subkey(&[9u8; KEY_LEN], &generate_salt(), b"info", &mut too_long),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn sha256_matches_the_published_digest() {
        assert_eq!(
            sha256(b"abc").to_vec(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn signing_matches_the_published_ed25519_vector() {
        let signing_key: [u8; KEY_LEN] =
            array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let verifying_key: [u8; KEY_LEN] =
            array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature: [u8; SIGNATURE_LEN] = array(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        assert_eq!(ed25519_verifying_key(&signing_key), verifying_key);
        assert_eq!(sign(&signing_key, b""), signature);
        assert!(verify(&verifying_key, b"", &signature).is_ok());
    }

    #[test]
    fn a_signature_is_bound_to_one_message_and_one_key() {
        let (signing_key, verifying_key) = generate_ed25519_keypair();
        let (_, other_verifying_key) = generate_ed25519_keypair();
        let signature = sign(&signing_key, b"replica verified");

        assert!(verify(&verifying_key, b"replica verified", &signature).is_ok());
        assert_eq!(
            verify(&verifying_key, b"replica quarantined", &signature),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify(&other_verifying_key, b"replica verified", &signature),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn a_non_canonical_signature_encoding_is_rejected() {
        let (signing_key, verifying_key) = generate_ed25519_keypair();
        let mut malleated = sign(&signing_key, b"replica verified");
        // S set above the group order is an equivalent but non-canonical
        // encoding, which a strict verifier must not accept.
        malleated[SIGNATURE_LEN / 2..].fill(0xff);

        assert_eq!(
            verify(&verifying_key, b"replica verified", &malleated),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn key_agreement_reaches_the_same_secret_from_both_sides() {
        let (our_secret, our_public) = generate_x25519_keypair();
        let (their_secret, their_public) = generate_x25519_keypair();

        assert_eq!(x25519_public_key(&our_secret), our_public);
        assert_eq!(
            x25519_shared_secret(&our_secret, &their_public).unwrap(),
            x25519_shared_secret(&their_secret, &our_public).unwrap()
        );
    }

    #[test]
    fn a_low_order_peer_key_contributes_no_shared_secret() {
        let (our_secret, _) = generate_x25519_keypair();

        assert_eq!(
            x25519_shared_secret(&our_secret, &[0u8; KEY_LEN]),
            Err(CryptoError::NonContributoryKeyAgreement)
        );
    }

    #[test]
    fn a_batch_of_generated_keys_holds_no_duplicate_and_no_unfilled_key() {
        const BATCH: usize = 10_000;
        let mut generated = HashSet::new();

        for _ in 0..BATCH {
            let key = DataEncryptionKey::generate().unwrap();
            assert!(
                *key.expose_secret() != [0u8; KEY_LEN],
                "an unfilled buffer was handed out as a DEK"
            );
            assert!(
                generated.insert(*key.expose_secret()),
                "the same DEK was generated twice"
            );
        }
    }

    /// A randomness source that writes `filled_before_failing` bytes and then
    /// reports a failure, standing in for an exhausted or unavailable operating
    /// system source.
    struct FailingSource {
        filled_before_failing: usize,
    }

    impl RngCore for FailingSource {
        fn next_u32(&mut self) -> u32 {
            unreachable!("a failing source supplies no bytes")
        }

        fn next_u64(&mut self) -> u64 {
            unreachable!("a failing source supplies no bytes")
        }

        fn fill_bytes(&mut self, _destination: &mut [u8]) {
            unreachable!("a failing source reports the failure instead of panicking")
        }

        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RandomnessError> {
            let filled = self.filled_before_failing.min(destination.len());
            destination[..filled].fill(0xAA);
            // A code stands in for the operating system failure the real source
            // reports: `RandomnessError::new` needs rand_core's `std` feature,
            // which this crate does not enable.
            Err(RandomnessError::from(NonZeroU32::MIN))
        }
    }

    impl CryptoRng for FailingSource {}

    #[test]
    fn an_unavailable_randomness_source_produces_no_key() {
        let mut source = FailingSource {
            filled_before_failing: 0,
        };

        assert_eq!(
            DataEncryptionKey::generate_from_source(&mut source).err(),
            Some(CryptoError::RandomnessUnavailable)
        );
    }

    #[test]
    fn a_source_that_fails_partway_through_produces_no_key() {
        let mut source = FailingSource {
            filled_before_failing: KEY_LEN / 2,
        };

        assert_eq!(
            DataEncryptionKey::generate_from_source(&mut source).err(),
            Some(CryptoError::RandomnessUnavailable),
            "a half-filled buffer must not become a DEK"
        );
    }

    /// Reports success without supplying entropy: a faulty source, not an
    /// unavailable one, so only checking the bytes catches it.
    struct ZeroSource;

    impl RngCore for ZeroSource {
        fn next_u32(&mut self) -> u32 {
            0
        }

        fn next_u64(&mut self) -> u64 {
            0
        }

        fn fill_bytes(&mut self, destination: &mut [u8]) {
            destination.fill(0);
        }

        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RandomnessError> {
            destination.fill(0);
            Ok(())
        }
    }

    impl CryptoRng for ZeroSource {}

    #[test]
    fn a_source_that_reports_success_with_all_zero_output_produces_no_key() {
        assert_eq!(
            DataEncryptionKey::generate_from_source(&mut ZeroSource).err(),
            Some(CryptoError::RandomnessUnavailable),
            "a publicly known all-zero key must not become a DEK"
        );
    }

    #[test]
    fn a_generated_key_seals_and_opens_an_object() {
        let key = DataEncryptionKey::generate().unwrap();
        let nonce = generate_nonce();
        let plaintext = b"one object, one key";

        let bytes = *key.expose_secret();
        let ciphertext = key.seal_object(&nonce, plaintext, b"object-1").unwrap();

        assert_eq!(
            open(&bytes, &nonce, &ciphertext, b"object-1").unwrap(),
            plaintext
        );
    }

    #[test]
    fn re_encrypting_an_object_produces_a_key_that_cannot_read_the_previous_ciphertext() {
        let nonce = generate_nonce();
        let plaintext = b"the same object, revised";
        let original = DataEncryptionKey::generate().unwrap();
        let original_bytes = *original.expose_secret();
        let ciphertext = original
            .seal_object(&nonce, plaintext, b"object-1")
            .unwrap();

        let replacement = DataEncryptionKey::generate().unwrap();

        assert!(
            replacement.expose_secret() != &original_bytes,
            "re-encryption reused the DEK it replaced"
        );
        assert_eq!(
            open(
                replacement.expose_secret(),
                &nonce,
                &ciphertext,
                b"object-1"
            ),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            open(&original_bytes, &nonce, &ciphertext, b"object-1").unwrap(),
            plaintext
        );
    }

    #[test]
    fn debugging_a_key_does_not_disclose_its_bytes() {
        let key = DataEncryptionKey::generate().unwrap();
        let rendered = format!("{key:?}");

        assert!(
            !rendered.contains(&hex_of(key.expose_secret())),
            "the debug rendering discloses the key: {rendered}"
        );
        assert!(
            !rendered.contains(&format!("{:?}", key.expose_secret())),
            "the debug rendering discloses the key bytes: {rendered}"
        );
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Rust cannot assert the absence of an API at run time, so the "no way to
    /// supply key bytes" half of the contract is pinned at the source instead:
    /// generation takes no argument, the accessor hands out a shared reference,
    /// the field is private, no derive can copy or compare the key, and the only
    /// trait impl is the redacting `Debug`. A new constructor, a derivation
    /// helper, a seed parameter, a `From` impl or a derive fails here, which is
    /// the point: that is a security decision for a human, not API growth that
    /// lands unnoticed.
    #[test]
    fn the_key_interface_offers_no_way_to_supply_or_derive_its_bytes() {
        let violations = key_interface_violations(production_source(include_str!("lib.rs")));

        assert!(violations.is_empty(), "{violations:#?}");
    }

    /// The scan has to catch each way of reopening the hole, or a green run
    /// proves nothing.
    #[test]
    fn the_interface_scan_catches_each_way_of_supplying_key_bytes() {
        let allowed = "pub struct DataEncryptionKey {\n    bytes: [u8; KEY_LEN],\n}\n\
            impl DataEncryptionKey {\n    pub fn generate() -> Result<Self, CryptoError> {\n    }\n    \
            pub fn seal_object(\n        self,\n    ) -> Result<Vec<u8>, CryptoError> {\n    }\n    \
            pub(crate) fn expose_secret(&self) -> &[u8; KEY_LEN] {\n    }\n}\n\
            impl fmt::Debug for DataEncryptionKey {}\n";
        assert_eq!(key_interface_violations(allowed), Vec::<String>::new());

        let struct_header = "pub struct DataEncryptionKey {";
        let hostile = [
            format!("{allowed}impl From<[u8; KEY_LEN]> for DataEncryptionKey {{}}\n"),
            format!("{allowed}impl\nTryFrom<&[u8]> for DataEncryptionKey {{}}\n"),
            format!(
                "{allowed}impl DataEncryptionKey {{\n    \
                 pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {{\n    }}\n}}\n"
            ),
            format!("{allowed}impl Clone for DataEncryptionKey {{}}\n"),
            format!("{allowed}impl PartialEq for DataEncryptionKey {{}}\n"),
            allowed.replace(struct_header, &format!("#[derive(Clone)]\n{struct_header}")),
            allowed.replace(
                struct_header,
                &format!("#[derive(PartialEq, Eq)]\n#[allow(dead_code)]\n{struct_header}"),
            ),
            allowed.replace("    bytes:", "    pub bytes:"),
            allowed.replace("pub(crate) fn expose_secret", "pub fn expose_secret"),
        ];
        for source in hostile {
            assert!(
                !key_interface_violations(&source).is_empty(),
                "the scan missed:\n{source}"
            );
        }
    }

    /// Everything before the test module, so the scan reads the interface and
    /// not its own fixtures.
    fn production_source(source: &str) -> &str {
        source
            .split("#[cfg(test)]")
            .next()
            .expect("split yields at least one part")
    }

    /// Every way `DataEncryptionKey`'s surface departs from the contract.
    fn key_interface_violations(source: &str) -> Vec<String> {
        const NAME: &str = "DataEncryptionKey";
        let mut violations = Vec::new();

        // Every `impl` header (up to its opening brace), across lines.
        let mut inherent_signatures = Vec::new();
        for (position, _) in source.match_indices("impl") {
            let at_line_start = source[..position]
                .rsplit('\n')
                .next()
                .is_some_and(|prefix| prefix.trim().is_empty());
            let after = &source[position + 4..];
            if !at_line_start || !after.starts_with(|c: char| c.is_whitespace() || c == '<') {
                continue;
            }
            let Some(brace) = after.find('{') else {
                continue;
            };
            let header = after[..brace]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !header
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| word == NAME)
            {
                continue;
            }
            match header.as_str() {
                "DataEncryptionKey" => {
                    inherent_signatures.extend(
                        block_body(&after[brace + 1..])
                            .lines()
                            .map(str::trim)
                            .filter(|line| line.starts_with("pub fn "))
                            .map(str::to_owned),
                    );
                }
                "fmt::Debug for DataEncryptionKey" => {}
                other => violations.push(format!("unexpected impl: impl {other}")),
            }
        }
        inherent_signatures.sort();
        if inherent_signatures
            != [
                "pub fn generate() -> Result<Self, CryptoError> {",
                "pub fn seal_object(",
            ]
        {
            violations.push(format!(
                "unexpected public methods: {inherent_signatures:?}"
            ));
        }

        // Attributes (a derive) between the previous item and the struct.
        let header = format!("pub struct {NAME} {{");
        let start = source.find(&header).expect("a struct definition");
        let preceding: Vec<&str> = source[..start]
            .lines()
            .rev()
            .take_while(|line| line.trim_start().starts_with("#["))
            .collect();
        if preceding.iter().any(|line| line.contains("derive")) {
            violations.push(format!("derive on the key type: {preceding:?}"));
        }
        if struct_fields(source, NAME)
            .iter()
            .any(|field| field.starts_with("pub "))
        {
            violations.push("a public field lets a caller build a key from chosen bytes".into());
        }
        violations
    }

    /// The text up to the brace that closes a block whose opening brace was
    /// just consumed.
    fn block_body(body: &str) -> &str {
        let mut depth = 1usize;
        for (index, character) in body.char_indices() {
            match character {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return &body[..index];
            }
        }
        body
    }

    /// The field declarations of `pub struct <name> { .. }`, one per line.
    fn struct_fields(source: &str, name: &str) -> Vec<String> {
        let header = format!("pub struct {name} {{");
        let start = source.find(&header).expect("a struct definition") + header.len();
        source[start..]
            .split('}')
            .next()
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// RFC 9180 publishes a key schedule for exactly the ciphersuite ADR-0008
    /// selects: mode_base (0x00), `KEM_X25519_HKDF_SHA256` (0x0020),
    /// `KDF_HKDF_SHA256` (0x0001), `AEAD_EXPORT_ONLY` (0xFFFF). Pinning the
    /// export to those values is the only check that the suite identifiers, the
    /// `info` binding and the `Export` labelling agree with every other HPKE
    /// implementation #73 and #84 must interoperate with. A wrong suite id, a
    /// mis-ordered `suite_id`, or exporting from the wrong secret all change
    /// every one of these three digests.
    #[test]
    fn exporting_matches_the_published_rfc_9180_vectors() {
        let recipient_secret =
            array::<KEY_LEN>("33d196c830a12f9ac65d6e565a590d80f04ee9b19c83c87f2c170d972a812848");
        let ephemeral_public =
            array::<KEY_LEN>("e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918");
        let context = b"Ode on a Grecian Urn";

        // The vector's key pair is self-consistent under this crate's X25519, so
        // the exports below are read by the same scalar encoding the sender used.
        assert_eq!(
            x25519_public_key(&recipient_secret),
            array::<KEY_LEN>("194141ca6c3c3beb4792cd97ba0ea1faff09d98435012345766ee33aae2d7664")
        );

        assert_eq!(
            receive_wrapping_key(&recipient_secret, &ephemeral_public, context, b"").unwrap(),
            array::<KEY_LEN>("7a36221bd56d50fb51ee65edfd98d06a23c4dc87085aa5866cb7087244bd2a36")
        );
        assert_eq!(
            receive_wrapping_key(&recipient_secret, &ephemeral_public, context, b"\x00").unwrap(),
            array::<KEY_LEN>("d5535b87099c6c3ce80dc112a2671c6ec8e811a2f284f948cec6dd1708ee33f0")
        );
        assert_eq!(
            receive_wrapping_key(
                &recipient_secret,
                &ephemeral_public,
                context,
                b"TestContext"
            )
            .unwrap(),
            array::<KEY_LEN>("ffaabc85a776136ca0c378e5d084c9140ab552b78f039d2e8775f26efff4c70e")
        );
    }

    #[test]
    fn an_exported_wrapping_key_is_recomputed_by_the_recipient() {
        let (secret, public) = generate_x25519_keypair();
        let context = b"wrap:device-7:v2";

        let agreement = EphemeralAgreement::to_recipient(&public, context).unwrap();
        let exported = agreement.export(b"dek").unwrap();
        let received =
            receive_wrapping_key(&secret, agreement.ephemeral_public(), context, b"dek").unwrap();

        assert_eq!(exported, received);
        assert_ne!(exported, [0u8; KEY_LEN]);
    }

    #[test]
    fn a_different_recipient_context_yields_a_different_wrapping_key() {
        let (secret, public) = generate_x25519_keypair();
        let agreement = EphemeralAgreement::to_recipient(&public, b"album-1").unwrap();
        let enc = *agreement.ephemeral_public();
        let bound_to_album_1 = agreement.export(b"dek").unwrap();

        assert_eq!(
            bound_to_album_1,
            receive_wrapping_key(&secret, &enc, b"album-1", b"dek").unwrap()
        );
        assert_ne!(
            bound_to_album_1,
            receive_wrapping_key(&secret, &enc, b"album-2", b"dek").unwrap()
        );
    }

    #[test]
    fn a_different_export_label_yields_a_different_wrapping_key() {
        let (secret, public) = generate_x25519_keypair();
        let context = b"wrap:device-7:v2";
        let agreement = EphemeralAgreement::to_recipient(&public, context).unwrap();
        let enc = *agreement.ephemeral_public();

        let dek = agreement.export(b"dek").unwrap();
        let mac = agreement.export(b"mac").unwrap();

        assert_ne!(dek, mac);
        assert_eq!(
            mac,
            receive_wrapping_key(&secret, &enc, context, b"mac").unwrap()
        );
    }

    /// The point of binding `info` to the recipient context: a key exported for
    /// one context cannot open what was sealed under another, even though both
    /// sides hold the same device keys.
    #[test]
    fn a_key_exported_for_one_context_does_not_open_a_payload_sealed_under_another() {
        let (secret, public) = generate_x25519_keypair();
        let agreement = EphemeralAgreement::to_recipient(&public, b"object-1").unwrap();
        let enc = *agreement.ephemeral_public();
        let under_object_1 = agreement.export(b"dek").unwrap();
        let under_object_2 = receive_wrapping_key(&secret, &enc, b"object-2", b"dek").unwrap();

        let nonce = generate_nonce();
        let ciphertext = seal(&under_object_1, &nonce, b"the wrapped key", b"object-1").unwrap();

        assert_eq!(
            open(&under_object_1, &nonce, &ciphertext, b"object-1").unwrap(),
            b"the wrapped key"
        );
        assert_eq!(
            open(&under_object_2, &nonce, &ciphertext, b"object-1"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    /// A grant fan-out seals one secret for several devices, and each envelope
    /// carries its ephemeral public value in the clear. A reused ephemeral leaks
    /// no key, but it links the whole fan-out to one operation for anyone
    /// reading the catalog, which is what ADR-0008 section 2 refuses to pay for.
    #[test]
    fn two_agreements_toward_one_recipient_use_two_ephemeral_values() {
        const BATCH: usize = 32;
        let (_, public) = generate_x25519_keypair();
        let mut ephemerals = HashSet::new();
        let mut exported = HashSet::new();

        for _ in 0..BATCH {
            let agreement = EphemeralAgreement::to_recipient(&public, b"wrap:device-7").unwrap();
            assert!(
                ephemerals.insert(*agreement.ephemeral_public()),
                "the same ephemeral was drawn twice"
            );
            assert!(exported.insert(agreement.export(b"dek").unwrap()));
        }

        assert_eq!(ephemerals.len(), BATCH);
        assert_eq!(exported.len(), BATCH);
    }

    #[test]
    fn a_tampered_ephemeral_public_value_yields_no_matching_key() {
        let (secret, public) = generate_x25519_keypair();
        let agreement = EphemeralAgreement::to_recipient(&public, b"wrap:device-7").unwrap();
        let expected = agreement.export(b"dek").unwrap();
        let mut tampered = *agreement.ephemeral_public();
        tampered[0] ^= 0x01;

        match receive_wrapping_key(&secret, &tampered, b"wrap:device-7", b"dek") {
            Ok(key) => assert_ne!(key, expected, "a mangled enc reopened the envelope"),
            Err(error) => assert_eq!(error, CryptoError::NonContributoryKeyAgreement),
        }
    }

    #[test]
    fn a_low_order_recipient_key_produces_no_agreement() {
        let error = EphemeralAgreement::to_recipient(&[0u8; KEY_LEN], b"wrap:device-7")
            .expect_err("a low-order recipient key must not yield an agreement");

        assert_eq!(error, CryptoError::NonContributoryKeyAgreement);
    }

    #[test]
    fn debugging_an_agreement_does_not_disclose_its_key_material() {
        let (_, public) = generate_x25519_keypair();
        let agreement = EphemeralAgreement::to_recipient(&public, b"wrap:device-7").unwrap();
        let rendered = format!("{agreement:?}");

        assert_eq!(rendered, "EphemeralAgreement(<redacted>)");
        assert!(
            !rendered.contains(&hex_of(&agreement.export(b"dek").unwrap())),
            "the debug rendering discloses an exported key: {rendered}"
        );
    }

    /// The HPKE surface, from its first ciphersuite alias to the test module.
    fn hpke_surface(source: &str) -> &str {
        let start = source.find("type HpkeKem").expect("the HPKE section");
        let end = source.find("#[cfg(test)]").expect("a test module");
        &source[start..end]
    }

    /// Every way the HPKE surface departs from ADR-0008: one construction path
    /// with no byte input, no clone and no comparison, and base mode over the one
    /// accepted ciphersuite. Rust cannot assert the absence of an API at run
    /// time, so the decision is pinned at the source instead - adding a seed
    /// parameter, a `From` impl, or an authenticated entry point is a security
    /// change for a human, not API growth that lands unnoticed.
    #[test]
    fn the_agreement_interface_offers_no_way_to_supply_its_ephemeral_bytes() {
        let violations = hpke_interface_violations(hpke_surface(include_str!("lib.rs")));

        assert!(violations.is_empty(), "{violations:#?}");
    }

    /// The scan has to catch each way of reopening the hole, or a green run
    /// proves nothing.
    #[test]
    fn the_agreement_scan_catches_each_way_of_reopening_the_hole() {
        let allowed = "type HpkeKem = hpke::kem::X25519HkdfSha256;\n\
            type HpkeKdf = hpke::kdf::HkdfSha256;\n\
            type HpkeAead = hpke::aead::ExportOnlyAead;\n\
            pub struct EphemeralAgreement {\n    ephemeral_public: [u8; KEY_LEN],\n}\n\
            impl EphemeralAgreement {\n    pub fn to_recipient(\n        recipient_public: &[u8; KEY_LEN],\n    ) -> Result<Self, CryptoError> {\n        let base_mode: hpke::OpModeS<'_, HpkeKem> = hpke::OpModeS::Base;\n    }\n    pub fn ephemeral_public(&self) -> &[u8; KEY_LEN] {\n    }\n    pub fn export(&self, label: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {\n    }\n}\n\
            impl fmt::Debug for EphemeralAgreement {}\n\
            pub fn receive_wrapping_key(\n    recipient_secret: &[u8; KEY_LEN],\n) -> Result<[u8; KEY_LEN], CryptoError> {\n    let base_mode: hpke::OpModeR<'_, HpkeKem> = hpke::OpModeR::Base;\n}\n";
        assert_eq!(hpke_interface_violations(allowed), Vec::<String>::new());

        let struct_header = "pub struct EphemeralAgreement {";
        let inherent_impl = "impl EphemeralAgreement {";
        let base_mode = "hpke::OpModeS::Base";
        let hostile = [
            format!("{allowed}impl From<[u8; KEY_LEN]> for EphemeralAgreement {{}}\n"),
            format!("{allowed}impl Clone for EphemeralAgreement {{}}\n"),
            format!("{allowed}impl PartialEq for EphemeralAgreement {{}}\n"),
            format!(
                "{allowed}pub fn agreement_from_seed(seed: &[u8]) -> EphemeralAgreement {{}}\n"
            ),
            format!(
                "{allowed}{inherent_impl}\n    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {{\n    }}\n}}\n"
            ),
            allowed.replace(struct_header, &format!("#[derive(Clone)]\n{struct_header}")),
            allowed.replace("    ephemeral_public:", "    pub ephemeral_public:"),
            allowed.replace(base_mode, "hpke::OpModeS::Auth((sk, pk))"),
            allowed.replace(base_mode, "hpke::OpModeS::Psk(bundle)"),
            allowed.replace("X25519HkdfSha256", "X25519HkdfSha512"),
            allowed.replace("ExportOnlyAead", "ChaCha20Poly1305"),
        ];
        for source in hostile {
            assert!(
                !hpke_interface_violations(&source).is_empty(),
                "the scan missed:\n{source}"
            );
        }
    }

    /// The ways `hpke_surface` reads a compliant section, so the scan below has
    /// something to compare against.
    const AGREEMENT_METHODS: [&str; 3] = [
        "pub fn ephemeral_public(&self) -> &[u8; KEY_LEN] {",
        "pub fn export(&self, label: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {",
        "pub fn to_recipient(",
    ];

    fn hpke_interface_violations(section: &str) -> Vec<String> {
        const NAME: &str = "EphemeralAgreement";
        // Doc comments carry ADR-0008's reasons for rejecting the other modes, so
        // the scan reads code, not prose.
        let code: String = section
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut violations = Vec::new();

        for rejected in [
            "Auth",
            "Psk",
            "psk",
            "Aes128",
            "Aes256",
            "ChaCha20Poly1305",
            "HkdfSha384",
            "HkdfSha512",
            "NistP",
            "X448",
        ] {
            if code.contains(rejected) {
                violations.push(format!(
                    "the surface reaches a rejected mode or suite: {rejected}"
                ));
            }
        }
        for accepted in [
            "X25519HkdfSha256",
            "HkdfSha256",
            "ExportOnlyAead",
            "OpModeS::Base",
            "OpModeR::Base",
        ] {
            if !code.contains(accepted) {
                violations.push(format!("the surface no longer pins {accepted}"));
            }
        }

        // Every `impl` header naming the type, across lines up to its brace.
        let mut impls = Vec::new();
        for (position, _) in code.match_indices("impl ") {
            let at_line_start = code[..position]
                .rsplit('\n')
                .next()
                .is_some_and(|prefix| prefix.trim().is_empty());
            if !at_line_start {
                continue;
            }
            let after = &code[position + 5..];
            let Some(brace) = after.find('{') else {
                continue;
            };
            let header = after[..brace]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if header
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| word == NAME)
            {
                impls.push(header);
            }
        }
        impls.sort();
        if impls
            != [
                NAME.to_owned(),
                "fmt::Debug for EphemeralAgreement".to_owned(),
            ]
        {
            violations.push(format!("unexpected impl blocks: {impls:?}"));
        }

        let header = format!("impl {NAME} {{");
        let Some(at) = code.find(&header) else {
            violations.push("no inherent impl for the agreement type".into());
            return violations;
        };
        let mut methods: Vec<String> = block_body(&code[at + header.len()..])
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("pub fn "))
            .map(str::to_owned)
            .collect();
        methods.sort();
        if methods != AGREEMENT_METHODS {
            violations.push(format!("unexpected public methods: {methods:?}"));
        }

        // A module-level `pub fn` in this section is a second way in.
        let free: Vec<&str> = code
            .lines()
            .filter(|line| line.starts_with("pub fn "))
            .map(|line| line.trim_start_matches("pub fn ").trim_end())
            .collect();
        if free != ["receive_wrapping_key("] {
            violations.push(format!("unexpected public functions: {free:?}"));
        }

        let attributes: Vec<&str> = match code.find(&format!("pub struct {NAME} {{")) {
            Some(start) => code[..start]
                .lines()
                .rev()
                .take_while(|line| line.trim_start().starts_with("#["))
                .collect(),
            None => {
                violations.push("no agreement struct".into());
                Vec::new()
            }
        };
        if attributes.iter().any(|line| line.contains("derive")) {
            violations.push(format!("derive on the agreement type: {attributes:?}"));
        }
        if struct_fields(&code, NAME)
            .iter()
            .any(|field| field.starts_with("pub "))
        {
            violations.push("a public field lets a caller supply the ephemeral".into());
        }
        violations
    }
}
