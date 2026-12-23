//! Vetted cryptographic primitives for Ukiyo.
//!
//! Every operation delegates to an established, audited implementation, so this
//! crate contains no custom cryptography. The primitives follow the candidates
//! named in `docs/architecture/security-architecture.md`: Argon2id, HKDF-SHA256,
//! XChaCha20-Poly1305, Ed25519, X25519 and SHA-256. Keys are byte arrays rather
//! than the underlying crates' types so the interface stays stable when an
//! implementation is replaced.
use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload, generic_array::GenericArray};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use hkdf::Hkdf;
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

#[cfg(test)]
mod tests {
    use super::{
        CryptoError, DataEncryptionKey, KEY_LEN, NONCE_LEN, SIGNATURE_LEN, TAG_LEN,
        derive_key_from_password, derive_subkey, ed25519_verifying_key, generate_ed25519_keypair,
        generate_nonce, generate_salt, generate_x25519_keypair, open, seal, sha256, sign, verify,
        x25519_public_key, x25519_shared_secret,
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
}
