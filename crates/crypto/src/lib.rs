//! Vetted cryptographic primitives for Ukiyo.
//!
//! Every operation delegates to an established, audited implementation, so this
//! crate contains no custom cryptography. The primitives follow the candidates
//! named in `docs/architecture/security-architecture.md`: Argon2id, HKDF-SHA256,
//! XChaCha20-Poly1305, Ed25519, X25519 and SHA-256. Keys are byte arrays rather
//! than the underlying crates' types so the interface stays stable when an
//! implementation is replaced.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload, generic_array::GenericArray};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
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
        CryptoError, KEY_LEN, NONCE_LEN, SIGNATURE_LEN, TAG_LEN, derive_key_from_password,
        derive_subkey, ed25519_verifying_key, generate_ed25519_keypair, generate_nonce,
        generate_salt, generate_x25519_keypair, open, seal, sha256, sign, verify,
        x25519_public_key, x25519_shared_secret,
    };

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
}
