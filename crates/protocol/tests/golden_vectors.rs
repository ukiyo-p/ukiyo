//! Cross-client golden vectors: committed frames a client in any language can check
//! itself against, and the reason a byte change to this format cannot be silent.
//!
//! Each file under `vectors/v<protocol version>/` is one whole frame written as lowercase
//! hex, named `<kind>-<case>.hex`. The layout is documented in the crate's module docs; a
//! non-Rust client encodes the same message, compares its hex against the file, and knows
//! whether it speaks this protocol.
//!
//! Run with `UKIYO_PROTOCOL_VECTORS=1 cargo test -p protocol --test golden_vectors` to
//! rewrite the files after an intentional format change. Regenerating is a wire-format
//! change: it belongs in a pull request that bumps `PROTOCOL_VERSION` and files the new
//! frames under `vectors/v<N>/`, leaving the old directory as the record peers still speak.
use std::fs;
use std::path::PathBuf;

use protocol::{
    CryptoSuite, DeviceRef, Envelope, KeyEnvelope, Message, PROTOCOL_VERSION, ProtocolError,
    ProtocolVersion,
};

use archive_core::{
    AlbumId, DeviceId, FamilyId, MembershipId, MembershipRole, ObjectId, OwnerContext, UserId,
};
use storage_model::BlobId;

/// One committed frame per message kind.
fn cases() -> Vec<(u16, &'static str, Message)> {
    vec![
        (
            Message::KIND_SESSION_OPEN,
            "session-open",
            Message::SessionOpen {
                device: DeviceRef::new(device("pixel")),
                proof: vec![0xaa; 8],
            },
        ),
        (
            Message::KIND_SESSION_ACCEPTED,
            "session-accepted",
            Message::SessionAccepted {
                token: b"tok-9f2c".to_vec(),
                expires_at_unix: 1_800_000_000,
            },
        ),
        (
            Message::KIND_OBJECT_ARCHIVED,
            "object-archived",
            Message::ObjectArchived {
                entry: archive_core::ObjectEntry {
                    id: object("shot-1"),
                    album: album("trip"),
                    content: BlobId("blob-a".into()),
                    authorized_metadata: vec![BlobId("blob-b".into())],
                },
                replicas: 3,
            },
        ),
        (
            Message::KIND_ALBUM_BROWSE,
            "album-browse-cursor",
            Message::AlbumBrowse {
                album: album("trip"),
                after: Some(object("shot-1")),
                limit: 50,
            },
        ),
        (
            Message::KIND_ALBUM_PAGE,
            "album-page-empty",
            Message::AlbumPage {
                objects: vec![],
                next: None,
            },
        ),
        (
            Message::KIND_ALBUM_CREATE,
            "album-create-shared",
            Message::AlbumCreate {
                album: album("kin"),
                owner: OwnerContext::Shared(family("kin")),
            },
        ),
        (
            Message::KIND_ALBUM_REMOVE,
            "album-remove",
            Message::AlbumRemove {
                album: album("trip"),
            },
        ),
        (
            Message::KIND_MEMBER_GRANT,
            "member-grant-owner",
            Message::MemberGrant {
                membership: MembershipId::new("m1").expect("membership id"),
                family: family("kin"),
                user: UserId::new("bob").expect("user id"),
                role: MembershipRole::Owner,
                envelope: KeyEnvelope {
                    recipient: DeviceRef::new(device("pixel")),
                    suite: CryptoSuite::CURRENT,
                    sealed: vec![0x00, 0x01, 0xf0, 0x9f, 0x94, 0x9b],
                },
            },
        ),
        (
            Message::KIND_MEMBER_REMOVE,
            "member-remove",
            Message::MemberRemove {
                membership: MembershipId::new("m1").expect("membership id"),
                family: family("kin"),
            },
        ),
        (
            Message::KIND_SEARCH_SUBMIT,
            "search-submit-opaque-query",
            Message::SearchSubmit {
                album: None,
                query: vec![0xff, 0xfe, 0x00, 0x80],
                limit: 20,
            },
        ),
        (
            Message::KIND_SEARCH_RESULTS,
            "search-results-incomplete",
            Message::SearchResults {
                objects: vec![object("shot-1"), object("shot-2")],
                complete: false,
            },
        ),
        (
            Message::KIND_KEY_ENVELOPES_SHIP,
            "key-envelopes-ship-two",
            Message::KeyEnvelopesShip {
                envelopes: vec![
                    KeyEnvelope {
                        recipient: DeviceRef::new(device("pixel")),
                        suite: CryptoSuite::CURRENT,
                        sealed: vec![0xde, 0xad],
                    },
                    KeyEnvelope {
                        recipient: DeviceRef::new(device("ipad")),
                        suite: CryptoSuite::CURRENT,
                        sealed: vec![0xbe, 0xef],
                    },
                ],
            },
        ),
    ]
}

fn device(tag: &str) -> DeviceId {
    DeviceId::new(tag).expect("vector device id")
}

fn family(tag: &str) -> FamilyId {
    FamilyId::new(tag).expect("vector family id")
}

fn album(tag: &str) -> AlbumId {
    AlbumId::new(tag).expect("vector album id")
}

fn object(tag: &str) -> ObjectId {
    ObjectId::new(tag).expect("vector object id")
}

/// Path to the vectors this crate's protocol version owns.
fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join(format!("v{PROTOCOL_VERSION}"))
}

fn vector_path(kind: u16, name: &str) -> PathBuf {
    vector_dir().join(format!("{kind:04x}-{name}.hex"))
}

fn read_vector(kind: u16, name: &str) -> Vec<u8> {
    let path = vector_path(kind, name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{} is missing or unreadable: {error}", path.display()));
    let hex: String = text
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    assert!(
        hex.len() % 2 == 0,
        "{} has an odd number of hex digits",
        path.display()
    );
    (0..hex.len() / 2)
        .map(|index| {
            u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|error| panic!("{} is not hex: {error}", path.display()))
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2 + 1);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text.push('\n');
    text
}

#[test]
fn every_message_kind_has_a_committed_vector() {
    let kinds: Vec<(u16, &str)> = cases()
        .into_iter()
        .map(|(kind, name, _message)| (kind, name))
        .collect();
    let mut seen: Vec<u16> = kinds.iter().map(|(kind, _name)| *kind).collect();
    seen.sort_unstable();
    seen.dedup();
    let expected = [
        Message::KIND_SESSION_OPEN,
        Message::KIND_SESSION_ACCEPTED,
        Message::KIND_OBJECT_ARCHIVED,
        Message::KIND_ALBUM_BROWSE,
        Message::KIND_ALBUM_PAGE,
        Message::KIND_ALBUM_CREATE,
        Message::KIND_ALBUM_REMOVE,
        Message::KIND_MEMBER_GRANT,
        Message::KIND_MEMBER_REMOVE,
        Message::KIND_SEARCH_SUBMIT,
        Message::KIND_SEARCH_RESULTS,
        Message::KIND_KEY_ENVELOPES_SHIP,
    ];
    assert_eq!(
        seen, expected,
        "a new message kind needs a vector, not a passing test"
    );
    for (kind, name) in &kinds {
        assert!(
            vector_path(*kind, name).exists(),
            "no vector for kind {kind:#06x}: run the regeneration described in this file's docs"
        );
    }
}

#[test]
fn a_committed_vector_decodes_to_its_message_and_writes_back_byte_for_byte() {
    for (kind, name, message) in cases() {
        let bytes = read_vector(kind, name);
        let envelope = Envelope::decode(&bytes)
            .unwrap_or_else(|error| panic!("{name}: committed vector refused: {error}"));
        assert_eq!(
            envelope.message, message,
            "{name}: vector is not this message"
        );
        assert_eq!(envelope.message.kind(), kind, "{name}: kind tag is wrong");
        assert_eq!(
            envelope.encode(),
            bytes,
            "{name}: encoding changed without the vectors or PROTOCOL_VERSION changing"
        );
    }
}

#[test]
fn a_vector_declares_the_version_its_directory_files_it_under() {
    for (kind, name, _message) in cases() {
        let bytes = read_vector(kind, name);
        let envelope = Envelope::decode(&bytes).expect("current vector parses");
        assert_eq!(envelope.protocol, ProtocolVersion::CURRENT, "{name}");
        assert_eq!(envelope.protocol.0, PROTOCOL_VERSION, "{name}");
        assert_eq!(envelope.suite, CryptoSuite::CURRENT, "{name}");
    }
}

#[test]
fn a_vector_read_by_a_reader_that_does_not_share_its_versions_is_refused() {
    for (kind, name, _message) in cases() {
        let bytes = read_vector(kind, name);
        let mut foreign = bytes.clone();
        foreign[0..2].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&foreign),
            Err(ProtocolError::UnsupportedProtocol(9)),
            "{name}: a peer with a different protocol must be told, not misparsed"
        );
        let mut other_suite = bytes.clone();
        other_suite[2..4].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&other_suite),
            Err(ProtocolError::UnsupportedCrypto(9)),
            "{name}: a peer with different key wrapping must be told, not misparsed"
        );
        for cut in 0..bytes.len() {
            assert!(
                Envelope::decode(&bytes[..cut]).is_err(),
                "{name} truncated to {cut} bytes was accepted"
            );
        }
    }
}

/// Rewrites the committed vectors. Deliberately inert unless asked for, so a stale vector
/// fails a normal test run instead of quietly fixing itself.
#[test]
fn regenerate_committed_vectors_when_asked() {
    if std::env::var("UKIYO_PROTOCOL_VECTORS").is_err() {
        return;
    }
    let directory = vector_dir();
    fs::create_dir_all(&directory).expect("vector directory");
    for (kind, name, message) in cases() {
        let path = vector_path(kind, name);
        fs::write(&path, hex(&message.encode()))
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    }
    println!("wrote vectors to {}", directory.display());
}
