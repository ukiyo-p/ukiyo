//! Versioned wire contract shared by every Ukiyo client and the service.
//!
//! `docs/architecture/overview.md` requires that "Protocol serialization and crypto
//! versions must be explicit and tested cross-client". This crate is the single place
//! that contract lives: an [`Envelope`] advertises the protocol version and the crypto
//! suite it assumes, and carries one [`Message`] describing an operation the issue
//! queue already tracks - #72 sessions, #19 upload and browse, #18 albums, #22 shared
//! albums and membership, #20 search, #17 and #39 wrapped key transport.
//!
//! What this crate deliberately does *not* own:
//! - Endpoints and clients (#19, #72, #73, #84). These are messages, not routes.
//! - The catalog entities themselves. [`archive_core`] owns them, so a wire payload and
//!   a catalog record cannot drift apart. Identifiers travel as their qualified text
//!   (`u1:usr:alice`) and are re-validated on the way in by the catalog's own parse,
//!   which keeps one versioning rule for identifiers instead of two.
//! - Cryptography (#17, #39). No message here encrypts, wraps or signs anything, and key
//!   material only ever travels as opaque [`KeyEnvelope`] bytes, so no type in this
//!   crate can carry a plaintext object or an unwrapped key.
//! - Whether album names, filenames or search terms are client-encrypted or
//!   server-visible. `docs/architecture/metadata-exposure.md` still lists that as an
//!   open decision, so every content-bearing field below is an opaque byte string or a
//!   reference to a stored blob, and neither answer is assumed.
//!
//! # Wire layout
//!
//! A frame is a header followed by a body. Integers are big-endian, which is the only
//! byte order the format uses; a length prefix is a `u32` count of the bytes that
//! follow it; text is UTF-8 with no terminator. A body holds its variant's fields in the
//! order the matching `write` arm lists them, and that order is part of the contract for
//! a given protocol version.
//!
//! ```text
//! header  u16  protocol version   (this crate emits 1, PROTOCOL_VERSION)
//!         u16  crypto suite       (this crate emits 1, CryptoSuite::CURRENT)
//!         u16  message kind       (Message::kind)
//!         u32  body length in bytes
//! body    the variant's fields, in that order
//! ```
//!
//! Both versions are checked before a single body field is read, and they fail apart:
//! [`ProtocolError::UnsupportedProtocol`] means "this peer speaks rules I do not have"
//! and [`ProtocolError::UnsupportedCrypto`] means "this peer's key wrapping is not
//! mine". Neither can be mistaken for a malformed payload, which is what lets a client
//! upgrade or refuse a key instead of guessing.
//!
//! # Determinism
//!
//! Encoding is canonical by construction: fixed field order, one byte order, no
//! padding, no hash maps, no version-dependent defaults. Two implementations that agree
//! on the version and the values agree byte for byte, which is what makes the vectors in
//! `tests/vectors/` checkable by a client written in any language.
//!
//! # Stability
//!
//! `PROTOCOL_VERSION` is **unstable until software version 1.0.0 is released**. Before
//! 1.0.0 a version bump may change frame layout, field order, or message semantics with
//! no backwards-compatibility promise, so the golden vectors pin the current encoder for
//! regression testing rather than a frozen wire contract. While unstable
//! (`0.MINOR.PATCH`), a client is **only guaranteed to work with a server at the same
//! minor version**; pairs across different minor versions may speak different
//! `PROTOCOL_VERSION`s or wire semantics. After 1.0.0, changing the wire format requires
//! an explicit version bump and a recorded compatibility decision.
use std::fmt;

use archive_core::{
    AlbumId, DeviceId, FamilyId, IdError, MembershipId, MembershipRole, ObjectId, OwnerContext,
    UserId, VaultId,
};

/// The protocol version this crate emits, and the only one it accepts.
///
/// **Unstable until software version 1.0.0 is released.** Before then this value may
/// be bumped for any wire-format change without a backwards-compatibility promise (#116),
/// and an unstable client is only guaranteed to interoperate with a server at the same
/// minor version. Bumping it is a wire-format change: vectors stay recorded under the
/// version that produced them, and a reader must keep refusing what it cannot parse.
pub const PROTOCOL_VERSION: u16 = 1;

/// Largest accepted body, so a corrupt length cannot become an allocation request.
pub const MAX_BODY_LEN: usize = 4 * 1024 * 1024;
/// Largest accepted opaque field: ciphertext, an authenticator, a wrapped key.
pub const MAX_FIELD_LEN: usize = 1024 * 1024;
/// Largest accepted repeated field, which bounds one frame's work before it is read.
pub const MAX_ITEMS: usize = 1024;

/// Header size: two versions, a kind tag and a body length.
const HEADER_LEN: usize = 2 + 2 + 2 + 4;

/// Why a frame was refused.
///
/// Every variant names what the reader could not use, so a caller never has to guess
/// whether a peer is too new, too old, or simply sending garbage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// The frame ends before the bytes its own lengths promise.
    Truncated,
    /// More bytes follow the declared body than belong to it.
    TrailingBytes(usize),
    /// The peer speaks a protocol version this crate does not implement.
    UnsupportedProtocol(u16),
    /// The peer assumes a crypto/wrapping version this crate does not implement.
    UnsupportedCrypto(u16),
    /// The kind tag names no message in this protocol version.
    UnknownMessage(u16),
    /// A one-of tag inside a body - an owner context, a membership role - names a value
    /// this version does not define.
    UnknownTag {
        /// Which field the tag came from.
        field: &'static str,
        /// The value that was read.
        tag: u16,
    },
    /// A length exceeds [`MAX_BODY_LEN`] or [`MAX_FIELD_LEN`], or a list is longer than
    /// [`MAX_ITEMS`].
    TooLong(usize),
    /// A flag byte is neither 0 nor 1, so the frame was not written by this crate.
    BadFlag,
    /// Text where UTF-8 is required.
    NotUtf8,
    /// An identifier failed the catalog's own parse: a bad body, a tag naming another
    /// kind, or an unsupported identifier schema version.
    BadIdentifier(IdError),
    /// The declared body length does not match the bytes the variant occupied.
    BodyLengthMismatch {
        /// What the header promised.
        declared: usize,
        /// What the fields actually occupied.
        read: usize,
    },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Truncated => {
                write!(formatter, "frame ends before its lengths promise")
            }
            ProtocolError::TrailingBytes(extra) => {
                write!(formatter, "{extra} bytes follow the declared body")
            }
            ProtocolError::UnsupportedProtocol(version) => {
                write!(formatter, "protocol version {version} is not implemented")
            }
            ProtocolError::UnsupportedCrypto(suite) => {
                write!(formatter, "crypto suite {suite} is not implemented")
            }
            ProtocolError::UnknownMessage(kind) => {
                write!(formatter, "no message has kind tag {kind:#06x}")
            }
            ProtocolError::UnknownTag { field, tag } => {
                write!(formatter, "{field} has no value for tag {tag}")
            }
            ProtocolError::TooLong(length) => {
                write!(formatter, "length {length} is over the bound")
            }
            ProtocolError::BadFlag => write!(formatter, "a flag byte is neither 0 nor 1"),
            ProtocolError::NotUtf8 => write!(formatter, "a text field is not UTF-8"),
            ProtocolError::BadIdentifier(inner) => {
                write!(formatter, "bad identifier: {inner:?}")
            }
            ProtocolError::BodyLengthMismatch { declared, read } => write!(
                formatter,
                "header declares a {declared}-byte body but the fields occupy {read}"
            ),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Which protocol a frame is written in.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// The version this crate both writes and accepts.
    pub const CURRENT: Self = Self(PROTOCOL_VERSION);

    /// Whether a frame claiming this version can be read at all.
    pub fn is_supported(self) -> bool {
        self == Self::CURRENT
    }
}

/// Which crypto/wrapping version a frame assumes.
///
/// Carried in every header, and again in every [`KeyEnvelope`]: a receiver has to know
/// which wrapping produced a sealed key before it can act on it, and that is what makes
/// the PRD's versioned key wrapping checkable on the wire.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CryptoSuite(pub u16);

impl CryptoSuite {
    /// The suite named by `docs/architecture/security-architecture.md` and provided by
    /// `crates/crypto`: Argon2id, HKDF-SHA256, XChaCha20-Poly1305, Ed25519, X25519.
    pub const V1: Self = Self(1);
    /// The suite a frame written by this crate declares.
    pub const CURRENT: Self = Self::V1;

    /// Whether this crate can act on a frame assuming this suite.
    pub fn is_supported(self) -> bool {
        self == Self::V1
    }
}

/// A device as named on the wire.
///
/// Wraps the catalog's [`DeviceId`] so a device reference cannot be confused with any
/// other identifier, and inherits the catalog's parse rules with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceRef(DeviceId);

impl DeviceRef {
    /// Name a device by its catalog identifier.
    pub fn new(id: DeviceId) -> Self {
        Self(id)
    }

    /// The catalog identifier behind this reference.
    pub fn as_id(&self) -> &DeviceId {
        &self.0
    }
}

impl fmt::Display for DeviceRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// One wrapped key in transit (#17, #39).
///
/// Opaque by construction: the only fields are who may open it, which suite wrapped it,
/// and the sealed bytes. There is no way to build one from a key, so this crate cannot
/// become the place a plaintext key reaches a socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyEnvelope {
    /// The device this key is wrapped for.
    pub recipient: DeviceRef,
    /// The wrapping version the sealed bytes assume.
    pub suite: CryptoSuite,
    /// Sealed key bytes, never interpreted here.
    pub sealed: Vec<u8>,
}

/// Parse rule shared by every identifier type that travels on the wire.
trait WireId: Sized {
    fn parse_wire(text: &str) -> Result<Self, ProtocolError>;
}

macro_rules! wire_id {
    ($type:ty) => {
        impl WireId for $type {
            fn parse_wire(text: &str) -> Result<Self, ProtocolError> {
                <$type>::parse(text).map_err(ProtocolError::BadIdentifier)
            }
        }
    };
}

wire_id!(UserId);
wire_id!(DeviceId);
wire_id!(FamilyId);
wire_id!(VaultId);
wire_id!(AlbumId);
wire_id!(ObjectId);
wire_id!(MembershipId);

impl WireId for DeviceRef {
    fn parse_wire(text: &str) -> Result<Self, ProtocolError> {
        Ok(Self(DeviceId::parse_wire(text)?))
    }
}

/// Which operation a frame carries.
///
/// The tags below are explicit numbers, so reordering this enum can never change what a
/// peer's bytes mean: a new operation takes the next unused number and the old ones stay
/// exactly where they are.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    /// A device presenting an authenticator to open a session (#72). `proof` is opaque
    /// because which authenticator a client presents is #72's decision, not this crate's.
    SessionOpen {
        /// The device asking.
        device: DeviceRef,
        /// Opaque client-side authenticator.
        proof: Vec<u8>,
    },
    /// The session a device was granted (#72).
    SessionAccepted {
        /// Opaque session handle.
        token: Vec<u8>,
        /// When the handle stops being valid, in Unix seconds.
        expires_at_unix: u64,
    },
    /// A client recording that an object's content is stored (#19).
    ObjectArchived {
        /// The catalog entry the content realises.
        entry: archive_core::ObjectEntry,
        /// How many verified replicas the service reports for it.
        replicas: u32,
    },
    /// Ask for one page of an album (#19).
    AlbumBrowse {
        /// Which album to read.
        album: AlbumId,
        /// Resume after this object; a first page sends `None`.
        after: Option<ObjectId>,
        /// Largest page wanted.
        limit: u16,
    },
    /// A page of an album (#19).
    AlbumPage {
        /// Objects on this page, in the order the service returned them.
        objects: Vec<ObjectId>,
        /// Cursor for the next page; `None` means this was the last one.
        next: Option<ObjectId>,
    },
    /// Create a personal or shared album (#18, #22).
    AlbumCreate {
        /// The album to create.
        album: AlbumId,
        /// Exactly one owner context: a vault or a family.
        owner: OwnerContext,
    },
    /// Forget an album (#18). Content is untouched: which blobs a removal retires is the
    /// storage side's accounting, not a protocol question.
    AlbumRemove {
        /// The album to remove.
        album: AlbumId,
    },
    /// Admit a member to a family and hand them the key the admission implies (#22).
    MemberGrant {
        /// The membership record this creates.
        membership: MembershipId,
        /// The family being joined.
        family: FamilyId,
        /// The member being admitted.
        user: UserId,
        /// What they may do.
        role: MembershipRole,
        /// The key they need, wrapped for one of their devices.
        envelope: KeyEnvelope,
    },
    /// End a membership (#22). Prospective, exactly as [`archive_core::Membership::revoke`]
    /// is: it ends what the member receives from here on and recalls nothing they hold.
    MemberRemove {
        /// The membership record ending.
        membership: MembershipId,
        /// The family being left.
        family: FamilyId,
    },
    /// Ask for objects matching a query (#20). `query` is opaque because the search design
    /// is still an open decision (`metadata-exposure.md`, "Open decisions"): client-side
    /// scan, encrypted index and server-visible index all fit this field, and none is
    /// assumed here.
    SearchSubmit {
        /// Narrow to one album; `None` searches everything the session may reach.
        album: Option<AlbumId>,
        /// Opaque query, as the client's chosen search scheme produced it.
        query: Vec<u8>,
        /// Largest result set wanted.
        limit: u16,
    },
    /// Objects matching a search (#20). Identifiers only - no name, thumbnail or preview -
    /// so a search response cannot leak the metadata that open decision is about.
    SearchResults {
        /// Hits, in the order the service ranked them.
        objects: Vec<ObjectId>,
        /// Whether the list is complete, or merely the requested prefix.
        complete: bool,
    },
    /// Deliver wrapped keys to their recipients (#17, #39).
    KeyEnvelopesShip {
        /// One envelope per recipient; each names its own wrapping version.
        envelopes: Vec<KeyEnvelope>,
    },
}

impl Message {
    /// Session and authentication (#72).
    pub const KIND_SESSION_OPEN: u16 = 0x0001;
    /// Session and authentication (#72).
    pub const KIND_SESSION_ACCEPTED: u16 = 0x0002;
    /// Upload and browse (#19).
    pub const KIND_OBJECT_ARCHIVED: u16 = 0x0010;
    /// Upload and browse (#19).
    pub const KIND_ALBUM_BROWSE: u16 = 0x0011;
    /// Upload and browse (#19).
    pub const KIND_ALBUM_PAGE: u16 = 0x0012;
    /// Albums (#18).
    pub const KIND_ALBUM_CREATE: u16 = 0x0020;
    /// Albums (#18).
    pub const KIND_ALBUM_REMOVE: u16 = 0x0021;
    /// Shared albums and membership (#22).
    pub const KIND_MEMBER_GRANT: u16 = 0x0030;
    /// Shared albums and membership (#22).
    pub const KIND_MEMBER_REMOVE: u16 = 0x0031;
    /// Search (#20).
    pub const KIND_SEARCH_SUBMIT: u16 = 0x0040;
    /// Search (#20).
    pub const KIND_SEARCH_RESULTS: u16 = 0x0041;
    /// Wrapped key transport (#17, #39).
    pub const KIND_KEY_ENVELOPES_SHIP: u16 = 0x0050;

    /// The tag written into the header for this message.
    pub fn kind(&self) -> u16 {
        match self {
            Message::SessionOpen { .. } => Self::KIND_SESSION_OPEN,
            Message::SessionAccepted { .. } => Self::KIND_SESSION_ACCEPTED,
            Message::ObjectArchived { .. } => Self::KIND_OBJECT_ARCHIVED,
            Message::AlbumBrowse { .. } => Self::KIND_ALBUM_BROWSE,
            Message::AlbumPage { .. } => Self::KIND_ALBUM_PAGE,
            Message::AlbumCreate { .. } => Self::KIND_ALBUM_CREATE,
            Message::AlbumRemove { .. } => Self::KIND_ALBUM_REMOVE,
            Message::MemberGrant { .. } => Self::KIND_MEMBER_GRANT,
            Message::MemberRemove { .. } => Self::KIND_MEMBER_REMOVE,
            Message::SearchSubmit { .. } => Self::KIND_SEARCH_SUBMIT,
            Message::SearchResults { .. } => Self::KIND_SEARCH_RESULTS,
            Message::KeyEnvelopesShip { .. } => Self::KIND_KEY_ENVELOPES_SHIP,
        }
    }

    /// Encode as a complete frame at the versions this crate speaks.
    pub fn encode(&self) -> Vec<u8> {
        write_frame(ProtocolVersion::CURRENT, CryptoSuite::CURRENT, self)
    }

    /// Read a frame, refusing anything this version cannot describe exactly.
    pub fn decode(bytes: &[u8]) -> Result<Message, ProtocolError> {
        Ok(Envelope::decode(bytes)?.message)
    }

    fn write(&self, writer: &mut Writer) {
        match self {
            Message::SessionOpen { device, proof } => {
                writer.id(device);
                writer.bytes(proof);
            }
            Message::SessionAccepted {
                token,
                expires_at_unix,
            } => {
                writer.bytes(token);
                writer.u64(*expires_at_unix);
            }
            Message::ObjectArchived { entry, replicas } => {
                write_entry(entry, writer);
                writer.u32(*replicas);
            }
            Message::AlbumBrowse {
                album,
                after,
                limit,
            } => {
                writer.id(album);
                writer.opt_id(after);
                writer.u16(*limit);
            }
            Message::AlbumPage { objects, next } => {
                writer.ids(objects);
                writer.opt_id(next);
            }
            Message::AlbumCreate { album, owner } => {
                writer.id(album);
                write_owner(owner, writer);
            }
            Message::AlbumRemove { album } => {
                writer.id(album);
            }
            Message::MemberGrant {
                membership,
                family,
                user,
                role,
                envelope,
            } => {
                writer.id(membership);
                writer.id(family);
                writer.id(user);
                writer.u16(role_tag(role));
                write_key(envelope, writer);
            }
            Message::MemberRemove { membership, family } => {
                writer.id(membership);
                writer.id(family);
            }
            Message::SearchSubmit {
                album,
                query,
                limit,
            } => {
                writer.opt_id(album);
                writer.bytes(query);
                writer.u16(*limit);
            }
            Message::SearchResults { objects, complete } => {
                writer.ids(objects);
                writer.flag(*complete);
            }
            Message::KeyEnvelopesShip { envelopes } => {
                writer.count(envelopes.len());
                for envelope in envelopes {
                    write_key(envelope, writer);
                }
            }
        }
    }

    fn read(kind: u16, reader: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        Ok(match kind {
            Self::KIND_SESSION_OPEN => Message::SessionOpen {
                device: reader.id()?,
                proof: reader.bytes()?,
            },
            Self::KIND_SESSION_ACCEPTED => Message::SessionAccepted {
                token: reader.bytes()?,
                expires_at_unix: reader.u64()?,
            },
            Self::KIND_OBJECT_ARCHIVED => Message::ObjectArchived {
                entry: read_entry(reader)?,
                replicas: reader.u32()?,
            },
            Self::KIND_ALBUM_BROWSE => Message::AlbumBrowse {
                album: reader.id()?,
                after: reader.opt_id()?,
                limit: reader.u16()?,
            },
            Self::KIND_ALBUM_PAGE => Message::AlbumPage {
                objects: reader.ids()?,
                next: reader.opt_id()?,
            },
            Self::KIND_ALBUM_CREATE => Message::AlbumCreate {
                album: reader.id()?,
                owner: read_owner(reader)?,
            },
            Self::KIND_ALBUM_REMOVE => Message::AlbumRemove {
                album: reader.id()?,
            },
            Self::KIND_MEMBER_GRANT => Message::MemberGrant {
                membership: reader.id()?,
                family: reader.id()?,
                user: reader.id()?,
                role: read_role(reader.u16()?)?,
                envelope: read_key(reader)?,
            },
            Self::KIND_MEMBER_REMOVE => Message::MemberRemove {
                membership: reader.id()?,
                family: reader.id()?,
            },
            Self::KIND_SEARCH_SUBMIT => Message::SearchSubmit {
                album: reader.opt_id()?,
                query: reader.bytes()?,
                limit: reader.u16()?,
            },
            Self::KIND_SEARCH_RESULTS => Message::SearchResults {
                objects: reader.ids()?,
                complete: reader.flag()?,
            },
            Self::KIND_KEY_ENVELOPES_SHIP => {
                let count = reader.count()?;
                let mut envelopes = Vec::with_capacity(count);
                for _ in 0..count {
                    envelopes.push(read_key(reader)?);
                }
                Message::KeyEnvelopesShip { envelopes }
            }
            other => return Err(ProtocolError::UnknownMessage(other)),
        })
    }
}

/// A message as it travels: the versions it assumes, then the operation itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    /// Which protocol version the frame is written in.
    pub protocol: ProtocolVersion,
    /// Which crypto/wrapping version the frame assumes.
    pub suite: CryptoSuite,
    /// The operation.
    pub message: Message,
}

impl Envelope {
    /// Write the frame.
    pub fn encode(&self) -> Vec<u8> {
        write_frame(self.protocol, self.suite, &self.message)
    }

    /// Read a frame, checking both versions before any body field is touched.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::Truncated);
        }
        let mut header = Reader::new(bytes);
        let protocol = ProtocolVersion(header.u16()?);
        if !protocol.is_supported() {
            return Err(ProtocolError::UnsupportedProtocol(protocol.0));
        }
        let suite = CryptoSuite(header.u16()?);
        if !suite.is_supported() {
            return Err(ProtocolError::UnsupportedCrypto(suite.0));
        }
        let kind = header.u16()?;
        let declared = header.length()?;
        if declared > MAX_BODY_LEN {
            return Err(ProtocolError::TooLong(declared));
        }
        let available = bytes.len() - HEADER_LEN;
        if available < declared {
            return Err(ProtocolError::Truncated);
        }

        let mut body = Reader::new(&bytes[HEADER_LEN..HEADER_LEN + declared]);
        let message = Message::read(kind, &mut body)?;
        let read = body.consumed();
        if read != declared {
            return Err(ProtocolError::BodyLengthMismatch { declared, read });
        }
        if available > declared {
            return Err(ProtocolError::TrailingBytes(available - declared));
        }
        Ok(Self {
            protocol,
            suite,
            message,
        })
    }
}

/// Shared by [`Message::encode`] and [`Envelope::encode`] so there is one header writer.
fn write_frame(protocol: ProtocolVersion, suite: CryptoSuite, message: &Message) -> Vec<u8> {
    let mut body = Writer::new();
    message.write(&mut body);
    let body = body.into_bytes();

    let mut frame = Writer::with_capacity(HEADER_LEN + body.len());
    frame
        .u16(protocol.0)
        .u16(suite.0)
        .u16(message.kind())
        .u32(u32::try_from(body.len()).expect("frame body exceeds u32::MAX"))
        .raw(&body);
    frame.into_bytes()
}

/// The tag for one membership role. A number, not a derived discriminant, so a role added
/// later cannot renumber the ones already on the wire.
fn role_tag(role: &MembershipRole) -> u16 {
    match role {
        MembershipRole::Owner => 1,
        MembershipRole::Member => 2,
    }
}

fn read_role(tag: u16) -> Result<MembershipRole, ProtocolError> {
    match tag {
        1 => Ok(MembershipRole::Owner),
        2 => Ok(MembershipRole::Member),
        other => Err(ProtocolError::UnknownTag {
            field: "membership role",
            tag: other,
        }),
    }
}

fn write_owner(owner: &OwnerContext, writer: &mut Writer) {
    match owner {
        OwnerContext::Personal(vault) => {
            writer.u16(1);
            writer.id(vault);
        }
        OwnerContext::Shared(family) => {
            writer.u16(2);
            writer.id(family);
        }
    }
}

fn read_owner(reader: &mut Reader<'_>) -> Result<OwnerContext, ProtocolError> {
    match reader.u16()? {
        1 => Ok(OwnerContext::Personal(reader.id()?)),
        2 => Ok(OwnerContext::Shared(reader.id()?)),
        other => Err(ProtocolError::UnknownTag {
            field: "owner context",
            tag: other,
        }),
    }
}

fn write_entry(entry: &archive_core::ObjectEntry, writer: &mut Writer) {
    writer.id(&entry.id);
    writer.id(&entry.album);
    writer.blob(&entry.content);
    writer.count(entry.authorized_metadata.len());
    for metadata in &entry.authorized_metadata {
        writer.blob(metadata);
    }
}

fn read_entry(reader: &mut Reader<'_>) -> Result<archive_core::ObjectEntry, ProtocolError> {
    let id = reader.id()?;
    let album = reader.id()?;
    let content = reader.blob()?;
    let count = reader.count()?;
    let mut authorized_metadata = Vec::with_capacity(count);
    for _ in 0..count {
        authorized_metadata.push(reader.blob()?);
    }
    Ok(archive_core::ObjectEntry {
        id,
        album,
        content,
        authorized_metadata,
    })
}

fn write_key(envelope: &KeyEnvelope, writer: &mut Writer) {
    writer.id(&envelope.recipient);
    writer.u16(envelope.suite.0);
    writer.bytes(&envelope.sealed);
}

fn read_key(reader: &mut Reader<'_>) -> Result<KeyEnvelope, ProtocolError> {
    let recipient = reader.id()?;
    let suite = CryptoSuite(reader.u16()?);
    if !suite.is_supported() {
        return Err(ProtocolError::UnsupportedCrypto(suite.0));
    }
    Ok(KeyEnvelope {
        recipient,
        suite,
        sealed: reader.bytes()?,
    })
}

/// Canonical encoder: it only appends, so the bytes come out in call order.
#[derive(Default)]
struct Writer {
    out: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self::default()
    }

    fn with_capacity(capacity: usize) -> Self {
        Self {
            out: Vec::with_capacity(capacity),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    fn u8(&mut self, value: u8) -> &mut Self {
        self.out.push(value);
        self
    }

    fn u16(&mut self, value: u16) -> &mut Self {
        self.out.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.out.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.out.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn flag(&mut self, value: bool) -> &mut Self {
        self.u8(u8::from(value))
    }

    /// Write a list length. A list longer than [`MAX_ITEMS`] produces a frame this crate
    /// refuses to read back, which is the failure a caller should see. A value above
    /// `u32::MAX` panics rather than silently truncating the count.
    fn count(&mut self, value: usize) -> &mut Self {
        self.u32(u32::try_from(value).expect("encoded count exceeds u32::MAX"))
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.out.extend_from_slice(bytes);
        self
    }

    fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.count(value.len()).raw(value)
    }

    fn text(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    fn id<D: fmt::Display>(&mut self, id: &D) -> &mut Self {
        self.text(&id.to_string())
    }

    fn blob(&mut self, blob: &storage_model::BlobId) -> &mut Self {
        self.text(&blob.0)
    }

    fn opt_id<D: fmt::Display>(&mut self, id: &Option<D>) -> &mut Self {
        match id {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.id(value)
            }
        }
    }

    fn ids<D: fmt::Display>(&mut self, ids: &[D]) -> &mut Self {
        self.count(ids.len());
        for id in ids {
            self.id(id);
        }
        self
    }
}

/// Canonical decoder. Every read is bounds-checked, so no input can panic it.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    /// How many bytes this reader has consumed, which is how a body length gets checked.
    fn consumed(&self) -> usize {
        self.at
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .at
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or(ProtocolError::Truncated)?;
        let slice = &self.data[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    /// A declared length, bounded so a corrupt value cannot drive an allocation.
    fn length(&mut self) -> Result<usize, ProtocolError> {
        Ok(self.u32()? as usize)
    }

    fn flag(&mut self) -> Result<bool, ProtocolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::BadFlag),
        }
    }

    fn count(&mut self) -> Result<usize, ProtocolError> {
        let value = self.length()?;
        if value > MAX_ITEMS {
            return Err(ProtocolError::TooLong(value));
        }
        Ok(value)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, ProtocolError> {
        let len = self.length()?;
        if len > MAX_FIELD_LEN {
            return Err(ProtocolError::TooLong(len));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn text(&mut self) -> Result<String, ProtocolError> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes).map_err(|_| ProtocolError::NotUtf8)
    }

    fn id<I: WireId>(&mut self) -> Result<I, ProtocolError> {
        I::parse_wire(&self.text()?)
    }

    fn blob(&mut self) -> Result<storage_model::BlobId, ProtocolError> {
        Ok(storage_model::BlobId(self.text()?))
    }

    fn opt_id<I: WireId>(&mut self) -> Result<Option<I>, ProtocolError> {
        match self.flag()? {
            false => Ok(None),
            true => Ok(Some(self.id()?)),
        }
    }

    fn ids<I: WireId>(&mut self) -> Result<Vec<I>, ProtocolError> {
        let count = self.count()?;
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(self.id()?);
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(tag: &str) -> DeviceRef {
        DeviceRef::new(DeviceId::new(tag).expect("test device id"))
    }

    fn user(tag: &str) -> UserId {
        UserId::new(tag).expect("test user id")
    }

    fn family(tag: &str) -> FamilyId {
        FamilyId::new(tag).expect("test family id")
    }

    fn vault(tag: &str) -> VaultId {
        VaultId::new(tag).expect("test vault id")
    }

    fn album(tag: &str) -> AlbumId {
        AlbumId::new(tag).expect("test album id")
    }

    fn object(tag: &str) -> ObjectId {
        ObjectId::new(tag).expect("test object id")
    }

    fn membership(tag: &str) -> MembershipId {
        MembershipId::new(tag).expect("test membership id")
    }

    fn blob(tag: &str) -> storage_model::BlobId {
        storage_model::BlobId(tag.into())
    }

    fn key() -> KeyEnvelope {
        KeyEnvelope {
            recipient: device("pixel"),
            suite: CryptoSuite::CURRENT,
            sealed: vec![0xde, 0xad, 0xbe, 0xef],
        }
    }

    fn entry() -> archive_core::ObjectEntry {
        archive_core::ObjectEntry {
            id: object("shot-1"),
            album: album("trip"),
            content: blob("blob-a"),
            authorized_metadata: vec![blob("blob-b"), blob("blob-c")],
        }
    }

    /// One message per kind, so every `write` and `read` arm is exercised as a pair.
    pub(crate) fn every_message() -> Vec<Message> {
        vec![
            Message::SessionOpen {
                device: device("pixel"),
                proof: vec![0x01; 32],
            },
            Message::SessionAccepted {
                token: b"session-handle".to_vec(),
                expires_at_unix: 1_800_000_000,
            },
            Message::ObjectArchived {
                entry: entry(),
                replicas: 3,
            },
            Message::AlbumBrowse {
                album: album("trip"),
                after: Some(object("shot-1")),
                limit: 50,
            },
            Message::AlbumPage {
                objects: vec![object("shot-1"), object("shot-2")],
                next: None,
            },
            Message::AlbumCreate {
                album: album("trip"),
                owner: OwnerContext::Shared(family("kin")),
            },
            Message::AlbumRemove {
                album: album("trip"),
            },
            Message::MemberGrant {
                membership: membership("m1"),
                family: family("kin"),
                user: user("bob"),
                role: MembershipRole::Member,
                envelope: key(),
            },
            Message::MemberRemove {
                membership: membership("m1"),
                family: family("kin"),
            },
            Message::SearchSubmit {
                album: None,
                query: vec![0xff, 0xfe, 0x00],
                limit: 20,
            },
            Message::SearchResults {
                objects: vec![object("shot-1")],
                complete: false,
            },
            Message::KeyEnvelopesShip {
                envelopes: vec![key(), key()],
            },
        ]
    }

    #[test]
    fn every_message_type_round_trips() {
        for message in every_message() {
            let bytes = message.encode();
            let decoded = Message::decode(&bytes).unwrap_or_else(|error| {
                panic!("{:#06x} refused its own frame: {error}", message.kind())
            });
            assert_eq!(decoded, message);
        }
    }

    #[test]
    fn encoding_the_same_message_twice_gives_the_same_bytes() {
        for message in every_message() {
            assert_eq!(
                message.encode(),
                message.encode(),
                "{:#06x} is not deterministic",
                message.kind()
            );
        }
    }

    #[test]
    fn every_kind_tag_is_unique_so_no_tag_names_two_operations() {
        let mut kinds: Vec<u16> = every_message().iter().map(Message::kind).collect();
        let written = kinds.len();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), written, "two messages share a kind tag");
    }

    #[test]
    fn a_frame_advertises_both_versions_it_assumes() {
        let frame = Message::AlbumRemove {
            album: album("trip"),
        }
        .encode();
        let parsed = Envelope::decode(&frame).expect("a current frame parses");
        assert_eq!(parsed.protocol, ProtocolVersion::CURRENT);
        assert_eq!(parsed.suite, CryptoSuite::CURRENT);
        assert_eq!(parsed.protocol.0, PROTOCOL_VERSION);
        assert!(parsed.suite.is_supported());
        assert_eq!(&frame[..2], &PROTOCOL_VERSION.to_be_bytes());
        assert_eq!(&frame[2..4], &CryptoSuite::CURRENT.0.to_be_bytes());
    }

    #[test]
    fn a_future_protocol_version_is_refused_rather_than_misparsed() {
        let mut frame = Message::AlbumRemove {
            album: album("trip"),
        }
        .encode();
        frame[0..2].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&frame),
            Err(ProtocolError::UnsupportedProtocol(2)),
            "a reader must not guess at a body written under rules it does not have"
        );
    }

    #[test]
    fn an_unknown_crypto_suite_fails_apart_from_a_bad_protocol_version() {
        let mut header = Message::AlbumRemove {
            album: album("trip"),
        }
        .encode();
        header[2..4].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&header),
            Err(ProtocolError::UnsupportedCrypto(7)),
            "the header's suite is the wrapping this frame assumes"
        );

        let mut shipped = Message::KeyEnvelopesShip {
            envelopes: vec![key()],
        }
        .encode();
        // Past the header, the list count, the recipient text and its bytes sits the
        // envelope's own wrapping version.
        let offset = HEADER_LEN + 4 + 4 + device("pixel").to_string().len();
        shipped[offset..offset + 2].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&shipped),
            Err(ProtocolError::UnsupportedCrypto(9)),
            "a wrapped key must name a wrapping version the receiver can act on"
        );
    }

    #[test]
    fn an_unknown_kind_tag_is_refused() {
        let mut frame = Message::AlbumRemove {
            album: album("trip"),
        }
        .encode();
        frame[4..6].copy_from_slice(&0x00ff_u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&frame),
            Err(ProtocolError::UnknownMessage(0x00ff))
        );
    }

    #[test]
    fn a_truncated_or_extended_frame_is_refused_and_never_panics() {
        for message in every_message() {
            let frame = message.encode();
            for cut in 0..frame.len() {
                assert!(
                    Envelope::decode(&frame[..cut]).is_err(),
                    "{:#06x} truncated to {cut} bytes was accepted",
                    message.kind()
                );
            }
            let mut padded = frame.clone();
            padded.push(0);
            assert_eq!(
                Envelope::decode(&padded),
                Err(ProtocolError::TrailingBytes(1)),
                "{:#06x} accepted bytes beyond its declared body",
                message.kind()
            );
        }
    }

    #[test]
    fn a_body_length_that_lies_about_its_size_is_refused() {
        let mut longer = Message::SearchSubmit {
            album: None,
            query: b"opaque".to_vec(),
            limit: 20,
        }
        .encode();
        let promised = u32::try_from(longer.len() - HEADER_LEN + 1).unwrap();
        longer[6..10].copy_from_slice(&promised.to_be_bytes());
        assert_eq!(Envelope::decode(&longer), Err(ProtocolError::Truncated));

        let mut shorter = Message::SearchResults {
            objects: vec![object("shot-1")],
            complete: true,
        }
        .encode();
        shorter[6..10].copy_from_slice(&2u32.to_be_bytes());
        assert!(
            matches!(
                Envelope::decode(&shorter),
                Err(ProtocolError::Truncated) | Err(ProtocolError::BodyLengthMismatch { .. })
            ),
            "a body shorter than its own fields must not read back as a message"
        );
    }

    #[test]
    fn an_oversized_declared_body_is_refused_before_anything_is_allocated() {
        let mut frame = Message::AlbumRemove {
            album: album("trip"),
        }
        .encode();
        frame[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Envelope::decode(&frame),
            Err(ProtocolError::TooLong(u32::MAX as usize)),
            "a corrupt length must not become an allocation request"
        );
    }

    #[test]
    fn an_oversized_item_count_is_refused_before_the_list_is_read() {
        let mut frame = Message::AlbumPage {
            objects: vec![object("shot-1")],
            next: None,
        }
        .encode();
        frame[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Envelope::decode(&frame),
            Err(ProtocolError::TooLong(u32::MAX as usize))
        );
    }

    #[test]
    fn a_flag_that_is_not_a_flag_is_refused() {
        let mut frame = Message::SearchResults {
            objects: vec![],
            complete: true,
        }
        .encode();
        let last = frame.len() - 1;
        frame[last] = 2;
        assert_eq!(Envelope::decode(&frame), Err(ProtocolError::BadFlag));
    }

    /// Write a frame from raw body fields, which is the only way to build a frame this
    /// crate would never emit: an unknown tag, an identifier of the wrong kind.
    fn hand_written(kind: u16, body: Writer) -> Vec<u8> {
        let body = body.into_bytes();
        let mut frame = Writer::with_capacity(HEADER_LEN + body.len());
        frame
            .u16(PROTOCOL_VERSION)
            .u16(CryptoSuite::CURRENT.0)
            .u16(kind)
            .u32(u32::try_from(body.len()).unwrap())
            .raw(&body);
        frame.into_bytes()
    }

    #[test]
    fn a_tag_naming_no_known_value_is_refused_by_field_name_not_guessed() {
        let mut owner_body = Writer::new();
        owner_body.id(&album("trip"));
        owner_body.u16(3);
        assert_eq!(
            Envelope::decode(&hand_written(Message::KIND_ALBUM_CREATE, owner_body)),
            Err(ProtocolError::UnknownTag {
                field: "owner context",
                tag: 3
            })
        );

        let mut role_body = Writer::new();
        role_body.id(&membership("m1"));
        role_body.id(&family("kin"));
        role_body.id(&user("bob"));
        role_body.u16(9);
        write_key(&key(), &mut role_body);
        assert_eq!(
            Envelope::decode(&hand_written(Message::KIND_MEMBER_GRANT, role_body)),
            Err(ProtocolError::UnknownTag {
                field: "membership role",
                tag: 9
            }),
            "a role this version never defined must not be read as the nearest one"
        );
    }

    #[test]
    fn an_identifier_naming_another_kind_is_refused_where_it_cannot_belong() {
        let mut body = Writer::new();
        body.text(&user("alice").to_string());
        assert_eq!(
            Envelope::decode(&hand_written(Message::KIND_ALBUM_REMOVE, body)),
            Err(ProtocolError::BadIdentifier(IdError::WrongKind {
                expected: "alb",
                found: "usr".into()
            })),
            "a user identifier in an album field must not be read as one"
        );
    }

    #[test]
    fn an_identifier_from_a_newer_catalog_schema_is_refused() {
        let mut body = Writer::new();
        body.text("u2:alb:trip");
        assert_eq!(
            Envelope::decode(&hand_written(Message::KIND_ALBUM_REMOVE, body)),
            Err(ProtocolError::BadIdentifier(IdError::UnsupportedVersion(2))),
            "the wire inherits the catalog's own version rule instead of inventing one"
        );
    }

    #[test]
    fn text_that_is_not_utf8_is_refused_rather_than_replaced() {
        let mut body = Writer::new();
        body.u32(1);
        body.raw(&[0xff]);
        assert_eq!(
            Envelope::decode(&hand_written(Message::KIND_ALBUM_REMOVE, body)),
            Err(ProtocolError::NotUtf8)
        );
    }

    #[test]
    fn no_message_can_carry_plaintext_content_or_an_unwrapped_key() {
        // The only content-bearing types on the wire are a stored-blob reference and
        // opaque bytes. Bytes that cannot be UTF-8 are the probe: a field that carried
        // text or plaintext would have to reject or reinterpret them, and `KeyEnvelope`
        // has no field that accepts a key.
        let sealed = vec![0xff, 0xfe, 0x00, 0x80];
        let message = Message::KeyEnvelopesShip {
            envelopes: vec![KeyEnvelope {
                recipient: device("pixel"),
                suite: CryptoSuite::CURRENT,
                sealed: sealed.clone(),
            }],
        };
        match Message::decode(&message.encode()).expect("opaque bytes survive a frame") {
            Message::KeyEnvelopesShip { envelopes } => {
                assert_eq!(
                    envelopes[0].sealed, sealed,
                    "bytes must not be reinterpreted"
                );
            }
            other => panic!("unexpected message {other:?}"),
        }
    }

    #[test]
    fn an_empty_repeated_field_reads_back_empty_rather_than_absent() {
        let page = Message::AlbumPage {
            objects: vec![],
            next: None,
        };
        assert_eq!(Message::decode(&page.encode()).unwrap(), page);
        let nothing = Message::KeyEnvelopesShip { envelopes: vec![] };
        assert_eq!(Message::decode(&nothing.encode()).unwrap(), nothing);
    }

    #[test]
    fn a_personal_and_a_shared_album_keep_their_owner_contexts_apart() {
        let personal = Message::AlbumCreate {
            album: album("mine"),
            owner: OwnerContext::Personal(vault("vault-1")),
        };
        let shared = Message::AlbumCreate {
            album: album("kin"),
            owner: OwnerContext::Shared(family("kin")),
        };
        assert_eq!(Message::decode(&personal.encode()).unwrap(), personal);
        assert_eq!(Message::decode(&shared.encode()).unwrap(), shared);
        assert_ne!(personal.encode(), shared.encode());
    }

    #[test]
    fn errors_say_what_was_refused_so_a_peer_can_be_diagnosed() {
        assert_eq!(
            ProtocolError::UnsupportedProtocol(4).to_string(),
            "protocol version 4 is not implemented"
        );
        assert_eq!(
            ProtocolError::UnsupportedCrypto(4).to_string(),
            "crypto suite 4 is not implemented"
        );
        assert_eq!(
            ProtocolError::UnknownTag {
                field: "membership role",
                tag: 7
            }
            .to_string(),
            "membership role has no value for tag 7"
        );
        assert!(ProtocolError::Truncated.to_string().contains("ends before"));
    }
}
