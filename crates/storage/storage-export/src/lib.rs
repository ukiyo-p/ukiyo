//! Archive inventory and recovery export (issue #16).
//!
//! After an infrastructure change an operator has to answer two questions with
//! nothing but a file they kept: where are the copies this archive holds, and was
//! each one promised durability it can still be checked against? This crate writes
//! that file, reads it back, and verifies it against whatever inventory survived.
//!
//! The document is a closed, line-oriented schema — tab-separated fields, one
//! record per line, in the shape the job journal in `storage_scheduler` already
//! uses. Every value in it is an identifier, an enum tag or an integer, and every
//! record is one of five kinds, so there is no field that can hold a payload or a
//! key and no way to add one: a record kind the reader does not know fails the
//! whole parse, and an identifier holding a control character is refused rather
//! than escaped, so a record cannot smuggle a second line. The limit of that
//! guarantee — opaque identifiers are carried verbatim, because recovery is
//! impossible without them — is stated in `docs/operations/archive-export.md`
//! rather than left implied.
//!
//! Verification never relaxes a requirement. The durability each blob was promised
//! is read from the export and never recomputed from what happens to be available,
//! so a copy the surviving inventory cannot confirm becomes a visible deficit
//! (REQ-STO-006): the gap can only grow, never shrink because it was convenient to
//! look the other way.

use std::collections::{BTreeMap, BTreeSet};

use storage_model::{
    AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
    ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
    StorageSnapshot, VerificationStatus,
};
use storage_policy::{PolicyReport, StoragePolicy, counts_toward_durability, evaluate, validate};

/// The record tag that opens a document, and the version it declares.
const FORMAT_TAG: &str = "ukiyo-export-1";

/// The record tag that closes a document and carries the record count.
const TRAILER_TAG: &str = "T";

/// Longest identifier, label or domain value the format will carry. An armoured
/// key is never this short, so this bound is what keeps a key block out of a field
/// a caller tried to misuse.
pub const MAX_LABEL_BYTES: usize = 128;

/// Words that make an operator's own annotation a place where key material lives.
/// Capabilities and failure-domain values are free text, so an export refuses one
/// named for a secret instead of carrying it off-box.
const KEY_MATERIAL_WORDS: [&str; 12] = [
    "key",
    "dek",
    "kek",
    "seed",
    "secret",
    "password",
    "passphrase",
    "private",
    "pem",
    "envelope",
    "wrapped",
    "credential",
];

/// A document that could not be written or read faithfully.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportError {
    /// The document has no header record.
    MissingHeader,
    /// More than one header record.
    DuplicateHeader,
    /// A record line that is empty, holds the wrong number of fields, repeats a
    /// value, or uses an escape the format does not define.
    MalformedRecord { line: usize, reason: &'static str },
    /// A record tag this reader does not know. A format that grew a field silently
    /// is worse than one that failed loudly.
    UnknownRecord { line: usize },
    /// An identity or label that is empty, holds a control character, or is longer
    /// than the format can carry.
    UnencodableLabel { reason: &'static str },
    /// A capability or failure-domain label named for key material. The variant
    /// carries nothing at all, so a refused value cannot leak through a log line.
    KeyMaterialLabel,
    /// Two records claim the same resource, blob or replica identity.
    DuplicateRecord { kind: &'static str, id: String },
    /// A copy or a set of domains names a resource the export never lists.
    UnknownResource { record: String, resource: String },
    /// A copy belongs to a blob the export promised nothing for, so its durability
    /// could not be checked on restore.
    MissingRequirement { blob: String },
    /// A recorded durability requirement is self-contradictory.
    InvalidRequirement { blob: String },
    /// The document holds no record at all.
    Empty,
    /// The document has no trailer, so it may have been cut short.
    Truncated,
}

/// Why one copy an export recorded could not be confirmed in the surviving
/// inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopyFault {
    /// The inventory holds no replica with this identity.
    Absent,
    /// The resource the copy lived on is not in the surviving inventory.
    ResourceAbsent,
    /// The copy is now recorded on a different resource than the export names, so
    /// the export no longer says where it is.
    Relocated { now_on: ResourceId },
    /// The surviving copy is not the size that was verified, so it is not the
    /// payload the export describes.
    SizeChanged { recorded: u64, observed: u64 },
    /// The copy is present but no longer counts toward durability: not verified,
    /// not healthy, or not available.
    NotDurable,
}

/// One copy the export claims, and what the surviving inventory says about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyFinding {
    pub replica: ReplicaId,
    pub resource: ResourceId,
    pub size_bytes: u64,
    /// `None` means the copy was confirmed: same identity, same resource, same
    /// size, and counting toward durability.
    pub fault: Option<CopyFault>,
}

/// What restoring one blob looks like, measured against the durability the export
/// promised for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobRecovery {
    pub blob: BlobId,
    /// The requirement as exported. It is never lowered to fit the inventory.
    pub requirement: StoragePolicy,
    /// Every copy the export listed, confirmed or not, in stable order.
    pub copies: Vec<CopyFinding>,
    /// The exported requirement evaluated against the surviving inventory, so a
    /// lost copy shows up as a deficit rather than as compliance.
    pub evaluation: PolicyReport,
}

impl BlobRecovery {
    /// Whether every copy the export listed was confirmed. A blob can satisfy its
    /// minimum on the surviving inventory and still be short of the copies it was
    /// meant to hold, so this answers the narrower question.
    pub fn is_intact(&self) -> bool {
        self.copies.iter().all(|finding| finding.fault.is_none())
    }
}

/// The outcome of checking an export against what survived.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub blobs: Vec<BlobRecovery>,
    /// Resources the export lists that the surviving inventory no longer has.
    pub absent_resources: Vec<ResourceId>,
}

impl RecoveryReport {
    /// Blobs whose surviving verified copies fall short of what was promised.
    pub fn short_blobs(&self) -> Vec<BlobId> {
        self.blobs
            .iter()
            .filter(|blob| blob.evaluation.replica_deficit > 0)
            .map(|blob| blob.blob.clone())
            .collect()
    }

    /// The finding for one copy, if the export listed it.
    pub fn finding(&self, blob: &str, replica: &str) -> Option<&CopyFinding> {
        self.blobs
            .iter()
            .find(|recovery| recovery.blob.0 == blob)?
            .copies
            .iter()
            .find(|finding| finding.replica.0 == replica)
    }
}

/// An archive inventory, the durability promised for each blob in it, and the
/// copies held for each.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportDocument {
    /// When the inventory was taken, so a stale export is recognizable.
    pub generated_at_unix: u64,
    pub resources: BTreeMap<ResourceId, StorageResource>,
    pub requirements: BTreeMap<BlobId, StoragePolicy>,
    pub copies: BTreeMap<ReplicaId, Replica>,
}

impl ExportDocument {
    /// Build the export for one snapshot and the requirements that go with it.
    /// Fails closed on a duplicate identity, a copy or domain naming a resource
    /// that is not listed, a blob with no recorded requirement, or an annotation
    /// the format must not carry.
    pub fn new(
        generated_at_unix: u64,
        snapshot: &StorageSnapshot,
        requirements: &BTreeMap<BlobId, StoragePolicy>,
    ) -> Result<Self, ExportError> {
        let mut resources = BTreeMap::new();
        for resource in &snapshot.resources {
            check_labels(resource.capabilities.iter().map(String::as_str))?;
            check_labels(resource.domains.iter().map(|domain| domain.value.as_str()))?;
            for domain in &resource.domains {
                check_domain_kind(&domain.kind)?;
            }
            if resources
                .insert(resource.id.clone(), resource.clone())
                .is_some()
            {
                return Err(ExportError::DuplicateRecord {
                    kind: "resource",
                    id: resource.id.0.clone(),
                });
            }
        }

        let mut copies = BTreeMap::new();
        for replica in &snapshot.replicas {
            if copies.insert(replica.id.clone(), replica.clone()).is_some() {
                return Err(ExportError::DuplicateRecord {
                    kind: "replica",
                    id: replica.id.0.clone(),
                });
            }
        }

        let mut exported = BTreeMap::new();
        for (blob, policy) in requirements {
            for kind in &policy.required_domain_kinds {
                check_domain_kind(kind)?;
            }
            validate(policy).map_err(|_| ExportError::InvalidRequirement {
                blob: blob.0.clone(),
            })?;
            exported.insert(blob.clone(), policy.clone());
        }

        Self::checked(generated_at_unix, resources, exported, copies)
    }

    /// Read a document back. Anything the format does not describe exactly is an
    /// error: a partially read export is worse than a failed one, because it still
    /// looks like an inventory.
    pub fn parse(text: &str) -> Result<Self, ExportError> {
        if text.is_empty() {
            return Err(ExportError::Empty);
        }
        if !text.ends_with('\n') {
            return Err(ExportError::MalformedRecord {
                line: text.lines().count(),
                reason: "missing final newline",
            });
        }

        let mut generated_at_unix = None;
        let mut trailer: Option<(usize, u64)> = None;
        let mut records = 0_u64;
        let mut records_after_trailer = false;
        let mut resources: BTreeMap<ResourceId, StorageResource> = BTreeMap::new();
        let mut requirements: BTreeMap<BlobId, StoragePolicy> = BTreeMap::new();
        let mut copies: BTreeMap<ReplicaId, Replica> = BTreeMap::new();
        let mut domains: BTreeMap<ResourceId, BTreeSet<FailureDomain>> = BTreeMap::new();

        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            if line.is_empty() {
                return Err(ExportError::MalformedRecord {
                    line: number,
                    reason: "empty line",
                });
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if trailer.is_some() && fields[0] != TRAILER_TAG {
                records_after_trailer = true;
            }
            if matches!(fields[0], "R" | "D" | "P" | "C") {
                records += 1;
            }
            match fields[0] {
                TRAILER_TAG => {
                    if trailer.is_some() {
                        return Err(ExportError::MalformedRecord {
                            line: number,
                            reason: "duplicate trailer",
                        });
                    }
                    expect_fields(&fields, 2, number)?;
                    trailer = Some((number, parse_number(fields[1], number)?));
                }
                FORMAT_TAG => {
                    if generated_at_unix.is_some() {
                        return Err(ExportError::DuplicateHeader);
                    }
                    expect_fields(&fields, 2, number)?;
                    generated_at_unix = Some(parse_number(fields[1], number)?);
                }
                "R" => {
                    expect_fields(&fields, 7, number)?;
                    let resource = StorageResource {
                        id: ResourceId(decode_field(fields[1], number)?),
                        class: class_from_tag(fields[2], number)?,
                        health: health_from_tag(fields[3], number)?,
                        capacity_bytes: parse_optional_number(fields[4], number)?,
                        used_bytes: parse_optional_number(fields[5], number)?,
                        domains: BTreeSet::new(),
                        capabilities: parse_set(fields[6], number)?,
                    };
                    check_labels(resource.capabilities.iter().map(String::as_str))?;
                    if resources.insert(resource.id.clone(), resource).is_some() {
                        return Err(ExportError::DuplicateRecord {
                            kind: "resource",
                            id: fields[1].to_owned(),
                        });
                    }
                }
                "D" => {
                    expect_fields(&fields, 4, number)?;
                    let resource = ResourceId(decode_field(fields[1], number)?);
                    let domain = FailureDomain {
                        kind: domain_kind_from_tag(&decode_field(fields[2], number)?, number)?,
                        value: decode_field(fields[3], number)?,
                    };
                    check_labels(std::iter::once(domain.value.as_str()))?;
                    if !domains.entry(resource.clone()).or_default().insert(domain) {
                        return Err(ExportError::DuplicateRecord {
                            kind: "domain",
                            id: fields[1].to_owned(),
                        });
                    }
                }
                "P" => {
                    expect_fields(&fields, 5, number)?;
                    let blob = BlobId(decode_field(fields[1], number)?);
                    let policy = StoragePolicy {
                        minimum_verified_replicas: parse_minimum_replicas(fields[2], number)?,
                        required_domain_kinds: parse_domain_kinds(fields[3], number)?,
                        allowed_classes: parse_classes(fields[4], number)?,
                    };
                    validate(&policy).map_err(|_| ExportError::InvalidRequirement {
                        blob: blob.0.clone(),
                    })?;
                    if requirements.insert(blob, policy).is_some() {
                        return Err(ExportError::DuplicateRecord {
                            kind: "requirement",
                            id: fields[1].to_owned(),
                        });
                    }
                }
                "C" => {
                    expect_fields(&fields, 13, number)?;
                    let replica = Replica {
                        id: ReplicaId(decode_field(fields[1], number)?),
                        blob: BlobId(decode_field(fields[2], number)?),
                        resource: ResourceId(decode_field(fields[3], number)?),
                        state: state_from_tag(fields[4], number)?,
                        verification: verification_from_tag(fields[5], number)?,
                        integrity: integrity_from_tag(fields[6], number)?,
                        availability: availability_from_tag(fields[7], number)?,
                        verified_at_unix: parse_optional_number(fields[8], number)?,
                        last_existence_check_unix: parse_optional_number(fields[9], number)?,
                        last_read_unix: parse_optional_number(fields[10], number)?,
                        last_write_unix: parse_optional_number(fields[11], number)?,
                        size_bytes: parse_number(fields[12], number)?,
                    };
                    if copies.insert(replica.id.clone(), replica).is_some() {
                        return Err(ExportError::DuplicateRecord {
                            kind: "replica",
                            id: fields[1].to_owned(),
                        });
                    }
                }
                _ => return Err(ExportError::UnknownRecord { line: number }),
            }
        }

        let generated_at_unix = generated_at_unix.ok_or(ExportError::MissingHeader)?;
        let (trailer_line, declared) = trailer.ok_or(ExportError::Truncated)?;
        if records_after_trailer {
            return Err(ExportError::MalformedRecord {
                line: trailer_line,
                reason: "record after the trailer",
            });
        }
        if declared != records {
            return Err(ExportError::MalformedRecord {
                line: trailer_line,
                reason: "record count does not match the trailer",
            });
        }
        for (resource, listed) in domains {
            let Some(known) = resources.get_mut(&resource) else {
                return Err(ExportError::UnknownResource {
                    record: format!("domains of {}", resource.0),
                    resource: resource.0,
                });
            };
            known.domains = listed;
        }
        Self::checked(generated_at_unix, resources, requirements, copies)
    }

    /// Render the document. Records are written in identity order, so two runs over
    /// the same inventory produce byte-identical output whatever order the
    /// inventory arrived in.
    pub fn render(&self) -> Result<String, ExportError> {
        let mut lines = vec![join(&[FORMAT_TAG, &self.generated_at_unix.to_string()])];

        for resource in self.resources.values() {
            lines.push(join(&[
                "R",
                &encode_field(&resource.id.0)?,
                class_tag(&resource.class),
                health_tag(&resource.health),
                &optional_number(resource.capacity_bytes),
                &optional_number(resource.used_bytes),
                &encode_set(&resource.capabilities)?,
            ]));
        }

        for resource in self.resources.values() {
            for domain in &resource.domains {
                lines.push(join(&[
                    "D",
                    &encode_field(&resource.id.0)?,
                    &encode_field(&domain_kind_tag(&domain.kind))?,
                    &encode_field(&domain.value)?,
                ]));
            }
        }

        for (blob, policy) in &self.requirements {
            lines.push(join(&[
                "P",
                &encode_field(&blob.0)?,
                &policy.minimum_verified_replicas.to_string(),
                &encode_list(
                    &policy
                        .required_domain_kinds
                        .iter()
                        .map(domain_kind_tag)
                        .collect::<Vec<_>>(),
                )?,
                &match &policy.allowed_classes {
                    None => String::new(),
                    Some(classes) => classes
                        .iter()
                        .map(|class| class_tag(class).to_owned())
                        .collect::<Vec<_>>()
                        .join(";"),
                },
            ]));
        }

        for replica in self.copies.values() {
            lines.push(join(&[
                "C",
                &encode_field(&replica.id.0)?,
                &encode_field(&replica.blob.0)?,
                &encode_field(&replica.resource.0)?,
                state_tag(&replica.state),
                verification_tag(&replica.verification),
                integrity_tag(&replica.integrity),
                availability_tag(&replica.availability),
                &optional_number(replica.verified_at_unix),
                &optional_number(replica.last_existence_check_unix),
                &optional_number(replica.last_read_unix),
                &optional_number(replica.last_write_unix),
                &replica.size_bytes.to_string(),
            ]));
        }

        let records = lines.len() - 1;
        lines.push(join(&[TRAILER_TAG, &records.to_string()]));

        Ok(lines.join("\n") + "\n")
    }

    /// Check the document's own references, once, for both builders.
    fn checked(
        generated_at_unix: u64,
        resources: BTreeMap<ResourceId, StorageResource>,
        requirements: BTreeMap<BlobId, StoragePolicy>,
        copies: BTreeMap<ReplicaId, Replica>,
    ) -> Result<Self, ExportError> {
        for replica in copies.values() {
            if !resources.contains_key(&replica.resource) {
                return Err(ExportError::UnknownResource {
                    record: replica.id.0.clone(),
                    resource: replica.resource.0.clone(),
                });
            }
            if !requirements.contains_key(&replica.blob) {
                return Err(ExportError::MissingRequirement {
                    blob: replica.blob.0.clone(),
                });
            }
        }
        Ok(Self {
            generated_at_unix,
            resources,
            requirements,
            copies,
        })
    }

    /// The snapshot this document describes, for feeding straight back into the
    /// planner after a rebuild.
    pub fn snapshot(&self) -> StorageSnapshot {
        StorageSnapshot {
            resources: self.resources.values().cloned().collect(),
            replicas: self.copies.values().cloned().collect(),
        }
    }

    /// Check the export against the inventory that survived and report what can be
    /// confirmed. Requirements come from the export, so a loss shows up as a
    /// deficit instead of a reduced obligation.
    pub fn verify_against(
        &self,
        observed: &StorageSnapshot,
    ) -> Result<RecoveryReport, ExportError> {
        let observed_resources: BTreeMap<&ResourceId, &StorageResource> = observed
            .resources
            .iter()
            .map(|resource| (&resource.id, resource))
            .collect();
        let absent_resources = self
            .resources
            .keys()
            .filter(|id| !observed_resources.contains_key(id))
            .cloned()
            .collect();

        let mut blobs = Vec::with_capacity(self.requirements.len());
        for (blob, requirement) in &self.requirements {
            let surviving: Vec<Replica> = observed
                .replicas
                .iter()
                .filter(|replica| &replica.blob == blob)
                .cloned()
                .collect();

            let mut copies = Vec::new();
            for recorded in self.copies.values().filter(|copy| &copy.blob == blob) {
                let confirmed = surviving
                    .iter()
                    .find(|candidate| candidate.id == recorded.id);
                let fault = match confirmed {
                    None if !observed_resources.contains_key(&recorded.resource) => {
                        Some(CopyFault::ResourceAbsent)
                    }
                    None => Some(CopyFault::Absent),
                    Some(found) if found.resource != recorded.resource => {
                        Some(CopyFault::Relocated {
                            now_on: found.resource.clone(),
                        })
                    }
                    Some(found) if found.size_bytes != recorded.size_bytes => {
                        Some(CopyFault::SizeChanged {
                            recorded: recorded.size_bytes,
                            observed: found.size_bytes,
                        })
                    }
                    Some(found) if !counts_toward_durability(found) => Some(CopyFault::NotDurable),
                    Some(_) => None,
                };
                copies.push(CopyFinding {
                    replica: recorded.id.clone(),
                    resource: recorded.resource.clone(),
                    size_bytes: recorded.size_bytes,
                    fault,
                });
            }

            let recorded_size = self
                .copies
                .values()
                .find(|copy| &copy.blob == blob)
                .map(|copy| copy.size_bytes);
            let payload_matches: Vec<Replica> = surviving
                .into_iter()
                .filter(|candidate| {
                    let expected = self
                        .copies
                        .get(&candidate.id)
                        .map(|recorded| recorded.size_bytes)
                        .or(recorded_size);
                    expected.is_none_or(|size| size == candidate.size_bytes)
                })
                .collect();
            let evaluation = evaluate(
                requirement,
                &StorageSnapshot {
                    resources: observed.resources.clone(),
                    replicas: payload_matches,
                },
            )
            .map_err(|_| ExportError::InvalidRequirement {
                blob: blob.0.clone(),
            })?;
            blobs.push(BlobRecovery {
                blob: blob.clone(),
                requirement: requirement.clone(),
                copies,
                evaluation,
            });
        }

        Ok(RecoveryReport {
            blobs,
            absent_resources,
        })
    }
}

fn join(fields: &[&str]) -> String {
    fields.join("\t")
}

fn expect_fields(fields: &[&str], expected: usize, line: usize) -> Result<(), ExportError> {
    if fields.len() != expected {
        return Err(ExportError::MalformedRecord {
            line,
            reason: "wrong field count",
        });
    }
    Ok(())
}

fn parse_number(value: &str, line: usize) -> Result<u64, ExportError> {
    value.parse().map_err(|_| ExportError::MalformedRecord {
        line,
        reason: "not a number",
    })
}

fn parse_optional_number(value: &str, line: usize) -> Result<Option<u64>, ExportError> {
    if value.is_empty() {
        Ok(None)
    } else {
        parse_number(value, line).map(Some)
    }
}

/// Read a replica minimum without truncating it on narrower targets.
fn parse_minimum_replicas(value: &str, line: usize) -> Result<usize, ExportError> {
    usize::try_from(parse_number(value, line)?).map_err(|_| ExportError::MalformedRecord {
        line,
        reason: "replica minimum out of range",
    })
}

fn optional_number(value: Option<u64>) -> String {
    value.map(|number| number.to_string()).unwrap_or_default()
}

/// Escape one field. The tab and the line endings are refused outright so a record
/// stays exactly one line; `%` and the list separator `;` are escaped, so an
/// identifier holding either still round-trips.
fn encode_field(value: &str) -> Result<String, ExportError> {
    if value.is_empty() {
        return Err(ExportError::UnencodableLabel {
            reason: "identity is empty",
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ExportError::UnencodableLabel {
            reason: "holds a control character",
        });
    }
    if value.len() > MAX_LABEL_BYTES {
        return Err(ExportError::UnencodableLabel {
            reason: "longer than the format can carry",
        });
    }
    Ok(value.replace('%', "%25").replace(';', "%3B"))
}

fn decode_field(value: &str, line: usize) -> Result<String, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    let mut decoded = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            decoded.push(character);
            continue;
        }
        let high = characters.next().ok_or(malformed("escape cut short"))?;
        let low = characters.next().ok_or(malformed("escape cut short"))?;
        decoded.push(match (high, low) {
            ('2', '5') => '%',
            ('3', 'B') => ';',
            _ => return Err(malformed("unknown escape")),
        });
    }
    if decoded.is_empty() {
        return Err(malformed("empty identity"));
    }
    if decoded.chars().any(char::is_control) || decoded.len() > MAX_LABEL_BYTES {
        return Err(malformed("identity the format would never have written"));
    }
    Ok(decoded)
}

/// Write a list as one field: an empty field is an empty list, and no item is ever
/// empty, so the two cannot be confused.
fn encode_list(items: &[String]) -> Result<String, ExportError> {
    let mut encoded = Vec::with_capacity(items.len());
    for item in items {
        encoded.push(encode_field(item)?);
    }
    Ok(encoded.join(";"))
}

fn parse_list(value: &str, line: usize) -> Result<Vec<String>, ExportError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(';')
        .map(|item| decode_field(item, line))
        .collect()
}

fn encode_set(values: &BTreeSet<String>) -> Result<String, ExportError> {
    encode_list(&values.iter().cloned().collect::<Vec<_>>())
}

fn parse_set(value: &str, line: usize) -> Result<BTreeSet<String>, ExportError> {
    Ok(parse_list(value, line)?.into_iter().collect())
}

fn parse_domain_kinds(value: &str, line: usize) -> Result<Vec<FailureDomainKind>, ExportError> {
    parse_list(value, line)?
        .iter()
        .map(|tag| domain_kind_from_tag(tag, line))
        .collect()
}

fn parse_classes(value: &str, line: usize) -> Result<Option<Vec<StorageClass>>, ExportError> {
    if value.is_empty() {
        return Ok(None);
    }
    let mut classes = Vec::new();
    for tag in value.split(';') {
        classes.push(class_from_tag(tag, line)?);
    }
    Ok(Some(classes))
}

/// Refuse an annotation named for key material. Matching is on whole words, so a
/// resource called `keys-north` stays writable and `wrapped-dek` does not.
fn check_labels<'a>(values: impl Iterator<Item = &'a str>) -> Result<(), ExportError> {
    for value in values {
        for word in value.split([':', '=', '-', '_', ' ']) {
            if KEY_MATERIAL_WORDS.contains(&word.to_lowercase().as_str()) {
                return Err(ExportError::KeyMaterialLabel);
            }
        }
    }
    Ok(())
}

/// A custom failure-domain kind is free text too, so its name gets the same
/// key-material guard as capabilities and domain values.
fn check_domain_kind(kind: &FailureDomainKind) -> Result<(), ExportError> {
    match kind {
        FailureDomainKind::Custom(value) => check_labels(std::iter::once(value.as_str())),
        _ => Ok(()),
    }
}

fn domain_kind_tag(kind: &FailureDomainKind) -> String {
    match kind {
        FailureDomainKind::Device => "device".to_owned(),
        FailureDomainKind::Enclosure => "enclosure".to_owned(),
        FailureDomainKind::Site => "site".to_owned(),
        FailureDomainKind::Account => "account".to_owned(),
        FailureDomainKind::Provider => "provider".to_owned(),
        FailureDomainKind::Region => "region".to_owned(),
        FailureDomainKind::Custom(value) => format!("custom:{value}"),
    }
}

fn domain_kind_from_tag(tag: &str, line: usize) -> Result<FailureDomainKind, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    if let Some(value) = tag.strip_prefix("custom:") {
        if value.is_empty() {
            return Err(malformed("custom domain kind without a name"));
        }
        check_labels(std::iter::once(value))?;
        return Ok(FailureDomainKind::Custom(value.to_owned()));
    }
    Ok(match tag {
        "device" => FailureDomainKind::Device,
        "enclosure" => FailureDomainKind::Enclosure,
        "site" => FailureDomainKind::Site,
        "account" => FailureDomainKind::Account,
        "provider" => FailureDomainKind::Provider,
        "region" => FailureDomainKind::Region,
        _ => return Err(malformed("unknown failure-domain kind")),
    })
}

fn class_tag(class: &StorageClass) -> &'static str {
    match class {
        StorageClass::Hot => "hot",
        StorageClass::Warm => "warm",
        StorageClass::Cold => "cold",
        StorageClass::Archive => "archive",
        StorageClass::Ephemeral => "ephemeral",
    }
}

fn class_from_tag(tag: &str, line: usize) -> Result<StorageClass, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "hot" => StorageClass::Hot,
        "warm" => StorageClass::Warm,
        "cold" => StorageClass::Cold,
        "archive" => StorageClass::Archive,
        "ephemeral" => StorageClass::Ephemeral,
        _ => return Err(malformed("unknown storage class")),
    })
}

fn health_tag(health: &ResourceHealth) -> &'static str {
    match health {
        ResourceHealth::Online => "online",
        ResourceHealth::Degraded => "degraded",
        ResourceHealth::Offline => "offline",
        ResourceHealth::Draining => "draining",
        ResourceHealth::Disabled => "disabled",
    }
}

fn health_from_tag(tag: &str, line: usize) -> Result<ResourceHealth, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "online" => ResourceHealth::Online,
        "degraded" => ResourceHealth::Degraded,
        "offline" => ResourceHealth::Offline,
        "draining" => ResourceHealth::Draining,
        "disabled" => ResourceHealth::Disabled,
        _ => return Err(malformed("unknown resource health")),
    })
}

fn state_tag(state: &ReplicaState) -> &'static str {
    match state {
        ReplicaState::Planned => "planned",
        ReplicaState::Writing => "writing",
        ReplicaState::Verifying => "verifying",
        ReplicaState::Verified => "verified",
        ReplicaState::Degraded => "degraded",
        ReplicaState::Unavailable => "unavailable",
        ReplicaState::Quarantined => "quarantined",
        ReplicaState::DeletePending => "delete-pending",
        ReplicaState::Deleted => "deleted",
    }
}

fn state_from_tag(tag: &str, line: usize) -> Result<ReplicaState, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "planned" => ReplicaState::Planned,
        "writing" => ReplicaState::Writing,
        "verifying" => ReplicaState::Verifying,
        "verified" => ReplicaState::Verified,
        "degraded" => ReplicaState::Degraded,
        "unavailable" => ReplicaState::Unavailable,
        "quarantined" => ReplicaState::Quarantined,
        "delete-pending" => ReplicaState::DeletePending,
        "deleted" => ReplicaState::Deleted,
        _ => return Err(malformed("unknown replica state")),
    })
}

fn verification_tag(verification: &VerificationStatus) -> &'static str {
    match verification {
        VerificationStatus::Pending => "pending",
        VerificationStatus::Verified => "verified",
        VerificationStatus::Failed => "failed",
    }
}

fn verification_from_tag(tag: &str, line: usize) -> Result<VerificationStatus, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "pending" => VerificationStatus::Pending,
        "verified" => VerificationStatus::Verified,
        "failed" => VerificationStatus::Failed,
        _ => return Err(malformed("unknown verification status")),
    })
}

fn integrity_tag(integrity: &IntegrityStatus) -> &'static str {
    match integrity {
        IntegrityStatus::Unknown => "unknown",
        IntegrityStatus::Healthy => "healthy",
        IntegrityStatus::Corrupt => "corrupt",
    }
}

fn integrity_from_tag(tag: &str, line: usize) -> Result<IntegrityStatus, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "unknown" => IntegrityStatus::Unknown,
        "healthy" => IntegrityStatus::Healthy,
        "corrupt" => IntegrityStatus::Corrupt,
        _ => return Err(malformed("unknown integrity status")),
    })
}

fn availability_tag(availability: &AvailabilityStatus) -> &'static str {
    match availability {
        AvailabilityStatus::Unknown => "unknown",
        AvailabilityStatus::Available => "available",
        AvailabilityStatus::Unavailable => "unavailable",
    }
}

fn availability_from_tag(tag: &str, line: usize) -> Result<AvailabilityStatus, ExportError> {
    let malformed = |reason| ExportError::MalformedRecord { line, reason };
    Ok(match tag {
        "unknown" => AvailabilityStatus::Unknown,
        "available" => AvailabilityStatus::Available,
        "unavailable" => AvailabilityStatus::Unavailable,
        _ => return Err(malformed("unknown availability status")),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_policy::{PolicyStatus, StoragePolicy};

    use super::{
        CopyFault, CopyFinding, ExportDocument, ExportError, KEY_MATERIAL_WORDS, MAX_LABEL_BYTES,
        encode_field,
    };

    fn resource(id: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(1_000),
            used_bytes: Some(40),
            domains: BTreeSet::from([FailureDomain {
                kind: FailureDomainKind::Site,
                value: "north".into(),
            }]),
            capabilities: BTreeSet::from(["mount=/vault/north".into()]),
        }
    }

    fn copy(id: &str, blob: &str, resource_id: &str) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(resource_id.into()),
            state: ReplicaState::Verified,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1_700_000_000),
            last_existence_check_unix: Some(1_700_000_060),
            last_read_unix: None,
            last_write_unix: Some(1_700_000_000),
            size_bytes: 4_096,
        }
    }

    fn requirement(minimum: usize) -> StoragePolicy {
        StoragePolicy {
            minimum_verified_replicas: minimum,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    /// Two sites, one blob, one verified copy on each.
    fn archive() -> (StorageSnapshot, BTreeMap<BlobId, StoragePolicy>) {
        let snapshot = StorageSnapshot {
            resources: vec![resource("nas"), resource("cloud")],
            replicas: vec![
                copy("r-nas", "blob-a", "nas"),
                copy("r-cloud", "blob-a", "cloud"),
            ],
        };
        let mut requirements = BTreeMap::new();
        requirements.insert(BlobId("blob-a".into()), requirement(2));
        (snapshot, requirements)
    }

    fn exported() -> ExportDocument {
        let (snapshot, requirements) = archive();
        ExportDocument::new(1_700_000_100, &snapshot, &requirements).unwrap()
    }

    /// Insert records ahead of the trailer and restate the count, so a test can
    /// reach the check it is about without tripping the truncation guard.
    fn with_extra_records(text: &str, extra: &[&str]) -> String {
        let mut lines: Vec<String> = text
            .lines()
            .filter(|line| !line.starts_with("T\t"))
            .map(str::to_owned)
            .collect();
        lines.extend(extra.iter().map(|line| (*line).to_owned()));
        let records = lines.len() - 1;
        lines.push(format!("T\t{records}"));
        lines.join("\n") + "\n"
    }

    #[test]
    fn a_document_cut_at_a_line_boundary_is_refused() {
        let text = exported().render().unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let without_last_record = lines[..lines.len() - 2].join("\n") + "\n";

        assert_eq!(
            ExportDocument::parse(&without_last_record),
            Err(ExportError::Truncated)
        );
    }

    #[test]
    fn a_document_with_its_trailer_removed_or_miscounted_is_refused() {
        let text = exported().render().unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let dropped_record = [&lines[..lines.len() - 2], &lines[lines.len() - 1..]]
            .concat()
            .join("\n")
            + "\n";

        assert_eq!(
            ExportDocument::parse(&dropped_record),
            Err(ExportError::MalformedRecord {
                line: lines.len() - 1,
                reason: "record count does not match the trailer"
            })
        );
    }

    #[test]
    fn a_document_cut_inside_a_record_is_refused() {
        let text = exported().render().unwrap();
        let torn = &text[..text.len() - 6];

        assert_eq!(
            ExportDocument::parse(torn),
            Err(ExportError::MalformedRecord {
                line: torn.lines().count(),
                reason: "missing final newline"
            })
        );
    }

    #[test]
    fn a_record_after_the_trailer_is_refused() {
        let mut text = exported().render().unwrap();
        text.push_str("D\tnas\tsite\tsouth\n");

        assert!(matches!(
            ExportDocument::parse(&text),
            Err(ExportError::MalformedRecord {
                reason: "record after the trailer",
                ..
            })
        ));
    }

    #[test]
    fn a_document_survives_a_render_and_parse_round_trip() {
        let document = exported();

        let parsed = ExportDocument::parse(&document.render().unwrap()).unwrap();

        assert_eq!(parsed, document);
        assert_eq!(parsed.snapshot(), document.snapshot());
    }

    #[test]
    fn an_identifier_holding_a_structural_character_round_trips() {
        let (mut snapshot, requirements) = archive();
        snapshot.resources[0].id = ResourceId("site;north \"main\" %1".into());
        snapshot.replicas[0].resource = snapshot.resources[0].id.clone();
        let document = ExportDocument::new(1, &snapshot, &requirements).unwrap();

        let parsed = ExportDocument::parse(&document.render().unwrap()).unwrap();

        assert_eq!(parsed.resources, document.resources);
        assert_eq!(parsed.copies, document.copies);
    }

    #[test]
    fn the_same_inventory_in_a_different_order_writes_the_same_bytes() {
        let (snapshot, requirements) = archive();
        let mut reordered = snapshot.clone();
        reordered.resources.reverse();
        reordered.replicas.reverse();

        let first = ExportDocument::new(1, &snapshot, &requirements)
            .unwrap()
            .render()
            .unwrap();
        let second = ExportDocument::new(1, &reordered, &requirements)
            .unwrap()
            .render()
            .unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn a_record_the_reader_does_not_know_fails_the_whole_parse() {
        let document = exported();
        let mut text = document.render().unwrap();
        let line = text.lines().count() + 1;
        text.push_str("K\tblob-a\tYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=\n");

        assert_eq!(
            ExportError::UnknownRecord { line },
            ExportDocument::parse(&text).unwrap_err()
        );
    }

    #[test]
    fn a_torn_or_miscounted_record_is_refused() {
        assert_eq!(
            ExportDocument::parse("ukiyo-export-1\t1\nR\tnas\twarm\tonline\n"),
            Err(ExportError::MalformedRecord {
                line: 2,
                reason: "wrong field count"
            })
        );
        assert_eq!(
            ExportDocument::parse("ukiyo-export-1\t1\nC\tr\tblob\tnas\tverified\thealthy\n"),
            Err(ExportError::MalformedRecord {
                line: 2,
                reason: "wrong field count"
            })
        );
        assert_eq!(
            ExportDocument::parse("ukiyo-export-1\tzzz\n"),
            Err(ExportError::MalformedRecord {
                line: 1,
                reason: "not a number"
            })
        );
        assert_eq!(
            ExportDocument::parse("ukiyo-export-1\t1\nR\t%zz\twarm\tonline\t\t\t\n"),
            Err(ExportError::MalformedRecord {
                line: 2,
                reason: "unknown escape"
            })
        );
        assert_eq!(
            ExportDocument::parse(
                "ukiyo-export-1\t1\nR\tnas\twarm\tonline\t\t\t\nR\tnas\tcold\tonline\t\t\t\n"
            ),
            Err(ExportError::DuplicateRecord {
                kind: "resource",
                id: "nas".into()
            })
        );
        assert_eq!(ExportDocument::parse(""), Err(ExportError::Empty));
        assert_eq!(
            ExportDocument::parse("R\tnas\twarm\tonline\t\t\t\n"),
            Err(ExportError::MissingHeader)
        );
    }

    #[test]
    fn a_domain_or_copy_naming_an_unlisted_resource_is_refused() {
        let document = exported();
        let text = with_extra_records(&document.render().unwrap(), &["D\tattic\tsite\tnorth"]);

        assert_eq!(
            ExportDocument::parse(&text),
            Err(ExportError::UnknownResource {
                record: "domains of attic".into(),
                resource: "attic".into()
            })
        );

        let (snapshot, requirements) = archive();
        let mut lost = snapshot.clone();
        lost.replicas.push(copy("r-gone", "blob-a", "attic"));
        assert_eq!(
            ExportDocument::new(1, &lost, &requirements),
            Err(ExportError::UnknownResource {
                record: "r-gone".into(),
                resource: "attic".into()
            })
        );
    }

    #[test]
    fn a_copy_with_no_recorded_requirement_is_refused() {
        let (mut snapshot, requirements) = archive();
        snapshot
            .replicas
            .push(copy("r-new", "blob-untracked", "nas"));

        assert_eq!(
            ExportDocument::new(1, &snapshot, &requirements),
            Err(ExportError::MissingRequirement {
                blob: "blob-untracked".into()
            })
        );
    }

    #[test]
    fn an_annotation_named_for_key_material_is_refused() {
        let (snapshot, requirements) = archive();
        let mut leaked = snapshot.clone();
        leaked
            .resources
            .first_mut()
            .unwrap()
            .capabilities
            .insert("wrapped-dek=YWJjZGVmZ2hpams=".into());
        assert_eq!(
            ExportDocument::new(1, &leaked, &requirements),
            Err(ExportError::KeyMaterialLabel)
        );

        let mut domain = snapshot.clone();
        domain.resources.first_mut().unwrap().domains = BTreeSet::from([FailureDomain {
            kind: FailureDomainKind::Custom("rack".into()),
            value: "seed".into(),
        }]);
        assert_eq!(
            ExportDocument::new(1, &domain, &requirements),
            Err(ExportError::KeyMaterialLabel)
        );
        assert!(KEY_MATERIAL_WORDS.contains(&"dek"));
    }

    #[test]
    fn the_refusal_of_a_label_does_not_repeat_what_it_refused() {
        let (mut snapshot, requirements) = archive();
        snapshot.resources.first_mut().unwrap().capabilities =
            BTreeSet::from(["password=hunter2".into()]);

        let error = ExportDocument::new(1, &snapshot, &requirements).unwrap_err();

        assert_eq!(error, ExportError::KeyMaterialLabel);
        assert!(!format!("{error:?}").contains("hunter2"));
    }

    #[test]
    fn an_armoured_block_does_not_fit_in_an_identifier_field() {
        let (snapshot, requirements) = archive();
        let mut oversized = snapshot.clone();
        oversized.resources[0].id = ResourceId("b".repeat(MAX_LABEL_BYTES + 1));
        oversized.replicas[0].resource = oversized.resources[0].id.clone();
        assert_eq!(
            ExportDocument::new(1, &oversized, &requirements)
                .unwrap()
                .render(),
            Err(ExportError::UnencodableLabel {
                reason: "longer than the format can carry"
            })
        );

        let mut armoured = snapshot.clone();
        armoured.resources[0].id = ResourceId("-----BEGIN PRIVATE KEY-----\nMIIEvQ".into());
        armoured.replicas[0].resource = armoured.resources[0].id.clone();
        assert_eq!(
            ExportDocument::new(1, &armoured, &requirements)
                .unwrap()
                .render(),
            Err(ExportError::UnencodableLabel {
                reason: "holds a control character"
            })
        );

        let mut unnamed = snapshot;
        unnamed.replicas[0].id = ReplicaId(String::new());
        assert_eq!(
            ExportDocument::new(1, &unnamed, &requirements)
                .unwrap()
                .render(),
            Err(ExportError::UnencodableLabel {
                reason: "identity is empty"
            })
        );
    }

    #[test]
    fn a_confirmed_copy_is_reported_as_recovered_intact() {
        let snapshot = archive().0;
        let document = exported();

        let report = document.verify_against(&snapshot).unwrap();

        assert!(report.absent_resources.is_empty());
        assert_eq!(report.blobs.len(), 1);
        let blob = report.blobs.first().unwrap();
        assert!(blob.is_intact());
        assert_eq!(blob.evaluation.verified_replica_count, 2);
        assert_eq!(blob.evaluation.replica_deficit, 0);
        assert_eq!(blob.evaluation.status, PolicyStatus::Compliant);
        assert!(report.short_blobs().is_empty());
    }

    #[test]
    fn a_lost_resource_grows_the_deficit_without_lowering_the_requirement() {
        let (snapshot, requirements) = archive();
        let document = ExportDocument::new(1, &snapshot, &requirements).unwrap();
        let mut survivors = snapshot.clone();
        survivors.resources.retain(|entry| entry.id.0 != "nas");
        survivors.replicas.retain(|entry| entry.resource.0 != "nas");

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(report.absent_resources, vec![ResourceId("nas".into())]);
        let blob = report.blobs.first().unwrap();
        // The promise the export carries is the one that was made, not the one the
        // surviving inventory happens to meet.
        assert_eq!(blob.requirement, requirement(2));
        assert_eq!(blob.evaluation.verified_replica_count, 1);
        assert_eq!(blob.evaluation.replica_deficit, 1);
        assert_eq!(
            report.finding("blob-a", "r-nas"),
            Some(&CopyFinding {
                replica: ReplicaId("r-nas".into()),
                resource: ResourceId("nas".into()),
                size_bytes: 4_096,
                fault: Some(CopyFault::ResourceAbsent),
            })
        );
        assert_eq!(report.short_blobs(), vec![BlobId("blob-a".into())]);
    }

    #[test]
    fn a_copy_that_changed_size_is_not_counted_as_recovered() {
        let snapshot = archive().0;
        let document = exported();
        let mut survivors = snapshot.clone();
        for replica in &mut survivors.replicas {
            if replica.id.0 == "r-nas" {
                replica.size_bytes = 4_090;
            }
        }

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(
            report
                .finding("blob-a", "r-nas")
                .and_then(|f| f.fault.clone()),
            Some(CopyFault::SizeChanged {
                recorded: 4_096,
                observed: 4_090
            })
        );
        assert!(!report.blobs.first().unwrap().is_intact());
        assert_eq!(report.blobs.first().unwrap().evaluation.replica_deficit, 1);
        assert_eq!(report.short_blobs(), vec![BlobId("blob-a".into())]);
    }

    #[test]
    fn a_blob_whose_every_copy_changed_size_is_reported_short() {
        let snapshot = archive().0;
        let document = exported();
        let mut survivors = snapshot.clone();
        for replica in &mut survivors.replicas {
            replica.size_bytes = 1;
        }

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(report.blobs.first().unwrap().evaluation.replica_deficit, 2);
        assert_eq!(report.short_blobs(), vec![BlobId("blob-a".into())]);
    }

    #[test]
    fn re_inventoried_copies_with_new_ids_and_the_wrong_size_are_reported_short() {
        let snapshot = archive().0;
        let document = exported();
        let mut survivors = snapshot.clone();
        for replica in &mut survivors.replicas {
            replica.id = ReplicaId(format!("new-{}", replica.id.0));
            replica.size_bytes = 1;
        }

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(report.blobs.first().unwrap().evaluation.replica_deficit, 2);
        assert_eq!(report.short_blobs(), vec![BlobId("blob-a".into())]);
    }

    #[test]
    fn re_inventoried_copies_with_new_ids_and_the_right_size_are_counted() {
        let snapshot = archive().0;
        let document = exported();
        let mut survivors = snapshot.clone();
        for replica in &mut survivors.replicas {
            replica.id = ReplicaId(format!("new-{}", replica.id.0));
        }

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(report.blobs.first().unwrap().evaluation.replica_deficit, 0);
    }

    #[test]
    fn a_quarantined_copy_is_reported_as_not_durable() {
        let snapshot = archive().0;
        let document = exported();
        let mut survivors = snapshot.clone();
        for replica in &mut survivors.replicas {
            if replica.id.0 == "r-cloud" {
                replica.state = ReplicaState::Quarantined;
                replica.integrity = IntegrityStatus::Corrupt;
            }
        }

        let report = document.verify_against(&survivors).unwrap();

        assert_eq!(
            report
                .finding("blob-a", "r-cloud")
                .and_then(|f| f.fault.clone()),
            Some(CopyFault::NotDurable)
        );
        assert_eq!(report.blobs.first().unwrap().evaluation.replica_deficit, 1);
    }

    #[test]
    fn a_blob_with_no_surviving_copies_stays_on_the_report() {
        let snapshot = archive().0;
        let document = exported();
        let empty = StorageSnapshot {
            resources: snapshot.resources.clone(),
            replicas: Vec::new(),
        };

        let report = document.verify_against(&empty).unwrap();
        let blob = report.blobs.first().unwrap();

        assert_eq!(blob.copies.len(), 2);
        assert!(
            blob.copies
                .iter()
                .all(|finding| finding.fault == Some(CopyFault::Absent))
        );
        assert_eq!(blob.evaluation.replica_deficit, 2);
        assert_eq!(blob.requirement, requirement(2));
    }

    #[test]
    fn a_copy_recorded_elsewhere_than_the_export_names_is_relocated_not_confirmed() {
        let snapshot = archive().0;
        let document = exported();
        let mut moved = snapshot.clone();
        for replica in &mut moved.replicas {
            if replica.id.0 == "r-nas" {
                replica.resource = ResourceId("cloud".into());
            }
        }

        let report = document.verify_against(&moved).unwrap();

        assert_eq!(
            report
                .finding("blob-a", "r-nas")
                .and_then(|f| f.fault.clone()),
            Some(CopyFault::Relocated {
                now_on: ResourceId("cloud".into())
            })
        );
    }

    #[test]
    fn a_custom_domain_and_allowed_classes_are_carried_exactly() {
        let (mut snapshot, mut requirements) = archive();
        snapshot
            .resources
            .first_mut()
            .unwrap()
            .domains
            .insert(FailureDomain {
                kind: FailureDomainKind::Custom("rack".into()),
                value: "r-12".into(),
            });
        for policy in requirements.values_mut() {
            policy.allowed_classes = Some(vec![StorageClass::Warm, StorageClass::Cold]);
        }
        let document = ExportDocument::new(1, &snapshot, &requirements).unwrap();

        let parsed = ExportDocument::parse(&document.render().unwrap()).unwrap();

        assert_eq!(parsed, document);
        assert_eq!(
            parsed.requirements[&BlobId("blob-a".into())].allowed_classes,
            Some(vec![StorageClass::Warm, StorageClass::Cold])
        );
        assert!(parsed.verify_against(&snapshot).unwrap().blobs[0].is_intact());
    }

    #[test]
    fn a_custom_domain_kind_holding_a_structural_character_round_trips() {
        let (mut snapshot, requirements) = archive();
        snapshot
            .resources
            .first_mut()
            .unwrap()
            .domains
            .insert(FailureDomain {
                kind: FailureDomainKind::Custom("rack;100%".into()),
                value: "r-12".into(),
            });
        let document = ExportDocument::new(1, &snapshot, &requirements).unwrap();

        let parsed = ExportDocument::parse(&document.render().unwrap()).unwrap();

        assert!(
            parsed.resources[&ResourceId("nas".into())]
                .domains
                .contains(&FailureDomain {
                    kind: FailureDomainKind::Custom("rack;100%".into()),
                    value: "r-12".into(),
                })
        );
        assert_eq!(parsed.resources, document.resources);
    }

    #[test]
    fn a_self_contradictory_requirement_is_refused_before_it_is_written() {
        let (snapshot, mut requirements) = archive();
        for policy in requirements.values_mut() {
            policy.required_domain_kinds.push(FailureDomainKind::Site);
        }

        assert_eq!(
            ExportDocument::new(1, &snapshot, &requirements),
            Err(ExportError::InvalidRequirement {
                blob: "blob-a".into()
            })
        );
    }

    #[test]
    fn a_custom_kind_named_for_key_material_is_refused_without_echoing_it() {
        let (snapshot, requirements) = archive();

        let mut leaked = snapshot.clone();
        leaked.resources.first_mut().unwrap().domains = BTreeSet::from([FailureDomain {
            kind: FailureDomainKind::Custom("secret".into()),
            value: "rack-1".into(),
        }]);
        let err = ExportDocument::new(1, &leaked, &requirements).unwrap_err();
        assert_eq!(err, ExportError::KeyMaterialLabel);
        assert!(!format!("{err:?}").contains("secret"));

        let mut leaked = requirements.clone();
        leaked
            .get_mut(&BlobId("blob-a".into()))
            .unwrap()
            .required_domain_kinds = vec![FailureDomainKind::Custom("passphrase".into())];
        let err = ExportDocument::new(1, &snapshot, &leaked).unwrap_err();
        assert_eq!(err, ExportError::KeyMaterialLabel);
        assert!(!format!("{err:?}").contains("passphrase"));

        let document = ExportDocument::new(1, &snapshot, &requirements).unwrap();
        let mut lines = document
            .render()
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let resource_id = encode_field("nas").unwrap();
        lines.push(format!("D\t{resource_id}\tcustom:secret\track-1"));
        let err = ExportDocument::parse(&(lines.join("\n") + "\n")).unwrap_err();
        assert_eq!(err, ExportError::KeyMaterialLabel);
        assert!(!format!("{err:?}").contains("secret"));

        let mut lines = document
            .render()
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let blob = requirements.keys().next().unwrap();
        lines.push(format!(
            "P\t{}\t1\tcustom:passphrase\t",
            encode_field(&blob.0).unwrap()
        ));
        let err = ExportDocument::parse(&(lines.join("\n") + "\n")).unwrap_err();
        assert_eq!(err, ExportError::KeyMaterialLabel);
        assert!(!format!("{err:?}").contains("passphrase"));
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn a_replica_minimum_above_usize_is_refused() {
        let err = parse_minimum_replicas("18446744073709551615", 1).unwrap_err();
        assert_eq!(
            err,
            ExportError::MalformedRecord {
                line: 1,
                reason: "replica minimum out of range"
            }
        );
        assert_eq!(parse_minimum_replicas("3", 1).unwrap(), 3);
    }
}
