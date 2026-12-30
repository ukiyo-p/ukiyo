//! The in-memory reference catalog.
//!
//! It satisfies [`CatalogStore`] under exactly the rules the PostgreSQL adapter
//! must satisfy: create-only writes, refused references, immutable object
//! identities, and membership read back by replaying its events. Handles built
//! from the same [`InMemoryCatalog`] share stored state, so a reopened handle has
//! to serve reads from that state rather than from whatever the writing handle
//! happened to hold.

use std::collections::{BTreeMap, Bound};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use archive_core::{
    Album, AlbumId, Device, Family, FamilyId, Membership, MembershipEvent, ObjectEntry, ObjectId,
    OwnerContext, User, UserId, Vault, VaultId,
};
use catalog_store::{self, CatalogError, CatalogStore};

#[derive(Default)]
struct CatalogState {
    users: BTreeMap<String, User>,
    devices: BTreeMap<String, Device>,
    families: BTreeMap<String, Family>,
    vaults: BTreeMap<String, Vault>,
    albums: BTreeMap<String, Album>,
    objects: BTreeMap<String, ObjectEntry>,
    events: Vec<MembershipEvent>,
}

fn key<T: fmt::Display>(id: &T) -> String {
    id.to_string()
}

fn order_events(events: &mut [MembershipEvent]) {
    events.sort_by(|first, second| {
        first
            .at_unix
            .cmp(&second.at_unix)
            .then_with(|| first.id.cmp(&second.id))
    });
}

/// A catalog held in memory, shared between the handles built from it.
#[derive(Clone, Default)]
pub struct InMemoryCatalog {
    state: Arc<Mutex<CatalogState>>,
}

impl InMemoryCatalog {
    /// An empty reference catalog.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, CatalogState> {
        self.state
            .lock()
            .expect("the reference catalog lock is never poisoned")
    }

    fn require<T>(
        table: &'static str,
        reference: &'static str,
        id: String,
        held: Option<T>,
    ) -> Result<T, CatalogError> {
        match held {
            Some(found) => Ok(found),
            None => Err(CatalogError::MissingReference {
                table,
                reference,
                id,
            }),
        }
    }
}

impl CatalogStore for InMemoryCatalog {
    fn insert_user(&mut self, user: &User) -> Result<(), CatalogError> {
        let mut state = self.state();
        let id = key(&user.id);
        if state.users.contains_key(&id) {
            return Err(CatalogError::AlreadyExists { table: "user", id });
        }
        state.users.insert(id, user.clone());
        Ok(())
    }

    fn insert_device(&mut self, device: &Device) -> Result<(), CatalogError> {
        let mut state = self.state();
        let owner = key(&device.owner);
        Self::require("device", "user", owner.clone(), state.users.get(&owner))?;
        let id = key(&device.id);
        if state.devices.contains_key(&id) {
            return Err(CatalogError::AlreadyExists {
                table: "device",
                id,
            });
        }
        state.devices.insert(id, device.clone());
        Ok(())
    }

    fn insert_family(&mut self, family: &Family) -> Result<(), CatalogError> {
        let mut state = self.state();
        let id = key(&family.id);
        if state.families.contains_key(&id) {
            return Err(CatalogError::AlreadyExists {
                table: "family",
                id,
            });
        }
        state.families.insert(id, family.clone());
        Ok(())
    }

    fn insert_vault(&mut self, vault: &Vault) -> Result<(), CatalogError> {
        let mut state = self.state();
        let owner = key(&vault.owner);
        Self::require("vault", "user", owner.clone(), state.users.get(&owner))?;
        let id = key(&vault.id);
        if state.vaults.contains_key(&id) {
            return Err(CatalogError::AlreadyExists { table: "vault", id });
        }
        state.vaults.insert(id, vault.clone());
        Ok(())
    }

    fn insert_album(&mut self, album: &Album) -> Result<(), CatalogError> {
        let mut state = self.state();
        match &album.owner {
            OwnerContext::Personal(vault) => {
                let id = key(vault);
                Self::require("album", "vault", id.clone(), state.vaults.get(&id))?;
            }
            OwnerContext::Shared(family) => {
                let id = key(family);
                Self::require("album", "family", id.clone(), state.families.get(&id))?;
            }
        }
        let id = key(&album.id);
        if state.albums.contains_key(&id) {
            return Err(CatalogError::AlreadyExists { table: "album", id });
        }
        state.albums.insert(id, album.clone());
        Ok(())
    }

    fn insert_object(&mut self, entry: &ObjectEntry) -> Result<(), CatalogError> {
        let mut state = self.state();
        let id = key(&entry.id);
        if let Some(stored) = state.objects.get(&id) {
            // The identity is already written: the same entry again is a replay,
            // a different one is an attempt to rewrite a written identity.
            return if stored == entry {
                Err(CatalogError::AlreadyExists {
                    table: "object",
                    id,
                })
            } else {
                Err(CatalogError::IdentityImmutable {
                    id: entry.id.clone(),
                })
            };
        }
        let album = key(&entry.album);
        Self::require("object", "album", album.clone(), state.albums.get(&album))?;
        state.objects.insert(id, entry.clone());
        Ok(())
    }

    fn append_membership_events(
        &mut self,
        events: &[MembershipEvent],
    ) -> Result<Membership, CatalogError> {
        let mut state = self.state();
        let subject = match events.first() {
            Some(first) => first.membership.clone(),
            None => return Err(CatalogError::EmptyEventBatch),
        };
        let stored: Vec<MembershipEvent> = state
            .events
            .iter()
            .filter(|event| event.membership == subject)
            .cloned()
            .collect();
        let record = catalog_store::validate_appended_log(&stored, events)?;
        state.events.extend_from_slice(events);
        order_events(&mut state.events);
        Ok(record)
    }

    fn user(&self, id: &UserId) -> Result<Option<User>, CatalogError> {
        Ok(self.state().users.get(&key(id)).cloned())
    }

    fn album(&self, id: &AlbumId) -> Result<Option<Album>, CatalogError> {
        Ok(self.state().albums.get(&key(id)).cloned())
    }

    fn object(&self, id: &ObjectId) -> Result<Option<ObjectEntry>, CatalogError> {
        Ok(self.state().objects.get(&key(id)).cloned())
    }

    fn album_objects(&self, album: &AlbumId) -> Result<Vec<ObjectEntry>, CatalogError> {
        Ok(self
            .state()
            .objects
            .values()
            .filter(|entry| entry.album == *album)
            .cloned()
            .collect())
    }

    fn vaults_of(&self, user: &UserId) -> Result<Vec<VaultId>, CatalogError> {
        Ok(self
            .state()
            .vaults
            .iter()
            .filter(|(_, vault)| vault.owner == *user)
            .map(|(_, vault)| vault.id.clone())
            .collect())
    }

    fn albums_in(&self, owner: &OwnerContext) -> Result<Vec<AlbumId>, CatalogError> {
        Ok(self
            .state()
            .albums
            .iter()
            .filter(|(_, album)| album.owner == *owner)
            .map(|(_, album)| album.id.clone())
            .collect())
    }

    fn events_for_member(&self, user: &UserId) -> Result<Vec<MembershipEvent>, CatalogError> {
        let mut events: Vec<MembershipEvent> = self
            .state()
            .events
            .iter()
            .filter(|event| event.user == *user)
            .cloned()
            .collect();
        order_events(&mut events);
        Ok(events)
    }

    fn events_for_family(&self, family: &FamilyId) -> Result<Vec<MembershipEvent>, CatalogError> {
        let mut events: Vec<MembershipEvent> = self
            .state()
            .events
            .iter()
            .filter(|event| event.family == *family)
            .cloned()
            .collect();
        order_events(&mut events);
        Ok(events)
    }

    fn enumerate_objects(
        &self,
        after: Option<&ObjectId>,
        limit: usize,
    ) -> Result<Vec<ObjectEntry>, CatalogError> {
        let state = self.state();
        let entries: Box<dyn Iterator<Item = &ObjectEntry>> = match after {
            None => Box::new(state.objects.values()),
            Some(id) => Box::new(
                state
                    .objects
                    .range((Bound::Excluded(key(id)), Bound::Unbounded))
                    .map(|(_, entry)| entry),
            ),
        };
        Ok(entries.take(limit).cloned().collect())
    }
}
