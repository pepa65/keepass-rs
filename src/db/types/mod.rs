pub(crate) mod entry;
pub(crate) mod group;
pub(crate) mod times;
pub(crate) mod value;

use std::collections::HashMap;

pub use entry::{Entry, EntryId, EntryMut, EntryRef};
pub use group::{DuplicateEntryIdError, DuplicateGroupIdError, Group, GroupId, GroupMut, GroupRef};
pub use times::Times;
pub use value::Value;

use crate::config::DatabaseConfig;

/// A decrypted KeePass database
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
	/// Encryption, compression, and KDF configuration.
	pub config: DatabaseConfig,

	/// ID of the KeePass Recycle Bin, if present.
	pub recycle_bin: Option<GroupId>,

	/// Whether the KeePass Recycle Bin is enabled.
	pub recycle_bin_enabled: bool,

	/// Root group identifier.
	pub(crate) root: GroupId,

	/// All entries.
	pub(crate) entries: HashMap<EntryId, Entry>,

	/// All groups.
	pub(crate) groups: HashMap<GroupId, Group>,
}

impl Database {
	/// Create a new database with a single root group.
	#[allow(clippy::new_without_default)]
	pub fn new() -> Self {
		Self::with_data(DatabaseConfig::default(), GroupId::new())
	}

	/// Create a new database with the given configuration.
	pub fn with_config(config: DatabaseConfig) -> Self {
		Self::with_data(config, GroupId::new())
	}

	/// Create a new database with the given root group ID.
	pub fn new_with_root_id(root_id: GroupId) -> Self {
		Self::with_data(DatabaseConfig::default(), root_id)
	}

	pub(crate) fn with_data(config: DatabaseConfig, root_id: GroupId) -> Self {
		let root = Group::with_id(root_id, None);

		let mut groups = HashMap::new();
		groups.insert(root_id, root);

		Self { config, root: root_id, recycle_bin: None, recycle_bin_enabled: false, entries: HashMap::new(), groups }
	}

	/// Get an immutable reference to the root group of the database.
	pub fn root(&self) -> GroupRef<'_> {
		GroupRef::new(self, self.root)
	}

	/// Get a mutable reference to the root group of the database.
	pub fn root_mut(&mut self) -> GroupMut<'_> {
		GroupMut::new(self, self.root)
	}

	/// Iterate over all entries with immutable access.
	pub fn iter_all_entries(&self) -> impl Iterator<Item = EntryRef<'_>> + '_ {
		self.entries.keys().map(move |id| EntryRef::new(self, *id))
	}

	/// Get an immutable reference to the entry with the given ID, if it exists
	pub fn entry(&self, id: EntryId) -> Option<EntryRef<'_>> {
		self.entries.contains_key(&id).then(move || EntryRef::new(self, id))
	}

	/// Get a mutable reference to the entry with the given ID, if it exists
	pub fn entry_mut(&mut self, id: EntryId) -> Option<EntryMut<'_>> {
		self.entries.contains_key(&id).then(move || EntryMut::new(self, id))
	}

	/// Get an immutable reference to the group with the given ID, if it exists
	pub fn group(&self, id: GroupId) -> Option<GroupRef<'_>> {
		self.groups.contains_key(&id).then(move || GroupRef::new(self, id))
	}

	/// Get a mutable reference to the group with the given ID, if it exists
	pub fn group_mut(&mut self, id: GroupId) -> Option<GroupMut<'_>> {
		self.groups.contains_key(&id).then(move || GroupMut::new(self, id))
	}
	/// Return whether this group is inside the given ancestor, inclusive.
	pub fn group_is_within(&self, mut group: GroupId, ancestor: GroupId) -> bool {
		for _ in 0..self.groups.len() {
			if group == ancestor {
				return true;
			}
			let Some(parent) = self.groups.get(&group).and_then(|g| g.parent) else { break };
			group = parent;
		}
		false
	}

	/// Move an entry without changing its ID or fields.
	pub fn move_entry(&mut self, id: EntryId, target: GroupId) -> bool {
		let Some(parent) = self.entries.get(&id).map(|e| e.parent) else { return false };
		if !self.groups.contains_key(&target) || !self.groups.contains_key(&parent) {
			return false;
		}
		if parent != target {
			if let Some(group) = self.groups.get_mut(&parent) {
				group.entries.shift_remove(&id);
			}
			if let Some(group) = self.groups.get_mut(&target) {
				group.entries.insert(id);
			}
			if let Some(entry) = self.entries.get_mut(&id) {
				entry.parent = target;
			}
		}
		true
	}

	/// Move a non-root group and its subtree to another group.
	pub fn move_group(&mut self, id: GroupId, target: GroupId) -> bool {
		let Some(parent) = self.groups.get(&id).and_then(|g| g.parent) else { return false };
		if !self.groups.contains_key(&target) || self.group_is_within(target, id) {
			return false;
		}
		if parent != target {
			if let Some(group) = self.groups.get_mut(&parent) {
				group.groups.shift_remove(&id);
			}
			if let Some(group) = self.groups.get_mut(&target) {
				group.groups.insert(id);
			}
			if let Some(group) = self.groups.get_mut(&id) {
				group.parent = Some(target);
			}
		}
		true
	}

	/// Permanently remove a non-root group and its contents.
	pub fn remove_group(&mut self, id: GroupId) -> bool {
		let Some(parent) = self.groups.get(&id).and_then(|g| g.parent) else { return false };
		if let Some(group) = self.groups.get_mut(&parent) {
			group.groups.shift_remove(&id);
		}
		let mut pending = vec![id];
		while let Some(id) = pending.pop() {
			if let Some(group) = self.groups.remove(&id) {
				pending.extend(group.groups);
				for entry in group.entries {
					self.entries.remove(&entry);
				}
				if self.recycle_bin == Some(id) {
					self.recycle_bin = None;
				}
			}
		}
		true
	}

	/// Get or create the Recycle Bin at the root.
	pub fn ensure_recycle_bin(&mut self) -> GroupId {
		self.recycle_bin_enabled = true;
		if let Some(id) = self.recycle_bin.filter(|id| *id != self.root && self.groups.contains_key(id)) {
			return id;
		}
		let mut root = self.root_mut();
		let mut bin = root.add_group();
		bin.name = "Recycle Bin".into();
		let id = bin.id();
		self.recycle_bin = Some(id);
		id
	}
}

#[cfg(test)]
mod recycle_tests {
	use super::*;
	use crate::DatabaseKey;

	#[test]
	fn recycle_bin_and_deletion_preference_survive_reopen() {
		let mut db = Database::new();
		assert!(!db.recycle_bin_enabled);
		let id = db.root_mut().add_group().id();
		let entry = db.root_mut().add_entry().id();
		let bin = db.ensure_recycle_bin();
		assert_eq!(db.ensure_recycle_bin(), bin);
		assert!(db.move_entry(entry, id));
		assert!(db.move_group(id, bin));
		assert!(!db.move_group(bin, id));
		db.recycle_bin_enabled = true;

		let key = DatabaseKey::new().with_password("test");
		let mut bytes = Vec::new();
		db.save(&mut bytes, &key).unwrap();
		let mut reopened = Database::open(&mut bytes.as_slice(), key.clone()).unwrap();
		assert_eq!(reopened.recycle_bin, Some(bin));
		assert!(reopened.recycle_bin_enabled);
		assert_eq!(reopened.group(bin).unwrap().name, "Recycle Bin");
		assert!(reopened.group_is_within(id, bin));
		assert_eq!(reopened.group(id).unwrap().entry_ids().next(), Some(entry));
		assert!(reopened.remove_group(bin));
		assert!(reopened.entry(entry).is_none());
		assert!(reopened.group(id).is_none());
		assert_eq!(reopened.recycle_bin, None);
		assert!(reopened.recycle_bin_enabled);

		let mut bytes = Vec::new();
		reopened.save(&mut bytes, &key).unwrap();
		let reopened = Database::open(&mut bytes.as_slice(), key).unwrap();
		assert_eq!(reopened.recycle_bin, None);
		assert!(reopened.recycle_bin_enabled);
	}
}
