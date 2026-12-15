//! Resource ceilings for opening KeePass databases in bytes.

pub(crate) const MAX_INPUT_BYTES: usize = 1024 * 1024 * 1024;
pub(crate) const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub(crate) const MAX_ARGON2_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const MAX_XML_DEPTH: usize = 128;
pub(crate) const MAX_GROUP_DEPTH: usize = 64;
