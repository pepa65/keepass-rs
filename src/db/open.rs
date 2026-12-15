use std::io::Read;

use thiserror::Error;

use crate::format::limits::MAX_INPUT_BYTES;

use crate::{
	DatabaseKey,
	config::DatabaseVersion,
	db::Database,
	format::{DatabaseVersionParseError, kdb::parse_kdb, kdbx3::parse_kdbx3, kdbx4::parse_kdbx4},
};

impl Database {
	/// Parse a database from a std::io::Read
	pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
		let data = read_database(source, MAX_INPUT_BYTES)?;
		Database::parse(&data, key)
	}

	/// Parse a database from a byte slice
	pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
		if data.len() > MAX_INPUT_BYTES {
			return Err(DatabaseOpenError::InputTooLarge);
		}
		let database_version = DatabaseVersion::parse(data)?;

		match database_version {
			DatabaseVersion::KDB(_) => parse_kdb(data, &key),
			DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
			DatabaseVersion::KDB3(_) => parse_kdbx3(data, &key),
			DatabaseVersion::KDB4(_) => parse_kdbx4(data, &key),
		}
	}

	/// Get the version of a database without decrypting it
	pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
		let mut data = vec![0; DatabaseVersion::get_version_header_size()];
		source.read_exact(&mut data)?;
		let version = DatabaseVersion::parse(data.as_ref())?;
		Ok(version)
	}
}

fn read_database(source: &mut dyn Read, limit: usize) -> Result<Vec<u8>, DatabaseOpenError> {
	let mut data = Vec::new();
	source.take(limit as u64).read_to_end(&mut data)?;
	if data.len() == limit {
		let mut extra = [0; 1];
		match source.read_exact(&mut extra) {
			Ok(()) => return Err(DatabaseOpenError::InputTooLarge),
			Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
			Err(error) => return Err(error.into()),
		}
	}
	Ok(data)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn detects_bytes_past_the_input_limit() -> Result<(), DatabaseOpenError> {
		assert_eq!(read_database(&mut &b"abc"[..], 3)?, b"abc");
		assert!(matches!(read_database(&mut &b"abcd"[..], 3), Err(DatabaseOpenError::InputTooLarge)));
		Ok(())
	}
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
	/// The input exceeds the configured file size limit.
	#[error("Database exceeds the {MAX_INPUT_BYTES}-byte input limit")]
	InputTooLarge,

	/// I/O errors that can occur while reading the database from the source
	#[error(transparent)]
	Io(#[from] std::io::Error),

	/// An unexpected end of file was encountered while reading the database
	#[error("Unexpected end of file")]
	UnexpectedEof,

	/// Errors related to parsing the database version from the file header
	#[error(transparent)]
	VersionParse(#[from] DatabaseVersionParseError),

	/// Attempted to open a database with an unsupported version
	#[error("Unsupported database version")]
	UnsupportedVersion,

	/// Errors related to the database key, such as incorrect keys
	#[error(transparent)]
	Key(#[from] crate::key::DatabaseKeyError),

	/// Errors related to decryption
	#[error(transparent)]
	Cryptography(#[from] crate::crypt::CryptographyError),

	/// Errors related to parsing the database format
	#[error(transparent)]
	Format(#[from] DatabaseFormatError),
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
	/// Errors related to parsing KDB files
	#[error(transparent)]
	Kdb(#[from] crate::format::kdb::KdbOpenError),

	/// Errors related to parsing KDBX3 files
	#[error(transparent)]
	Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

	/// Errors related to parsing KDBX4 files
	#[error(transparent)]
	Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
