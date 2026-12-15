use std::convert::TryInto;

use aes::Aes256;
use argon2::Argon2;
use cipher::{BlockCipherEncrypt, KeyInit};
use hybrid_array::{
	Array as GenericArray,
	typenum::{U16, U32},
};
use zeroize::Zeroizing;

use super::{CryptographyError, Key256};

pub(crate) trait Kdf {
	fn transform_key(&self, composite_key: &GenericArray<u8, U32>) -> Result<Key256, CryptographyError>;
}

pub struct AesKdf {
	pub seed: Vec<u8>,
	pub rounds: u64,
}

impl Kdf for AesKdf {
	#[allow(clippy::indexing_slicing)] // Slicing is safe because composite_key is always 32 bytes
	fn transform_key(&self, composite_key: &GenericArray<u8, U32>) -> Result<Key256, CryptographyError> {
		let seed_arr = self.seed.as_slice().try_into().map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
		let cipher = Aes256::new(&seed_arr);
		let mut block1: Zeroizing<GenericArray<u8, U16>> =
			Zeroizing::new(composite_key[..16].try_into().map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?);
		let mut block2: Zeroizing<GenericArray<u8, U16>> =
			Zeroizing::new(composite_key[16..].try_into().map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?);
		for _ in 0..self.rounds {
			cipher.encrypt_block(&mut block1);
			cipher.encrypt_block(&mut block2);
		}
		Ok(super::sha256_key(&[block1.as_slice(), block2.as_slice()]))
	}
}

pub struct Argon2Kdf {
	pub memory: u64,
	pub salt: Vec<u8>,
	pub iterations: u64,
	pub parallelism: u32,
	pub version: argon2::Version,
	pub algorithm: argon2::Algorithm,
}

impl Argon2Kdf {
	fn params(&self) -> Result<argon2::Params, CryptographyError> {
		let memory_kib = u32::try_from(self.memory / 1024).map_err(|_| argon2::Error::MemoryTooMuch)?;
		let iterations = u32::try_from(self.iterations).map_err(|_| CryptographyError::Argon2IterationCountTooLarge)?;
		Ok(argon2::Params::new(memory_kib, iterations, self.parallelism, Some(32))?)
	}
}

impl Kdf for Argon2Kdf {
	fn transform_key(&self, composite_key: &GenericArray<u8, U32>) -> Result<Key256, CryptographyError> {
		if self.memory > crate::format::limits::MAX_ARGON2_MEMORY_BYTES {
			return Err(CryptographyError::Argon2MemoryLimit);
		}
		let params = self.params()?;
		let block_count = params.block_count();
		let mut blocks = Zeroizing::new(Vec::new());
		blocks.try_reserve_exact(block_count).map_err(|_| argon2::Error::OutOfMemory)?;
		blocks.resize(block_count, argon2::Block::default());
		let argon2 = Argon2::new(self.algorithm, self.version, params);
		let mut key = Key256::default();
		argon2.hash_password_into_with_memory(composite_key.as_slice(), &self.salt, key.as_mut_slice(), blocks.as_mut_slice())?;
		Ok(key)
	}
}

#[cfg(test)]
mod tests {
	use argon2::{Algorithm, Argon2, Params, Version};
	use hybrid_array::{Array as GenericArray, typenum::U32};

	use super::{Argon2Kdf, Kdf};

	#[test]
	fn rejects_argon2_memory_above_the_ceiling() {
		let kdf = Argon2Kdf {
			memory: crate::format::limits::MAX_ARGON2_MEMORY_BYTES + 1,
			salt: vec![0; 32],
			iterations: 1,
			parallelism: 1,
			version: Version::V0x13,
			algorithm: Algorithm::Argon2id,
		};
		assert!(matches!(kdf.transform_key(&GenericArray::default()), Err(super::CryptographyError::Argon2MemoryLimit)));
	}

	#[test]
	fn argon2_converts_large_memory_values_before_narrowing() {
		let mut kdf = Argon2Kdf {
			memory: 4 * 1024 * 1024 * 1024,
			salt: vec![],
			iterations: 1,
			parallelism: 1,
			version: Version::V0x13,
			algorithm: Algorithm::Argon2id,
		};
		assert_eq!(kdf.params().unwrap().m_cost(), 4 * 1024 * 1024);
		kdf.iterations = u64::from(u32::MAX) + 1;
		assert!(matches!(kdf.params(), Err(super::CryptographyError::Argon2IterationCountTooLarge)));
	}

	#[test]
	fn argon2_memory_is_interpreted_as_bytes() {
		let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
		let salt = vec![9_u8; 32];
		let params = Params::new(64, 1, 1, None).unwrap();
		let kdf = Argon2::new_with_secret(&[], Algorithm::Argon2id, Version::V0x13, params).unwrap();
		let mut expected = vec![0_u8; 32];
		kdf.hash_password_into(&composite_key, &salt, &mut expected).unwrap();
		let kdf = Argon2Kdf { memory: 64 * 1024, salt, iterations: 1, parallelism: 1, version: Version::V0x13, algorithm: Algorithm::Argon2id };

		let actual = kdf.transform_key(&composite_key).expect("argon2 kdf should derive successfully");

		assert_eq!(actual.as_slice(), expected.as_slice());
	}
}
