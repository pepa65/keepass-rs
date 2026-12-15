use std::io::{self, Read};

use crate::format::limits::MAX_PAYLOAD_BYTES;
use std::io::Write;

use flate2::Compression as Flate2Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use zeroize::Zeroizing;

pub trait Compression {
	fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error>;
	fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
	fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
		Ok(Zeroizing::new(in_buffer.to_vec()))
	}
	fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
		if in_buffer.len() > MAX_PAYLOAD_BYTES {
			return Err(payload_too_large(MAX_PAYLOAD_BYTES));
		}
		let mut out = Zeroizing::new(Vec::new());
		out.try_reserve_exact(in_buffer.len()).map_err(io::Error::other)?;
		out.extend_from_slice(in_buffer);
		Ok(out)
	}
}

pub struct GZipCompression;

impl Compression for GZipCompression {
	fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
		let mut res = Zeroizing::new(Vec::new());
		let mut encoder = GzEncoder::new(&mut *res, Flate2Compression::default());
		encoder.write_all(in_buffer)?;
		encoder.flush()?;
		encoder.finish()?;
		Ok(res)
	}
	fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
		decompress_gzip(in_buffer, MAX_PAYLOAD_BYTES)
	}
}

fn payload_too_large(limit: usize) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, format!("Database exceeds the {limit}-byte decoded payload limit"))
}

fn decompress_gzip(input: &[u8], limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
	let mut decoder = GzDecoder::new(input).take(limit as u64 + 1);
	let mut out = Zeroizing::new(Vec::new());
	let mut chunk = Zeroizing::new([0u8; 4096]);
	loop {
		let n = match decoder.read(&mut *chunk) {
			Ok(0) => break,
			Ok(n) => n,
			Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
			Err(e) => return Err(e),
		};
		if n > limit - out.len() {
			return Err(payload_too_large(limit));
		}
		if out.capacity() - out.len() < n {
			let capacity = (out.len() + n).max(out.capacity().saturating_mul(2)).min(limit);
			let mut bigger = Zeroizing::new(Vec::new());
			bigger.try_reserve_exact(capacity).map_err(io::Error::other)?;
			bigger.extend_from_slice(&out);
			out = bigger;
		}
		out.extend_from_slice(chunk.get(..n).unwrap_or_default());
	}
	Ok(out)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn gzip_rejects_excess_decompressed_bytes() -> io::Result<()> {
		let data = GZipCompression.compress(&[0; 4096])?;
		assert_eq!(decompress_gzip(&data, 4096)?.len(), 4096);
		assert!(matches!(decompress_gzip(&data, 4095), Err(error) if error.kind() == io::ErrorKind::InvalidData));
		Ok(())
	}
}
