use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

/// Maximum size accepted for user-supplied files processed in memory.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Key containers and key files are small; reject oversized inputs before allocation.
pub const MAX_KEY_FILE_BYTES: usize = 1024 * 1024;
/// Update manifests are metadata, not payloads.
pub const MAX_UPDATE_MANIFEST_BYTES: usize = 1024 * 1024;

/// Read a regular file while enforcing a strict byte limit.
pub fn read_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a regular, non-symlink file"));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input exceeds configured size limit"));
    }

    let file = File::open(path)?;
    let mut limited = file.take(max_bytes as u64 + 1);
    let mut contents = Vec::with_capacity(metadata.len() as usize);
    limited.read_to_end(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input exceeds configured size limit"));
    }
    Ok(contents)
}
