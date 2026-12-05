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

#[cfg(test)]
mod tests {
    use super::read_bounded;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    struct TestFile(PathBuf);

    impl TestFile {
        fn new(contents: &[u8]) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("qsa-safe-io-{}-{id}", std::process::id()));
            fs::write(&path, contents).expect("create test file");
            Self(path)
        }

        fn path(&self) -> &std::path::Path { &self.0 }
    }

    impl Drop for TestFile {
        fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
    }

    #[test]
    fn bounded_reader_accepts_exact_limit_and_rejects_oversize() {
        let file = TestFile::new(b"1234");
        assert_eq!(read_bounded(file.path(), 4).unwrap(), b"1234");
        let error = read_bounded(file.path(), 3).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn bounded_reader_rejects_directories() {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("qsa-safe-io-dir-{}-{id}", std::process::id()));
        fs::create_dir(&path).expect("create test directory");
        let error = read_bounded(&path, 8).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        fs::remove_dir(path).expect("remove test directory");
    }

    #[cfg(unix)]
    #[test]
    fn bounded_reader_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let target = TestFile::new(b"not followed");
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let link = std::env::temp_dir().join(format!("qsa-safe-io-link-{}-{id}", std::process::id()));
        symlink(target.path(), &link).expect("create test symlink");
        let error = read_bounded(&link, 64).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        fs::remove_file(link).expect("remove test symlink");
    }
}
