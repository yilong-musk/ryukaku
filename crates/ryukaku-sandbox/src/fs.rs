use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ryukaku_crypto::{StreamingSha256, constant_time_eq, random_hex, sha256_hex};
use ryukaku_policy::{SandboxConstraints, glob_match, normalize_lexical_path, redact_secrets};
use ryukaku_proto::{ActionResult, FsEntry};

use crate::SandboxError;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

fn canonical_allow_roots(constraints: &SandboxConstraints) -> Vec<PathBuf> {
    constraints
        .allow_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok().or_else(|| Some(r.clone())))
        .collect()
}

/// Checks a REAL (canonicalized) filesystem path against both `hard_deny_paths`
/// and canonicalized `allow_roots` to block symlink escapes.
pub fn verify_real_path(
    real_path: &Path,
    constraints: &SandboxConstraints,
) -> Result<(), SandboxError> {
    let s = real_path.to_string_lossy();
    for pattern in &constraints.hard_deny_paths {
        if glob_match(pattern, &s) {
            return Err(SandboxError::PolicyViolation(format!(
                "canonical path `{s}` matches hard_deny rule `{pattern}`"
            )));
        }
    }
    let roots = canonical_allow_roots(constraints);
    let inside = roots
        .iter()
        .any(|root| real_path == root || real_path.starts_with(root));
    if !inside {
        return Err(SandboxError::PolicyViolation(format!(
            "canonical path `{s}` escapes allowed workspace roots"
        )));
    }
    Ok(())
}

/// Resolves an existing path via `canonicalize()` and enforces symlink-escape & hard-deny rules.
pub fn resolve_existing_path(
    raw: &str,
    constraints: &SandboxConstraints,
) -> Result<PathBuf, SandboxError> {
    let lex =
        normalize_lexical_path(raw).map_err(|e| SandboxError::PolicyViolation(e.to_string()))?;
    let real = fs::canonicalize(&lex)
        .map_err(|e| SandboxError::Io(format!("cannot resolve `{}`: {e}", lex.display())))?;
    verify_real_path(&real, constraints)?;
    Ok(real)
}

pub fn safe_read_file(
    raw_path: &str,
    requested_max_bytes: Option<u64>,
    constraints: &SandboxConstraints,
) -> Result<ActionResult, SandboxError> {
    let real = resolve_existing_path(raw_path, constraints)?;
    let max_bytes = requested_max_bytes
        .unwrap_or(constraints.max_read_bytes)
        .min(constraints.max_read_bytes);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let file = opts
        .open(&real)
        .map_err(|e| SandboxError::Io(format!("open failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| SandboxError::Io(format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err(SandboxError::PolicyViolation(
            "target path is not a regular file".to_owned(),
        ));
    }

    let read_lookahead = max_bytes.saturating_add(256);
    let mut buf = Vec::new();
    let mut limited = file.take(read_lookahead);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| SandboxError::Io(format!("read failed: {e}")))?;

    let truncated = (buf.len() as u64) > max_bytes;
    let hash_slice_len = (max_bytes as usize).min(buf.len());
    let digest = sha256_hex(&buf[..hash_slice_len]);

    // Redact over the lookahead window first so secrets straddling `max_bytes` are still caught,
    // then truncate cleanly on a UTF-8 character boundary.
    let raw_text = String::from_utf8_lossy(&buf).into_owned();
    let (mut content, redacted) = redact_secrets(&constraints.redaction, &raw_text);
    if content.len() > max_bytes as usize {
        let mut cut = max_bytes as usize;
        while cut > 0 && !content.is_char_boundary(cut) {
            cut -= 1;
        }
        content.truncate(cut);
    }

    Ok(ActionResult::FsRead {
        content,
        sha256_hex: digest,
        truncated,
        redacted,
    })
}

/// Metadata computed by constant-memory (64 KiB) streaming hash of a transfer source file.
#[derive(Debug, Clone)]
pub struct StreamingSourceMeta {
    pub canonical_path: PathBuf,
    pub total_bytes: u64,
    pub sha256_hex: String,
}

/// Validates source path against `allow_roots` & `hard_deny_paths` and streams 64 KiB chunks
/// to compute `(total_bytes, sha256_hex)` without loading the entire file into RAM.
pub fn prepare_streaming_source(
    raw_path: &str,
    constraints: &SandboxConstraints,
) -> Result<StreamingSourceMeta, SandboxError> {
    let real = resolve_existing_path(raw_path, constraints)?;
    let mut file = open_streaming_source_file(&real, constraints)?;
    let meta = file
        .metadata()
        .map_err(|e| SandboxError::Io(format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err(SandboxError::PolicyViolation(
            "transfer source is not a regular file".to_owned(),
        ));
    }
    if meta.len() > constraints.max_transfer_bytes {
        return Err(SandboxError::PolicyViolation(format!(
            "file size {} exceeds max_transfer_bytes {}",
            meta.len(),
            constraints.max_transfer_bytes
        )));
    }
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| SandboxError::Io(format!("read source failed: {e}")))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > constraints.max_transfer_bytes {
            return Err(SandboxError::PolicyViolation(
                "file grew past max_transfer_bytes during hashing".to_owned(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(StreamingSourceMeta {
        canonical_path: real,
        total_bytes,
        sha256_hex: hasher.finish_hex(),
    })
}

/// Re-verifies canonical path and opens it with `O_NOFOLLOW` for streaming reads.
pub fn open_streaming_source_file(
    canonical_path: &Path,
    constraints: &SandboxConstraints,
) -> Result<File, SandboxError> {
    verify_real_path(canonical_path, constraints)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    opts.open(canonical_path)
        .map_err(|e| SandboxError::Io(format!("open transfer source failed: {e}")))
}

/// Constant-memory disk-backed staging file for E2E encrypted inbound transfers.
/// Automatically deletes the staging file on Drop if not cleanly committed.
#[derive(Debug)]
pub struct StreamingDestFile {
    tmp_path: PathBuf,
    target_path: PathBuf,
    file: Option<File>,
    hasher: Option<StreamingSha256>,
    bytes_written: u64,
    max_bytes: u64,
    committed: bool,
}

impl StreamingDestFile {
    pub fn prepare(
        raw_path: &str,
        create_dirs: bool,
        max_bytes: u64,
        constraints: &SandboxConstraints,
    ) -> Result<Self, SandboxError> {
        let cap = max_bytes.min(constraints.max_transfer_bytes);
        let lex = normalize_lexical_path(raw_path)
            .map_err(|e| SandboxError::PolicyViolation(e.to_string()))?;
        let file_name = lex
            .file_name()
            .ok_or_else(|| {
                SandboxError::PolicyViolation("target path has no file name".to_owned())
            })?
            .to_os_string();
        let parent = lex.parent().ok_or_else(|| {
            SandboxError::PolicyViolation("target path has no parent directory".to_owned())
        })?;

        if create_dirs && !parent.exists() {
            let mut ancestor = parent.to_path_buf();
            while !ancestor.exists() {
                if !ancestor.pop() {
                    return Err(SandboxError::PolicyViolation(
                        "cannot locate existing ancestor directory".to_owned(),
                    ));
                }
            }
            let real_ancestor = fs::canonicalize(&ancestor)
                .map_err(|e| SandboxError::Io(format!("canonicalize ancestor failed: {e}")))?;
            verify_real_path(&real_ancestor, constraints)?;
            fs::create_dir_all(parent)
                .map_err(|e| SandboxError::Io(format!("create_dir_all failed: {e}")))?;
        }

        let real_parent = fs::canonicalize(parent)
            .map_err(|e| SandboxError::Io(format!("canonicalize parent failed: {e}")))?;
        let target_path = real_parent.join(&file_name);
        verify_real_path(&target_path, constraints)?;

        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && meta.file_type().is_symlink()
        {
            return Err(SandboxError::PolicyViolation(
                "refusing to transfer onto an existing symlink".to_owned(),
            ));
        }

        let suffix = random_hex::<8>().map_err(|e| SandboxError::Io(e.to_string()))?;
        let tmp_path = real_parent.join(format!(".ryukaku-xfer-{suffix}"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

        let file = opts
            .open(&tmp_path)
            .map_err(|e| SandboxError::Io(format!("create transfer staging file failed: {e}")))?;

        Ok(Self {
            tmp_path,
            target_path,
            file: Some(file),
            hasher: Some(StreamingSha256::new()),
            bytes_written: 0,
            max_bytes: cap,
            committed: false,
        })
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> Result<(), SandboxError> {
        let new_total = self.bytes_written.saturating_add(data.len() as u64);
        if new_total > self.max_bytes {
            return Err(SandboxError::PolicyViolation(format!(
                "transfer size {new_total} exceeds cap {}",
                self.max_bytes
            )));
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| SandboxError::Io("staging file already closed".to_owned()))?;
        file.write_all(data)
            .map_err(|e| SandboxError::Io(format!("write transfer chunk failed: {e}")))?;
        if let Some(ref mut h) = self.hasher {
            h.update(data);
        }
        self.bytes_written = new_total;
        Ok(())
    }

    pub fn commit(
        mut self,
        expected_total_bytes: u64,
        expected_sha256: &str,
    ) -> Result<String, SandboxError> {
        if self.bytes_written != expected_total_bytes {
            return Err(SandboxError::PolicyViolation(format!(
                "transfer truncated: expected {expected_total_bytes} bytes, got {}",
                self.bytes_written
            )));
        }
        let actual_sha = self
            .hasher
            .take()
            .map(StreamingSha256::finish_hex)
            .unwrap_or_default();
        if !constant_time_eq(actual_sha.as_bytes(), expected_sha256.as_bytes()) {
            return Err(SandboxError::PolicyViolation(format!(
                "decrypted file SHA-256 mismatch (expected {expected_sha256}, actual {actual_sha})"
            )));
        }
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|e| SandboxError::Io(format!("sync transfer file failed: {e}")))?;
        }
        fs::rename(&self.tmp_path, &self.target_path)
            .map_err(|e| SandboxError::Io(format!("atomic rename failed: {e}")))?;
        self.committed = true;
        Ok(actual_sha)
    }
}

impl Drop for StreamingDestFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

pub fn safe_list_dir(
    raw_path: &str,
    max_entries: Option<u32>,
    constraints: &SandboxConstraints,
) -> Result<ActionResult, SandboxError> {
    let real = resolve_existing_path(raw_path, constraints)?;
    let limit = max_entries.unwrap_or(500).min(2000) as usize;
    let rd = fs::read_dir(&real).map_err(|e| SandboxError::Io(format!("readdir failed: {e}")))?;

    let mut entries = Vec::new();
    for item in rd {
        if entries.len() >= limit {
            break;
        }
        let Ok(entry) = item else { continue };
        let entry_path = entry.path();
        // Hide entries that match hard_deny rules
        let s = entry_path.to_string_lossy();
        if constraints
            .hard_deny_paths
            .iter()
            .any(|pat| glob_match(pat, &s))
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        entries.push(FsEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            size_bytes: meta.len(),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ActionResult::FsList { entries })
}

pub fn safe_write_file_atomic(
    raw_path: &str,
    bytes: &[u8],
    expected_sha256: Option<&str>,
    create_dirs: bool,
    constraints: &SandboxConstraints,
) -> Result<ActionResult, SandboxError> {
    if bytes.len() as u64 > constraints.max_write_bytes {
        return Err(SandboxError::PolicyViolation(format!(
            "write size {} exceeds max_write_bytes {}",
            bytes.len(),
            constraints.max_write_bytes
        )));
    }
    let lex = normalize_lexical_path(raw_path)
        .map_err(|e| SandboxError::PolicyViolation(e.to_string()))?;
    let file_name = lex
        .file_name()
        .ok_or_else(|| SandboxError::PolicyViolation("target path has no file name".to_owned()))?
        .to_os_string();
    let parent = lex.parent().ok_or_else(|| {
        SandboxError::PolicyViolation("target path has no parent directory".to_owned())
    })?;

    if create_dirs && !parent.exists() {
        // Verify nearest existing ancestor before creating directories
        let mut ancestor = parent.to_path_buf();
        while !ancestor.exists() {
            if !ancestor.pop() {
                return Err(SandboxError::PolicyViolation(
                    "cannot locate existing ancestor directory".to_owned(),
                ));
            }
        }
        let real_ancestor = fs::canonicalize(&ancestor)
            .map_err(|e| SandboxError::Io(format!("canonicalize ancestor failed: {e}")))?;
        verify_real_path(&real_ancestor, constraints)?;
        fs::create_dir_all(parent)
            .map_err(|e| SandboxError::Io(format!("create_dir_all failed: {e}")))?;
    }

    let real_parent = fs::canonicalize(parent)
        .map_err(|e| SandboxError::Io(format!("canonicalize parent failed: {e}")))?;
    let target_real = real_parent.join(&file_name);
    verify_real_path(&target_real, constraints)?;

    // Reject if target already exists and is a symlink
    if let Ok(meta) = fs::symlink_metadata(&target_real) {
        if meta.file_type().is_symlink() {
            return Err(SandboxError::PolicyViolation(
                "refusing to write through an existing symlink".to_owned(),
            ));
        }
        if let Some(expected) = expected_sha256 {
            let mut existing = Vec::new();
            let mut f = File::open(&target_real)
                .map_err(|e| SandboxError::Io(format!("open existing for sha256 check: {e}")))?;
            f.read_to_end(&mut existing)
                .map_err(|e| SandboxError::Io(format!("read existing for sha256 check: {e}")))?;
            let actual = sha256_hex(&existing);
            if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(SandboxError::Conflict(format!(
                    "file sha256 mismatch (expected {expected}, actual {actual})"
                )));
            }
        }
    } else if let Some(expected) = expected_sha256
        && !expected.is_empty()
    {
        return Err(SandboxError::Conflict(
            "expected_sha256 specified but target file does not exist".to_owned(),
        ));
    }

    let suffix = random_hex::<8>().map_err(|e| SandboxError::Io(e.to_string()))?;
    let tmp_path = real_parent.join(format!(".ryukaku-tmp-{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| SandboxError::Io(format!("create temp file failed: {e}")))?;
    if let Err(e) = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SandboxError::Io(format!("write temp file failed: {e}")));
    }
    drop(tmp_file);

    if let Err(e) = fs::rename(&tmp_path, &target_real) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SandboxError::Io(format!("atomic rename failed: {e}")));
    }

    Ok(ActionResult::FsWrite {
        bytes_written: bytes.len() as u64,
        sha256_hex: sha256_hex(bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryukaku_policy::RedactionPolicy;

    #[test]
    #[cfg(unix)]
    fn blocks_symlink_escape_outside_workspace() {
        let base = std::env::temp_dir().join(format!(
            "ryukaku-fs-test-{}",
            random_hex::<6>().unwrap_or_else(|_| "000000".to_owned())
        ));
        let ws = base.join("ws");
        let outside = base.join("outside.txt");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(&outside, "top secret outside file");
        let link = ws.join("escape_link");
        let _ = std::os::unix::fs::symlink(&outside, &link);

        let constraints = SandboxConstraints {
            allow_roots: vec![ws.clone()],
            hard_deny_paths: vec!["**/.ssh/**".to_owned()],
            max_read_bytes: 1024,
            max_write_bytes: 1024,
            max_transfer_bytes: 4096,
            run_as_user: None,
            landlock: ryukaku_policy::LandlockMode::Off,
            timeout_secs: 30,
            max_memory_mb: 512,
            require_git_worktree: false,
            max_concurrent_tasks: 1,
            wol_target: None,
            peer_device_id: None,
            peer_device_pubkey: None,
            redaction: RedactionPolicy {
                enabled: true,
                redact_private_keys: true,
                redact_known_tokens: true,
                redact_env_assignments: true,
            },
        };

        let res = safe_read_file(&link.to_string_lossy(), None, &constraints);
        assert!(matches!(res, Err(SandboxError::PolicyViolation(_))));

        let _ = fs::remove_dir_all(&base);
    }
}
