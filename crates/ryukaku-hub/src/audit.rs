use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ryukaku_crypto::sha256_hex;
use ryukaku_proto::{AuditRecord, canonical_json_bytes};
use serde::Serialize;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug)]
struct AuditInner {
    file: File,
    seq: u64,
    prev_hash: String,
}

/// Tamper-evident hash-chained append-only JSONL audit log (zero SQLite/C dependencies).
#[derive(Debug)]
pub struct AuditLog {
    inner: Mutex<AuditInner>,
}

#[derive(Serialize)]
struct HashableFields<'a> {
    seq: u64,
    timestamp: u64,
    event: &'a str,
    device_id: &'a Option<String>,
    grant_id: &'a Option<String>,
    request_id: &'a Option<String>,
    summary: &'a str,
    outcome: &'a str,
    prev_hash: &'a str,
}

impl AuditLog {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir audit dir: {e}"))?;
        }
        let (seq, prev_hash) = if path.exists() {
            Self::read_tail(&path)?
        } else {
            (0, GENESIS_HASH.to_owned())
        };
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("open audit log `{}`: {e}", path.display()))?;
        Ok(Self {
            inner: Mutex::new(AuditInner {
                file,
                seq,
                prev_hash,
            }),
        })
    }

    fn read_tail(path: &Path) -> Result<(u64, String), String> {
        let f = File::open(path).map_err(|e| format!("open audit log: {e}"))?;
        let reader = BufReader::new(f);
        let mut last_seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_owned();
        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| format!("read audit line {}: {e}", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: AuditRecord = serde_json::from_str(&line)
                .map_err(|e| format!("parse audit line {}: {e}", idx + 1))?;
            last_seq = rec.seq;
            last_hash = rec.hash;
        }
        Ok((last_seq, last_hash))
    }

    pub fn append(
        &self,
        event: &str,
        device_id: Option<String>,
        grant_id: Option<String>,
        request_id: Option<String>,
        summary: String,
        outcome: String,
    ) -> Result<AuditRecord, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "audit log lock poisoned".to_owned())?;
        let seq = guard.seq + 1;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hash = compute_record_hash(
            seq,
            timestamp,
            event,
            &device_id,
            &grant_id,
            &request_id,
            &summary,
            &outcome,
            &guard.prev_hash,
        )?;
        let record = AuditRecord {
            seq,
            timestamp,
            event: event.to_owned(),
            device_id,
            grant_id,
            request_id,
            summary,
            outcome,
            prev_hash: guard.prev_hash.clone(),
            hash: hash.clone(),
        };
        let line = serde_json::to_string(&record).map_err(|e| e.to_string())?;
        writeln!(guard.file, "{line}").map_err(|e| format!("write audit record: {e}"))?;
        guard
            .file
            .sync_data()
            .map_err(|e| format!("sync audit record: {e}"))?;

        guard.seq = seq;
        guard.prev_hash = hash;
        Ok(record)
    }

    /// Verifies the entire hash chain from genesis. Returns number of verified records.
    pub fn verify_file(path: &Path) -> Result<u64, String> {
        let f = File::open(path).map_err(|e| format!("open `{}`: {e}", path.display()))?;
        let reader = BufReader::new(f);
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_owned();
        let mut count = 0u64;

        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| format!("read line {}: {e}", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: AuditRecord = serde_json::from_str(&line)
                .map_err(|e| format!("invalid JSON at line {}: {e}", idx + 1))?;
            if rec.seq != expected_seq {
                return Err(format!(
                    "sequence gap at line {}: expected {expected_seq}, found {}",
                    idx + 1,
                    rec.seq
                ));
            }
            if rec.prev_hash != expected_prev {
                return Err(format!(
                    "hash chain broken at seq {}: prev_hash mismatch",
                    rec.seq
                ));
            }
            let recomputed = compute_record_hash(
                rec.seq,
                rec.timestamp,
                &rec.event,
                &rec.device_id,
                &rec.grant_id,
                &rec.request_id,
                &rec.summary,
                &rec.outcome,
                &rec.prev_hash,
            )?;
            if recomputed != rec.hash {
                return Err(format!("record tampered at seq {}: hash mismatch", rec.seq));
            }
            expected_prev = rec.hash;
            expected_seq += 1;
            count += 1;
        }
        Ok(count)
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_record_hash(
    seq: u64,
    timestamp: u64,
    event: &str,
    device_id: &Option<String>,
    grant_id: &Option<String>,
    request_id: &Option<String>,
    summary: &str,
    outcome: &str,
    prev_hash: &str,
) -> Result<String, String> {
    let fields = HashableFields {
        seq,
        timestamp,
        event,
        device_id,
        grant_id,
        request_id,
        summary,
        outcome,
        prev_hash,
    };
    let bytes = canonical_json_bytes(&fields).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&bytes))
}
