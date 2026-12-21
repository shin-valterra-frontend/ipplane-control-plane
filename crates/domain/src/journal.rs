//! Crash-safe write-ahead journal: `u32 len LE | u32 crc32 LE | json`, fsync per append, UUIDv7 op ids.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::DomainError;

/// One durable journal record.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct JournalEntry {
    /// UUIDv7: time-ordered operation id.
    pub op_id: Uuid,
    pub kind: String,
    pub payload: serde_json::Value,
}

/// Append-only WAL file handle.
pub struct Journal {
    path: PathBuf,
    file: File,
}

const HEADER: usize = 8;

impl Journal {
    /// Open (or create) a journal for appending. A torn tail left by a crash is cut off first
    /// so new records start on a record boundary; mid-file corruption is refused, never truncated.
    ///
    /// # Errors
    /// Returns [`DomainError::Io`] if the file cannot be opened or repaired, and
    /// [`DomainError::Corrupt`] if a damaged record is followed by more data.
    pub fn open(path: &Path) -> Result<Self, DomainError> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let (_, valid_end) = scan(&bytes)?;
                if valid_end < bytes.len() {
                    tracing::warn!(
                        valid_end,
                        len = bytes.len(),
                        "journal: truncating torn tail"
                    );
                    let f = OpenOptions::new().write(true).open(path)?;
                    f.set_len(valid_end as u64)?;
                    f.sync_all()?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    /// Path of the journal file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one record and fsync it before returning its `op_id`.
    ///
    /// # Errors
    /// Returns [`DomainError::Io`] on write/fsync failure, [`DomainError::Parse`] if
    /// the payload cannot be serialized.
    pub fn append(&mut self, kind: &str, payload: serde_json::Value) -> Result<Uuid, DomainError> {
        let entry = JournalEntry {
            op_id: Uuid::now_v7(),
            kind: kind.to_owned(),
            payload,
        };
        let body = serde_json::to_vec(&entry).map_err(|e| DomainError::Parse(e.to_string()))?;
        let len =
            u32::try_from(body.len()).map_err(|_| DomainError::Parse("record too large".into()))?;
        let mut h = crc32fast::Hasher::new();
        h.update(&body);
        let mut rec = Vec::with_capacity(HEADER + body.len());
        rec.extend_from_slice(&len.to_le_bytes());
        rec.extend_from_slice(&h.finalize().to_le_bytes());
        rec.extend_from_slice(&body);
        self.file.write_all(&rec)?;
        self.file.sync_data()?;
        Ok(entry.op_id)
    }

    /// Read every complete record. A truncated final record (crash mid-append) is ignored;
    /// a CRC mismatch on a record followed by more data is reported as corruption, and so is a
    /// record whose CRC matches but whose body is not valid JSON (the bytes were written whole,
    /// so this is not a torn write), even when it is the final record.
    ///
    /// # Errors
    /// Returns [`DomainError::Io`] on read failure and [`DomainError::Corrupt`] for a damaged record.
    pub fn replay(path: &Path) -> Result<Vec<JournalEntry>, DomainError> {
        let mut bytes = Vec::new();
        match File::open(path) {
            Ok(mut f) => {
                f.read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        }
        scan(&bytes).map(|(entries, _)| entries)
    }
}

/// Parse records; returns them plus the byte offset where valid data ends.
/// A torn or CRC-bad *final* record ends the scan (crash mid-append); a CRC-bad record
/// followed by more data, or a CRC-valid record that is not valid JSON, is corruption.
fn scan(bytes: &[u8]) -> Result<(Vec<JournalEntry>, usize), DomainError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        if bytes.len() - off < HEADER {
            tracing::warn!(offset = off, "journal: torn header at tail");
            break;
        }
        let len = u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4 bytes")) as usize;
        let crc = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().expect("4 bytes"));
        let end = off + HEADER + len;
        if end > bytes.len() {
            tracing::warn!(offset = off, "journal: torn record at tail");
            break;
        }
        let body = &bytes[off + HEADER..end];
        let mut h = crc32fast::Hasher::new();
        h.update(body);
        let corrupt = DomainError::Corrupt { offset: off as u64 };
        if h.finalize() != crc {
            if end == bytes.len() {
                break;
            }
            return Err(corrupt);
        }
        out.push(serde_json::from_slice(body).map_err(|_| corrupt)?);
        off = end;
    }
    Ok((out, off))
}

/// Order entries for rollback: newest first (never forward order).
#[must_use]
pub fn rollback_order(mut entries: Vec<JournalEntry>) -> Vec<JournalEntry> {
    entries.reverse();
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ops.wal");
        (d, p)
    }

    #[test]
    fn append_then_replay_roundtrip() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        let a = j
            .append("apply", json!({"rule": "ipplane-acct-1"}))
            .unwrap();
        let b = j.append("verify", json!(1)).unwrap();
        let got = Journal::replay(&p).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].op_id, a);
        assert_eq!(got[0].kind, "apply");
        assert_eq!(got[0].payload, json!({"rule": "ipplane-acct-1"}));
        assert_eq!(got[1].op_id, b);
    }

    #[test]
    fn op_id_is_uuid_v7() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        assert_eq!(j.append("x", json!(null)).unwrap().get_version_num(), 7);
    }

    #[test]
    fn op_ids_are_monotonic() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        let ids: Vec<_> = (0..50).map(|i| j.append("x", json!(i)).unwrap()).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn torn_tail_is_ignored() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        for i in 0..3 {
            j.append("x", json!(i)).unwrap();
        }
        drop(j);
        let len = std::fs::metadata(&p).unwrap().len();
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(len - 3).unwrap();
        let got = Journal::replay(&p).unwrap();
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn crc_mismatch_mid_file_is_corrupt_err() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        j.append("x", json!("aaaa")).unwrap();
        j.append("x", json!("bbbb")).unwrap();
        drop(j);
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[10] ^= 0xFF; // inside first record payload
        std::fs::write(&p, bytes).unwrap();
        assert!(matches!(
            Journal::replay(&p),
            Err(DomainError::Corrupt { offset: 0 })
        ));
    }

    #[test]
    fn rollback_order_is_reverse() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        let ids: Vec<_> = (0..4).map(|i| j.append("x", json!(i)).unwrap()).collect();
        let rb = rollback_order(Journal::replay(&p).unwrap());
        let got: Vec<_> = rb.iter().map(|e| e.op_id).collect();
        assert_eq!(got, ids.into_iter().rev().collect::<Vec<_>>());
    }

    #[test]
    fn reopen_appends_after_existing() {
        let (_d, p) = tmp();
        Journal::open(&p).unwrap().append("a", json!(1)).unwrap();
        Journal::open(&p).unwrap().append("b", json!(2)).unwrap();
        let kinds: Vec<_> = Journal::replay(&p)
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, vec!["a", "b"]);
    }

    #[test]
    fn replay_missing_file_is_empty() {
        let (_d, p) = tmp();
        assert!(Journal::replay(&p).unwrap().is_empty());
    }

    #[test]
    fn append_after_torn_tail_survives_replay() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        for i in 0..3 {
            j.append("x", json!(i)).unwrap();
        }
        drop(j);
        let len = std::fs::metadata(&p).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .unwrap()
            .set_len(len - 3)
            .unwrap();
        Journal::open(&p)
            .unwrap()
            .append("after", json!("a-much-longer-payload-than-before-xxxxxxxx"))
            .unwrap();
        Journal::open(&p)
            .unwrap()
            .append("short", json!(1))
            .unwrap();
        let kinds: Vec<_> = Journal::replay(&p)
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, vec!["x", "x", "after", "short"]);
    }

    #[test]
    fn open_refuses_mid_file_corruption() {
        let (_d, p) = tmp();
        let mut j = Journal::open(&p).unwrap();
        j.append("x", json!("aaaa")).unwrap();
        j.append("x", json!("bbbb")).unwrap();
        drop(j);
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[10] ^= 0xFF;
        std::fs::write(&p, &bytes).unwrap();
        assert!(matches!(
            Journal::open(&p),
            Err(DomainError::Corrupt { offset: 0 })
        ));
        assert_eq!(
            std::fs::read(&p).unwrap(),
            bytes,
            "open must not truncate real data"
        );
    }
}
