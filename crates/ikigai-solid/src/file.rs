//! A pod's stored files: the bytes of every document that is not RDF (build item B2, part 2).
//!
//! **One content store per pod, inside the pod's own directory.** A pod's directory holds two
//! things: `store/`, the pod's ikigai-store store, and `content/`, its files' bytes. Copying,
//! moving or deleting one person's data stays a file operation on one directory.
//!
//! **Named by their digest.** Each file's bytes are kept in `content/{hex}`, where `{hex}` is
//! the 64 lower-case hex digits of their BLAKE3 digest (core's [`ContentId`]). The name never
//! depends on the document's path, so no path can make it collide with another, leave the
//! directory or fold into another name on a file system that ignores letter case. Two
//! documents with the same bytes share one file. A body is first written to
//! `content/incoming/`, under a name of tempfile's choosing, and moved into place only once it
//! is whole and on disk.
//!
//! **The record is the commit.** Which bytes a document holds, and their type and length, are
//! kept in the pod store's default graph, written in the same store update as the rest of the
//! document. A crash before that update leaves the old document; after it, the new one. Bytes no
//! record names (a crash between moving them in and the update, or after the update and before
//! the old bytes were removed) are removed when the pod's store is next opened
//! (`sweep`).

use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ikigai_core::{ByteStream, Bytes, ContentHasher, ContentId, Error, Replay, Result};

/// The most bytes one stored file may hold: 256 MiB, the note's per-document bound for bytes
/// (section 5, "Quotas"). Checked while the body is read: a longer body is refused, and
/// nothing of it is kept.
pub const MAX_FILE_BYTES: u64 = 256 << 20;

/// The most bytes read from a stored file at once when it is served.
pub const CHUNK_BYTES: usize = 64 << 10;

/// The headers every stored file is served with, whatever type its writer claimed (the note's
/// decision 23, "Uploaded files cannot act as their reader"): a page in a pod runs with no
/// origin and no script, and no browser reads the bytes as a type they were not served as.
///
/// The door (build item B7) writes them; this is the one place it takes them from, through
/// [`crate::document::answer_headers`].
pub const STORED_FILE_HEADERS: [(&str, &str); 2] = [
    ("Content-Security-Policy", "sandbox"),
    ("X-Content-Type-Options", "nosniff"),
];

/// What a caller is told when a file's bytes cannot be kept or found. The detail, with the
/// server's path, goes to the host's log.
pub const CONTENT_FAILED: &str =
    "the pod's files could not be read or written; try again later, and tell the operator if it \
     lasts";

/// The directory of a pod's store, inside the pod's directory.
pub(crate) fn store_directory(pod: &Path) -> PathBuf {
    pod.join("store")
}

/// The directory of a pod's files' bytes, inside the pod's directory.
pub(crate) fn content_directory(pod: &Path) -> PathBuf {
    pod.join("content")
}

fn incoming_directory(content: &Path) -> PathBuf {
    content.join("incoming")
}

/// The hex digits that name `id`'s bytes.
pub(crate) fn hex(id: &ContentId) -> String {
    id.to_string().trim_start_matches("b3:").to_string()
}

/// Whether `name` is one [`hex`] gives: 64 lower-case hex digits.
pub(crate) fn is_hex_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The fixed sentence for an input or output failure, with the detail logged.
pub(crate) fn failed(what: &str, error: impl std::fmt::Display) -> Error {
    tracing::error!(%error, "a pod's files: {what}");
    Error::Unavailable(CONTENT_FAILED.to_string())
}

/// Make the content directories of a pod whose directory is `pod`.
pub(crate) fn prepare(pod: &Path) -> std::io::Result<PathBuf> {
    let content = content_directory(pod);
    std::fs::create_dir_all(incoming_directory(&content))?;
    Ok(content)
}

/// A body being received: its bytes go to a file in `incoming/` as they arrive, counted and
/// hashed. Dropped before [`Staged::keep`], the file is removed.
pub(crate) struct Staged {
    file: tempfile::NamedTempFile,
    hasher: ContentHasher,
    len: u64,
}

impl Staged {
    pub(crate) fn new(content: &Path) -> Result<Self> {
        let file = tempfile::NamedTempFile::new_in(incoming_directory(content))
            .map_err(|e| failed("a body could not be staged", e))?;
        Ok(Self {
            file,
            hasher: ContentHasher::new(),
            len: 0,
        })
    }

    /// Add the next chunk. Refused, before it is written, once the body would pass
    /// [`MAX_FILE_BYTES`].
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Result<()> {
        use std::io::Write;
        let len = self.len.saturating_add(chunk.len() as u64);
        if len > MAX_FILE_BYTES {
            return Err(too_large(len));
        }
        self.file
            .write_all(chunk)
            .map_err(|e| failed("a body could not be staged", e))?;
        self.hasher.update(chunk);
        self.len = len;
        Ok(())
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// Put the whole body on disk and move it to `content/{hex}`. Returns its digest. When a
    /// file of that name is there already, it holds these very bytes, and it is kept.
    ///
    /// Called with the pod's content lock held, so no sweep or removal runs between the move
    /// and the store update that names it.
    pub(crate) fn keep(self, content: &Path) -> Result<ContentId> {
        self.file
            .as_file()
            .sync_all()
            .map_err(|e| failed("a body could not be put on disk", e))?;
        let id = self.hasher.finish();
        let target = content.join(hex(&id));
        if target.is_file() {
            return Ok(id);
        }
        self.file
            .persist(&target)
            .map_err(|e| failed("a body could not be moved into place", e.error))?;
        sync_directory(content);
        Ok(id)
    }
}

/// The refusal of a body past [`MAX_FILE_BYTES`].
pub(crate) fn too_large(seen: u64) -> Error {
    Error::OverBudget {
        detail: format!(
            "a file may hold at most {MAX_FILE_BYTES} bytes, and this body has at least {seen}; \
             nothing was written"
        ),
    }
}

/// Make a move into `content` durable. Best effort: a file system that cannot sync a
/// directory (Windows) keeps the move as its journal does.
fn sync_directory(content: &Path) {
    #[cfg(unix)]
    if let Err(error) = File::open(content).and_then(|d| d.sync_all()) {
        tracing::warn!(%error, "a pod's content directory could not be synced");
    }
    #[cfg(not(unix))]
    let _ = content;
}

/// Remove `hex`'s bytes. Called with the pod's content lock held, once no record names them.
pub(crate) fn remove(content: &Path, hex: &str) {
    if !is_hex_name(hex) {
        return;
    }
    match std::fs::remove_file(content.join(hex)) {
        Ok(()) => sync_directory(content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::error!(%error, "a pod's unused file could not be removed"),
    }
}

/// When a pod's store opens: remove every staged body, and every file of bytes that no record
/// in `named` names. Other names are left alone and logged: this server did not write them.
pub(crate) fn sweep(content: &Path, named: &HashSet<String>) -> std::io::Result<()> {
    let incoming = incoming_directory(content);
    for entry in std::fs::read_dir(&incoming)? {
        let path = entry?.path();
        if path.is_file() {
            std::fs::remove_file(&path)?;
        }
    }
    for entry in std::fs::read_dir(content)? {
        let entry = entry?;
        let name = entry.file_name();
        match name.to_str() {
            Some(name) if is_hex_name(name) => {
                if !named.contains(name) {
                    std::fs::remove_file(entry.path())?;
                }
            }
            Some("incoming") => {}
            _ => tracing::warn!(
                name = %name.to_string_lossy(),
                "a pod's content directory holds a name this server does not write"
            ),
        }
    }
    sync_directory(content);
    Ok(())
}

/// A stored file opened for reading: served chunk by chunk, never held whole. The file is
/// opened once, under the pod's content lock, so a later removal of its name does not cut a
/// reader short.
pub(crate) struct Opened {
    file: Arc<File>,
    len: u64,
    id: ContentId,
}

impl Opened {
    pub(crate) fn open(content: &Path, id: ContentId, len: u64) -> Result<Self> {
        let file = File::open(content.join(hex(&id)))
            .map_err(|e| failed("a file could not be read", e))?;
        Ok(Self {
            file: Arc::new(file),
            len,
            id,
        })
    }

    fn from(&self, offset: u64) -> ByteStream {
        let state = (Arc::clone(&self.file), offset.min(self.len), self.len);
        Box::pin(futures_util::stream::unfold(
            state,
            |(file, offset, len)| async move {
                if offset >= len {
                    return None;
                }
                let want = usize::try_from(len - offset)
                    .unwrap_or(usize::MAX)
                    .min(CHUNK_BYTES);
                let mut buffer = vec![0u8; want];
                match read_at(&file, &mut buffer, offset) {
                    Ok(0) => Some((
                        Err(failed(
                            "a file was shorter than its record",
                            format!("{offset} of {len} bytes"),
                        )),
                        (file, len, len),
                    )),
                    Ok(read) => {
                        buffer.truncate(read);
                        let next = offset + read as u64;
                        Some((Ok(Bytes::from(buffer)), (file, next, len)))
                    }
                    Err(error) => Some((
                        Err(failed("a file could not be read", error)),
                        (file, len, len),
                    )),
                }
            },
        ))
    }
}

impl Replay for Opened {
    fn open(&self) -> ByteStream {
        self.from(0)
    }

    fn open_at(&self, offset: u64) -> Option<ByteStream> {
        Some(self.from(offset))
    }

    fn len_hint(&self) -> Option<u64> {
        Some(self.len)
    }

    fn resident_bytes(&self) -> Option<u64> {
        // The bytes stay on disk; a reader holds one chunk at a time.
        Some(0)
    }

    fn validator(&self) -> Option<ContentId> {
        Some(self.id)
    }
}

#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_its_digest_and_nothing_else() {
        let id = ContentId::of(b"hello");
        let name = hex(&id);
        assert!(is_hex_name(&name), "{name}");
        for other in ["../x", "ABCDEF", "", &"g".repeat(64), &"A".repeat(64)] {
            assert!(!is_hex_name(other), "{other}");
        }
    }

    #[test]
    fn a_staged_body_past_the_bound_is_refused_before_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let content = prepare(dir.path()).unwrap();
        let mut staged = Staged::new(&content).unwrap();
        staged.len = MAX_FILE_BYTES - 1;
        staged.push(b"x").unwrap();
        let refused = staged.push(b"y").unwrap_err();
        assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
        // Only the one byte reached the disk.
        assert_eq!(staged.file.as_file().metadata().unwrap().len(), 1);
        drop(staged);
        assert_eq!(
            std::fs::read_dir(incoming_directory(&content))
                .unwrap()
                .count(),
            0
        );
    }
}
