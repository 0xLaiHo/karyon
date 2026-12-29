use super::{SEGMENT_BYTES, invalid, wal_path};
use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::path::Path;
use std::sync::{Arc, mpsc};
use tempfile::NamedTempFile;
use uuid::Uuid;

const PREFIX: &str = "raft-spare-";
const FILL_CHUNK: usize = 256 * 1024;

pub(super) struct Pending {
    pub(super) id: Uuid,
    pub(super) rx: mpsc::Receiver<io::Result<Spare>>,
}

pub(super) struct Spare {
    pub(super) file: File,
    pub(super) id: Uuid,
}

// The fill cannot begin with a frame magic byte or end with the closing
// brace of a JSON entry. Each segment has a different pattern.
fn pattern(id: Uuid) -> [u8; 16] {
    id.into_bytes().map(|b| b | 0x80)
}

pub(super) fn check(id: Uuid, offset: u64, buf: &[u8]) -> io::Result<()> {
    let mut pat = pattern(id);
    pat.rotate_left(offset as usize % 16);
    let mut blocks = buf.chunks_exact(pat.len());
    if blocks.any(|block| block != pat) || !pat.starts_with(blocks.remainder()) {
        return Err(invalid("unexpected data in reserved WAL space"));
    }
    Ok(())
}

pub(super) fn reap(dir: &Path) -> io::Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        let spare = name.strip_prefix(PREFIX).is_some_and(|tail| {
            tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        // A crash between writing and renaming the manifest can leave a
        // complete but unpublished vote. Only the named manifest is authoritative.
        let meta = name
            .strip_prefix("raft-meta.")
            .and_then(|s| s.strip_suffix(".tmp"))
            .is_some_and(|text| {
                Uuid::parse_str(text)
                    .is_ok_and(|id| id.get_version_num() == 4 && text == id.simple().to_string())
            });
        if (spare || meta) && item.file_type()?.is_file() {
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}

pub(super) fn prepare(dir: &Path, id: Uuid) -> io::Result<NamedTempFile> {
    let mut file = image(dir, id, &[])?;
    file.rewind()?;
    Ok(file)
}

impl Spare {
    pub(super) fn publish(dir: &Path, id: Uuid, image: NamedTempFile) -> io::Result<Self> {
        let path = wal_path(dir, Some(id));
        let file = image.persist_noclobber(path).map_err(|e| e.error)?;
        File::open(dir)?.sync_all()?;
        Ok(Self { file, id })
    }

    pub(super) fn start(dir: &Path, lock: Arc<File>) -> Pending {
        let id = Uuid::new_v4();
        let (tx, rx) = mpsc::channel();
        let dir = dir.to_owned();
        if let Err(error) = std::thread::Builder::new()
            .name("raft-wal-spare".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                {
                    // SAFETY: nice takes only a scalar increment; a denied hint is harmless.
                    unsafe { libc::nice(10) };
                }
                let _lock = lock;
                match prepare(&dir, id) {
                    Ok(image) => {
                        let _ = tx.send(Self::publish(&dir, id, image));
                    }
                    Err(error) => tracing::warn!(%error, "WAL spare unavailable"),
                }
            })
        {
            tracing::warn!(%error, "could not start WAL spare worker");
        }
        Pending { id, rx }
    }
}

// JSON whitespace is part of the frame length and CRC. Corrupting a final
// payload byte into the fill pattern must never look like a short append.
pub(super) const GUARD: [u8; 16] = [b' '; 16];

pub(super) fn trim(buf: &mut Vec<u8>, id: Uuid) -> io::Result<()> {
    if (buf.len() as u64) < SEGMENT_BYTES {
        return Err(invalid("short prefilled WAL"));
    }
    if buf.len() as u64 == SEGMENT_BYTES {
        let pat = pattern(id);
        // The reserve is a whole number of repetitions. Scan in blocks,
        // then find the exact logical end within the last mixed block.
        let mut end = buf.len();
        while end >= pat.len() && buf[end - pat.len()..end] == pat {
            end -= pat.len();
        }
        while end > 0 && buf[end - 1] == pat[(end - 1) % pat.len()] {
            end -= 1;
        }
        buf.truncate(end);
    }
    Ok(())
}

pub(super) fn complete_guard(buf: &mut Vec<u8>, pos: usize) {
    if let Some((header, rest)) = buf[pos..].split_first_chunk::<{ super::WAL_HEADER }>() {
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let missing = len.saturating_sub(rest.len());
        if missing > 0 && missing <= GUARD.len() {
            // decode_frame verifies the reconstructed bytes against the original CRC.
            buf.extend_from_slice(&GUARD[..missing]);
        }
    }
}

pub(super) fn repair(path: &Path, id: Uuid, bytes: &[u8]) -> io::Result<File> {
    let dir = path
        .parent()
        .ok_or_else(|| invalid("missing WAL directory"))?;
    let file = image(dir, id, bytes)?;
    let restored = file.persist(path).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()?;
    Ok(restored)
}

fn image(dir: &Path, id: Uuid, bytes: &[u8]) -> io::Result<NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix(PREFIX)
        .rand_bytes(16)
        .tempfile_in(dir)?;
    file.write_all(bytes)?;
    if (bytes.len() as u64) < SEGMENT_BYTES {
        let mut pat = pattern(id);
        pat.rotate_left(bytes.len() % 16);
        let block = pat.repeat(FILL_CHUNK / pat.len());
        for offset in (bytes.len()..SEGMENT_BYTES as usize).step_by(block.len()) {
            let n = block.len().min(SEGMENT_BYTES as usize - offset);
            file.write_all(&block[..n])?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: the file owns the descriptor and this range was just written.
                let rc = unsafe {
                    libc::sync_file_range(
                        file.as_file().as_raw_fd(),
                        offset as i64,
                        n as i64,
                        libc::SYNC_FILE_RANGE_WRITE,
                    )
                };
                if rc != 0 {
                    let error = io::Error::last_os_error();
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EIO | libc::ENOSPC | libc::EDQUOT)
                    ) {
                        return Err(error);
                    }
                }
            }
        }
    }
    file.as_file().sync_data()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_reserve_verification_checks_every_byte_including_the_last_partial_block() {
        let id = Uuid::new_v4();
        let bytes = pattern(id).repeat(4);
        for offset in 0..16 {
            for len in 0..=33 {
                let mut block = bytes[offset..offset + len].to_vec();
                check(id, offset as u64, &block).unwrap();
                for i in 0..len {
                    block[i] ^= 1;
                    assert!(check(id, offset as u64, &block).is_err());
                    block[i] ^= 1;
                }
            }
        }
    }
}
