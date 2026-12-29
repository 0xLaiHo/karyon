//! Local, single-hop deltas over the exact compressed bytes sent to OpenRaft.
//! No reconstruction depends on a particular SQLite or zstd version.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};

// Small snapshots already fit in one writeback range. Rebase if the patch
// including its copy instructions would save less than a quarter of the I/O.
pub(super) const MIN_IMAGE: usize = 256 * 1024;

#[derive(Serialize, Deserialize)]
pub(super) struct Delta {
    pub(super) base_sha256: [u8; 32],
    pub(super) patch_sha256: [u8; 32],
    copies: Vec<CopyRun>,
}

// The gaps between copies are literal bytes in the patch, in output order.
#[derive(Serialize, Deserialize)]
struct CopyRun {
    at: usize,
    from: usize,
    len: usize,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

// A change near the start of the compressed stream shifts later offsets.
// Boundaries found from the data resynchronize after insertions and removals.
// The rolling hash is only a boundary hint. HashMap checks full byte equality.
fn chunks(mut data: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        const MIN: usize = 4096;
        const MAX: usize = 32 * 1024;
        let window = &data[..data.len().min(MAX)];
        let mut rolling = 0_u64;
        let mut len = window.len();
        for (i, &byte) in window.iter().enumerate().skip(MIN) {
            rolling = (rolling << 1)
                .wrapping_add((u64::from(byte) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            if rolling >> 51 == 0 {
                len = i + 1;
                break;
            }
        }
        let (block, rest) = data.split_at(len);
        let start = offset;
        offset += block.len();
        data = rest;
        Some((start, block))
    })
}

fn read_base(mut file: File, expected: [u8; 32]) -> io::Result<Vec<u8>> {
    let mut base = Vec::new();
    file.read_to_end(&mut base)?;
    if <[u8; 32]>::from(Sha256::digest(&base)) != expected {
        return Err(invalid("snapshot delta base checksum mismatch"));
    }
    Ok(base)
}

impl Delta {
    pub(super) fn build(
        file: File,
        base_sha256: [u8; 32],
        image: &[u8],
    ) -> io::Result<Option<(Self, Vec<u8>)>> {
        // Rebase after a large prune too. A tiny result must not keep a
        // disproportionately large historical generation on disk.
        let size = file.metadata()?.len();
        if size < MIN_IMAGE as u64
            || size > (image.len() as u64).saturating_mul(2)
            || image.len() as u64 > size.saturating_mul(2)
        {
            return Ok(None);
        }
        let base = read_base(file, base_sha256)?;
        let offsets: HashMap<_, _> = chunks(&base).map(|(i, block)| (block, i)).collect();
        let limit = image.len() - image.len() / 4;
        let mut copies: Vec<CopyRun> = Vec::new();
        let mut patch = Vec::new();
        for (at, block) in chunks(image) {
            if let Some(&from) = offsets.get(block) {
                if let Some(last) = copies.last_mut()
                    && last.from + last.len == from
                    && last.at + last.len == at
                {
                    last.len += block.len();
                } else {
                    copies.push(CopyRun {
                        at,
                        from,
                        len: block.len(),
                    });
                }
            } else {
                patch.extend_from_slice(block);
                if patch.len() >= limit {
                    return Ok(None);
                }
            }
        }
        let delta = Self {
            base_sha256,
            patch_sha256: Sha256::digest(&patch).into(),
            copies,
        };
        if patch.len() + serde_json::to_vec(&delta)?.len() >= limit {
            return Ok(None);
        }
        Ok(Some((delta, patch)))
    }

    pub(super) fn restore(self, file: File, patch: &[u8]) -> io::Result<Vec<u8>> {
        if <[u8; 32]>::from(Sha256::digest(patch)) != self.patch_sha256 {
            return Err(invalid("snapshot delta checksum mismatch"));
        }
        let base = read_base(file, self.base_sha256)?;
        let len = self
            .copies
            .iter()
            .try_fold(patch.len(), |n, run| n.checked_add(run.len))
            .filter(|&n| n <= base.len().saturating_mul(2))
            .ok_or_else(|| invalid("invalid snapshot delta length"))?;
        let mut image = Vec::new();
        image.try_reserve_exact(len).map_err(io::Error::other)?;
        let mut literals = patch;
        for run in self.copies {
            let gap = run
                .at
                .checked_sub(image.len())
                .filter(|&n| n <= literals.len())
                .ok_or_else(|| invalid("invalid snapshot delta literal range"))?;
            let source = base
                .get(run.from..)
                .and_then(|rest| rest.get(..run.len))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("invalid snapshot delta copy range"))?;
            image.extend_from_slice(&literals[..gap]);
            literals = &literals[gap..];
            image.extend_from_slice(source);
        }
        image.extend_from_slice(literals);
        Ok(image)
    }
}
