use crate::{SubstrateError, fake::safe_join_under};
use rustix::fs::{Mode, OFlags, fchmod, mkdirat, open, openat};
use std::{fs::File, io::{Read, Write}, path::Path};

// The Capsule may rename or replace entries while Control is importing job
// inputs. Pin every ancestor by descriptor and never follow candidate links.
pub(super) fn directory_at(root: &Path, path: &Path, create: bool) -> Result<File, SubstrateError> {
    let full = safe_join_under(root, path)?;
    let relative = full.strip_prefix(root).map_err(|_| SubstrateError::InvalidPath(path.display().to_string()))?;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parent = open(root, directory, Mode::empty()).map_err(std::io::Error::from)?;
    for part in relative.iter() {
        parent = match openat(&parent, part, directory, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) if create => {
                let mode = Mode::from_raw_mode(0o755);
                let created = match mkdirat(&parent, part, mode) {
                    Ok(()) => true,
                    Err(rustix::io::Errno::EXIST) => false,
                    Err(err) => return Err(std::io::Error::from(err).into()),
                };
                let child = openat(&parent, part, directory, Mode::empty()).map_err(std::io::Error::from)?;
                if created {
                    // This is a guest directory, independent of the host service's umask.
                    fchmod(&child, mode).map_err(std::io::Error::from)?;
                }
                rustix::fs::fsync(&parent).map_err(std::io::Error::from)?;
                Ok(child)
            }
            opened => opened,
        }.map_err(std::io::Error::from)?;
    }
    Ok(File::from(parent))
}

pub(super) fn open_file(root: &Path, path: &Path, write: bool) -> Result<(File, File), SubstrateError> {
    let full = safe_join_under(root, path)?;
    let rel = full.strip_prefix(root).map_err(|_| SubstrateError::InvalidPath(path.display().to_string()))?;
    let name = rel.file_name().ok_or_else(|| SubstrateError::InvalidPath(path.display().to_string()))?;
    let parent = directory_at(root,rel.parent().unwrap_or_else(|| Path::new("")),write)?;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = if write {
        let mode = Mode::from_raw_mode(0o644);
        let flags = flags | OFlags::WRONLY;
        match openat(&parent, name, flags | OFlags::CREATE | OFlags::EXCL, mode) {
            Ok(fd) => {
                fchmod(&fd, mode).map_err(std::io::Error::from)?;
                Ok(fd)
            }
            Err(rustix::io::Errno::EXIST) => openat(&parent, name, flags, Mode::empty()),
            Err(err) => Err(err),
        }
    } else {
        openat(&parent, name, flags | OFlags::RDONLY, Mode::empty())
    }
    .map_err(std::io::Error::from)?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(SubstrateError::InvalidPath(path.display().to_string()));
    }
    Ok((parent,file))
}

pub(super) fn read(root: &Path, path: &Path) -> Result<Vec<u8>, SubstrateError> {
    let (_, mut file) = open_file(root,path,false)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(contents)
}

pub(super) fn write(root: &Path, path: &Path, contents: &[u8]) -> Result<(), SubstrateError> {
    let (parent,mut file) = open_file(root,path,true)?;
    file.set_len(0)?;
    file.write_all(contents)?;
    file.sync_all()?;
    parent.sync_all()?;
    Ok(())
}
