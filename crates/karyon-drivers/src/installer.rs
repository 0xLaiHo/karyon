use crate::DriverError;
use crate::session_driver::write_atomic_synced;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledDriver {
    pub name: String,
    pub binary_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Offline-capable driver binary installer verifying SHA-256 digests and swapping executables
/// atomically (`tmp -> chmod 0755 -> rename + dir fsync`) under `drivers_root`.
#[derive(Clone, Debug)]
pub struct DriverInstaller {
    drivers_root: PathBuf,
}

impl DriverInstaller {
    pub fn new(drivers_root: PathBuf) -> Result<Self, DriverError> {
        fs::create_dir_all(&drivers_root)?;
        Ok(Self { drivers_root })
    }

    pub fn drivers_root(&self) -> &Path {
        &self.drivers_root
    }

    pub fn installed_binary_path(&self, driver_name: &str) -> Option<PathBuf> {
        let p = self.drivers_root.join(driver_name);
        p.is_file().then_some(p)
    }

    /// Installs a driver binary from a local offline file (`--from-file`), optionally checking an
    /// expected lowercase SHA-256 hex digest before atomically publishing the executable.
    pub fn install_from_file(
        &self,
        driver_name: &str,
        source_file: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<InstalledDriver, DriverError> {
        if driver_name.is_empty()
            || driver_name.contains('/')
            || driver_name.contains('\\')
            || driver_name.contains("..")
        {
            return Err(DriverError::InvalidManifest(format!(
                "invalid driver name '{driver_name}'"
            )));
        }
        let bytes = fs::read(source_file)?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if let Some(exp) = expected_sha256 {
            let exp_norm = exp.trim().trim_start_matches("sha256:").to_ascii_lowercase();
            if actual_sha != exp_norm {
                return Err(DriverError::ChecksumMismatch {
                    driver: driver_name.to_owned(),
                    expected: exp_norm,
                    actual: actual_sha,
                });
            }
        }

        fs::create_dir_all(&self.drivers_root)?;
        let dest = self.drivers_root.join(driver_name);
        write_atomic_synced(&dest, &bytes)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&dest)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&dest, perms)?;
        }

        Ok(InstalledDriver {
            name: driver_name.to_owned(),
            binary_path: dest,
            sha256: actual_sha,
            size_bytes: bytes.len() as u64,
        })
    }
}
