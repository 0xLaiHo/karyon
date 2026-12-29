use super::KaryonNode;
use crate::NodeError;
use crate::shim::BROKER_ENV_FILENAME;
use karyon_broker::Vault;
use karyon_drivers::manifest::{
    DEFAULT_BROKER_BASE_URL, DEFAULT_CAPSULE_TOKEN_PATH, valid_broker_env_name, valid_capsule_token,
};
use karyon_drivers::{DriverManager, DriverManifest, TurnOutput};
use karyon_schema::{AgentSpec, CapsuleId, CapsuleSpec, Epoch, Namespace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const VAULT_LEAK_MESSAGE: &str =
    "refusing to expose host vault credential inside capsule environment or filesystem";

#[derive(Default, Serialize, Deserialize)]
pub(super) struct CapsuleBrokerEnvFile {
    pub(super) env: BTreeMap<String, String>,
    token_env_keys: Vec<String>,
}

impl CapsuleBrokerEnvFile {
    fn validate(&self) -> io::Result<()> {
        if !self.env.keys().all(|k| valid_broker_env_name(k))
            || !self.token_env_keys.iter().all(|key| {
                self.env
                    .get(key)
                    .is_some_and(|value| valid_capsule_token(value))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid governed broker environment",
            ));
        }
        Ok(())
    }

    fn read(dir: &Path) -> io::Result<Option<Self>> {
        let bytes = match fs::read(dir.join(BROKER_ENV_FILENAME)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let file: Self = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid broker environment file",
            )
        })?;
        file.validate()?;
        Ok(Some(file))
    }

    fn stage(&self, dir: &Path) -> io::Result<tempfile::NamedTempFile> {
        self.validate()?;
        fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer(tmp.as_file_mut(), self)?;
        tmp.as_file().sync_all()?;
        Ok(tmp)
    }

    pub(super) fn write(&self, dir: &Path) -> io::Result<()> {
        self.stage(dir)?.persist(dir.join(BROKER_ENV_FILENAME))?;
        Ok(())
    }

    pub(super) fn install_token(
        dir: &Path,
        sockets: &Path,
        token: &str,
        refresh: impl FnOnce(&mut Self) -> Result<(), NodeError>,
    ) -> Result<(), NodeError> {
        let token = token.trim();
        if !valid_capsule_token(token) {
            return Err(NodeError::Shim("invalid capsule token".into()));
        }
        let env_update = if let Some(mut file) = Self::read(dir)? {
            let rollback = file.stage(dir)?;
            for key in &file.token_env_keys {
                file.env.insert(key.clone(), token.to_owned());
            }
            refresh(&mut file)?;
            Some((file.stage(dir)?, rollback))
        } else {
            None
        };
        let mut tmp = tempfile::NamedTempFile::new_in(sockets)?;
        tmp.write_all(token.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        tmp.as_file().sync_all()?;
        let token_path = sockets.join("capsule.token");
        if let Some((new_env, rollback)) = env_update {
            new_env
                .persist(dir.join(BROKER_ENV_FILENAME))
                .map_err(io::Error::from)?;
            if let Err(e) = tmp.persist(token_path) {
                rollback
                    .persist(dir.join(BROKER_ENV_FILENAME))
                    .map_err(io::Error::from)?;
                return Err(io::Error::from(e).into());
            }
        } else {
            tmp.persist(token_path).map_err(io::Error::from)?;
        }
        Ok(())
    }
}

pub(super) fn assert_no_vault_secret_leak<'a>(
    vault: &Vault,
    namespace: &Namespace,
    values: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), NodeError> {
    for meta in vault.list_meta(namespace)? {
        // get_secret decrypts into Zeroizing bytes and its returned material zeroizes both
        // strings on drop. Borrow them here without making another plaintext copy.
        if let Some((material, _)) = vault.get_secret(namespace, &meta.credential_id)? {
            for secret in
                std::iter::once(material.secret.as_str()).chain(material.refresh_token.as_deref())
            {
                if !secret.is_empty()
                    && values.clone().any(|value| {
                        if secret.len() < 8 {
                            value == secret
                        } else {
                            value.contains(secret)
                        }
                    })
                {
                    return Err(NodeError::Shim(VAULT_LEAK_MESSAGE.into()));
                }
            }
        }
    }
    Ok(())
}

fn build_capsule_broker_env(
    spec: &CapsuleSpec,
    vault: &Vault,
    token: Option<&str>,
    manifest: Option<&DriverManifest>,
) -> Result<CapsuleBrokerEnvFile, NodeError> {
    let mut file = CapsuleBrokerEnvFile {
        env: BTreeMap::from([
            (
                "KARYON_BROKER_BASE_URL".into(),
                DEFAULT_BROKER_BASE_URL.into(),
            ),
            (
                "OPENAI_BASE_URL".into(),
                format!("{DEFAULT_BROKER_BASE_URL}/v1"),
            ),
            ("ANTHROPIC_BASE_URL".into(), DEFAULT_BROKER_BASE_URL.into()),
            (
                "KARYON_CAPSULE_TOKEN_FILE".into(),
                DEFAULT_CAPSULE_TOKEN_PATH.into(),
            ),
        ]),
        token_env_keys: Vec::new(),
    };
    if let Some(token) = token {
        if !valid_capsule_token(token) {
            return Err(NodeError::Shim(VAULT_LEAK_MESSAGE.into()));
        }
        if let Some(manifest) = manifest {
            file.env
                .extend(manifest.render_broker_env(DEFAULT_BROKER_BASE_URL, token)?);
            file.token_env_keys
                .clone_from(&manifest.broker_env.token_env);
        }
    }
    let values = spec
        .env
        .values()
        .chain(file.env.values())
        .map(String::as_str)
        .chain(token);
    assert_no_vault_secret_leak(vault, &spec.namespace, values)?;
    Ok(file)
}

impl KaryonNode {
    #[cfg(any(unix, test))]
    pub(crate) fn read_governed_broker_env(dir: &Path) -> io::Result<BTreeMap<String, String>> {
        Ok(CapsuleBrokerEnvFile::read(dir)?.unwrap_or_default().env)
    }

    pub(super) fn capsule_shim_dir(&self, id: &CapsuleId) -> PathBuf {
        self.runtime_dir.join("shims").join(&id.0)
    }

    pub(super) fn governed_broker_env(
        &self,
        id: &CapsuleId,
        spec: &CapsuleSpec,
        vault: &Vault,
        sockets_root: &Path,
    ) -> Result<CapsuleBrokerEnvFile, NodeError> {
        let raw = match fs::read_to_string(sockets_root.join(&id.0).join("capsule.token")) {
            Ok(raw) => Some(raw),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        self.broker_env_for_token(spec, vault, raw.as_deref().map(str::trim))
    }

    pub(super) fn broker_env_for_token(
        &self,
        spec: &CapsuleSpec,
        vault: &Vault,
        token: Option<&str>,
    ) -> Result<CapsuleBrokerEnvFile, NodeError> {
        let manager = if token.is_some() {
            let cfg = self
                .detached_shim_cfg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (root, custom) = cfg
                .map(|c| (c.drivers_root, c.custom_manifest_dir))
                .unwrap_or_else(|| (self.runtime_dir.join("drivers"), None));
            Some(DriverManager::new_with_system_dir(root, custom)?)
        } else {
            None
        };
        let manifest = manager
            .as_ref()
            .and_then(|mgr| mgr.resolve_driver(&spec.agent.driver).ok());
        build_capsule_broker_env(spec, vault, token, manifest)
    }

    /// Workload turns require a resident Linux container. Webhook batches are passed as data.
    pub(super) async fn run_workload_driver(
        &self,
        id: &CapsuleId,
        epoch: Epoch,
        prompt: &str,
        batch_data: bool,
    ) -> Result<TurnOutput, NodeError> {
        if self.substrate.capsule_cgroup(id).is_none() {
            return Err(NodeError::Shim(
                "Workload turns require Linux-native Capsule containment".into(),
            ));
        }
        if self.runtime.get().is_some() {
            let caps = self.capsules.read().await;
            let cap = caps
                .get(id)
                .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
            self.refresh_capsule_broker_env(id, &cap.spec)?;
        }
        self.execute_turn(id, prompt, None, Some((epoch, batch_data)), None)
            .await
    }
}

pub(super) fn exec_args(agent: &AgentSpec, prompt: &str, batch_data: bool) -> Option<Vec<String>> {
    if agent.driver != "exec" {
        return None;
    }
    let mut args = agent.args.clone();
    if args.is_empty() {
        args.push("-c".into());
        if batch_data {
            args.extend(["printf '%s\\n' \"$1\"".into(), "karyon-service".into()]);
        }
    }
    args.push(prompt.into());
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_drivers_receive_only_their_mapped_token_variables() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(&dir.path().join("vault.db"), [17; 32]).unwrap();
        let manager = DriverManager::new(dir.path().join("drivers"), None).unwrap();
        let token = "kry_cap_test";
        for (driver, keys) in [
            ("claude-code", &["ANTHROPIC_API_KEY"][..]),
            ("codex", &["OPENAI_API_KEY"][..]),
            ("opencode", &["OPENAI_API_KEY", "ANTHROPIC_API_KEY"][..]),
            ("exec", &[][..]),
        ] {
            let mut spec = CapsuleSpec::minimal_for_test("test");
            spec.agent.driver = driver.into();
            let manifest = manager.resolve_driver(&spec.agent.driver).unwrap();
            let file =
                build_capsule_broker_env(&spec, &vault, Some(token), Some(manifest)).unwrap();
            let mut expected = BTreeMap::from([
                ("KARYON_BROKER_BASE_URL".into(), "http://198.18.0.1".into()),
                ("OPENAI_BASE_URL".into(), "http://198.18.0.1/v1".into()),
                ("ANTHROPIC_BASE_URL".into(), "http://198.18.0.1".into()),
                (
                    "KARYON_CAPSULE_TOKEN_FILE".into(),
                    "/run/karyon/capsule.token".into(),
                ),
            ]);
            for &key in keys {
                expected.insert(key.to_owned(), token.to_owned());
            }
            assert_eq!(file.env, expected, "{driver}");
            assert_eq!(file.token_env_keys, keys, "{driver}");
        }
    }

    #[test]
    fn checks_api_keys_and_refresh_tokens_in_each_guest_source() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(&dir.path().join("vault.db"), [23; 32]).unwrap();
        let mut spec = CapsuleSpec::minimal_for_test("test");
        vault
            .put_secret(
                &spec.namespace,
                "long",
                "provider",
                "host-secret",
                Some("refresh-secret"),
                None,
            )
            .unwrap();
        vault
            .put_secret(&spec.namespace, "short", "provider", "abcd", None, None)
            .unwrap();
        for value in ["bearer host-secret", "prefix-refresh-secret-suffix", "abcd"] {
            spec.env.insert("USER_VALUE".into(), value.into());
            let Err(NodeError::Shim(message)) =
                build_capsule_broker_env(&spec, &vault, Some("kry_cap_test"), None)
            else {
                panic!("credential must be rejected");
            };
            assert_eq!(
                message,
                "refusing to expose host vault credential inside capsule environment or filesystem"
            );
        }
        spec.env.insert("USER_VALUE".into(), "embedded-abcd".into());
        assert!(build_capsule_broker_env(&spec, &vault, Some("kry_cap_test"), None).is_ok());
        assert!(
            build_capsule_broker_env(&spec, &vault, Some("kry_cap_host-secret"), None).is_err()
        );
        let manifest = DriverManifest::from_toml_str(
            "name='custom'\nbinary='custom'\n[broker_env.base_url_env]\nCUSTOM='refresh-secret'",
        )
        .unwrap();
        assert!(
            build_capsule_broker_env(&spec, &vault, Some("kry_cap_test"), Some(&manifest)).is_err()
        );
    }

    #[test]
    fn first_token_after_bind_populates_the_mapping_and_rejects_vault_material_on_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let sockets = tempfile::tempdir().unwrap();
        let vault = Vault::open(&dir.path().join("vault.db"), [19; 32]).unwrap();
        let manager = DriverManager::new(dir.path().join("drivers"), None).unwrap();
        let spec = CapsuleSpec::minimal_for_test("test");
        let manifest = manager.resolve_driver("codex").unwrap();
        build_capsule_broker_env(&spec, &vault, None, None)
            .unwrap()
            .write(dir.path())
            .unwrap();
        let install = |token: &str| {
            CapsuleBrokerEnvFile::install_token(dir.path(), sockets.path(), token, |file| {
                *file = build_capsule_broker_env(&spec, &vault, Some(token), Some(manifest))?;
                Ok(())
            })
        };
        install("kry_cap_first").unwrap();
        vault
            .put_secret(
                &spec.namespace,
                "key",
                "provider",
                "host-only-material",
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            install("kry_cap_host-only-material"),
            Err(NodeError::Shim(_))
        ));
        assert_eq!(
            KaryonNode::read_governed_broker_env(dir.path()).unwrap()["OPENAI_API_KEY"],
            "kry_cap_first"
        );
        assert_eq!(
            fs::read_to_string(sockets.path().join("capsule.token")).unwrap(),
            "kry_cap_first"
        );
    }

    #[test]
    fn rotation_replaces_only_token_values_and_rejects_invalid_input() {
        let shim = tempfile::tempdir().unwrap();
        let sockets = tempfile::tempdir().unwrap();
        let file = CapsuleBrokerEnvFile {
            env: BTreeMap::from([
                ("OPENAI_API_KEY".into(), "kry_cap_old".into()),
                ("ANTHROPIC_API_KEY".into(), "kry_cap_old".into()),
                ("OPENAI_BASE_URL".into(), DEFAULT_BROKER_BASE_URL.into()),
            ]),
            token_env_keys: vec!["OPENAI_API_KEY".into(), "ANTHROPIC_API_KEY".into()],
        };
        file.write(shim.path()).unwrap();
        CapsuleBrokerEnvFile::install_token(shim.path(), sockets.path(), "kry_cap_new", |_| Ok(()))
            .unwrap();
        assert!(
            CapsuleBrokerEnvFile::install_token(
                shim.path(),
                sockets.path(),
                "sk-real-key",
                |_| Ok(())
            )
            .is_err()
        );
        let read = KaryonNode::read_governed_broker_env(shim.path()).unwrap();
        assert_eq!(read["OPENAI_API_KEY"], "kry_cap_new");
        assert_eq!(read["ANTHROPIC_API_KEY"], "kry_cap_new");
        assert_eq!(read["OPENAI_BASE_URL"], DEFAULT_BROKER_BASE_URL);
        let token_file = sockets.path().join("capsule.token");
        assert_eq!(fs::read_to_string(&token_file).unwrap(), "kry_cap_new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(token_file).unwrap().permissions().mode() & 0o777,
                0o644
            );
            assert_eq!(
                fs::metadata(shim.path().join(BROKER_ENV_FILENAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        // Force the final rename to fail and verify the old environment is restored.
        fs::remove_file(sockets.path().join("capsule.token")).unwrap();
        fs::create_dir(sockets.path().join("capsule.token")).unwrap();
        assert!(
            CapsuleBrokerEnvFile::install_token(
                shim.path(),
                sockets.path(),
                "kry_cap_retry",
                |_| Ok(())
            )
            .is_err()
        );
        assert_eq!(
            KaryonNode::read_governed_broker_env(shim.path()).unwrap(),
            read
        );
    }
}
