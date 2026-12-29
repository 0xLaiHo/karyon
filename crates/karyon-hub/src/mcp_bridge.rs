use crate::grants::GrantManager;
use karyon_schema::{
    ApprovalStatus, CapabilityPolicy, CapsuleId, Epoch, GrantScope, Namespace,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Pluggable host-side callback for `<1ms` read-only SquashFS / capability layer hot-mounting
/// (ADR-0003). Mounting a read-only layer never by itself authorizes host-side restricted writes.
pub trait CapabilityLayerMounter: Send + Sync {
    fn mount_readonly_layer(
        &self,
        capsule_id: &CapsuleId,
        capability_id: &str,
    ) -> Result<String, String>;

    fn register_capsule_tools_stage(&self, _capsule_id: &CapsuleId, _tools_stage_dir: PathBuf) {}

    fn unregister_capsule_tools_stage(&self, _capsule_id: &CapsuleId) {}
}

pub fn validate_capability_layer_id(id: &str) -> Result<(), String> {
    if !(1..=128).contains(&id.len())
        || id.starts_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err("invalid capability layer ID: expected 1..=128 ASCII letters, digits, '.', '_' or '-', without a leading '.' or '..'".into());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub struct LinuxToolsLayerMounter;

#[cfg(not(target_os = "linux"))]
impl LinuxToolsLayerMounter {
    pub fn new(_layers_root: PathBuf) -> Self {
        Self
    }

    pub fn unmount_capsule_layers(&self, _capsule_id: &CapsuleId) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
impl CapabilityLayerMounter for LinuxToolsLayerMounter {
    fn mount_readonly_layer(&self, _: &CapsuleId, capability_id: &str) -> Result<String, String> {
        validate_capability_layer_id(capability_id)?;
        Err("atomic read-only layer hot-mounting requires Linux".into())
    }
}

#[cfg(target_os = "linux")]
pub use linux::LinuxToolsLayerMounter;

#[cfg(target_os = "linux")]
mod linux {
    use super::{CapabilityLayerMounter, CapsuleId, validate_capability_layer_id};
    use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, mkdirat, open, openat, unlinkat};
    use rustix::io::Errno;
    use rustix::mount::{
        MoveMountFlags, OpenTreeFlags, UnmountFlags, move_mount, open_tree, unmount,
    };
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    struct CapsuleToolsStage {
        stage_dir: PathBuf,
        mounted: HashSet<String>,
    }

    // Invalidate even handles acquired just before unregister, and wait for active mounts
    // before the substrate tears down the stage.
    type StageSlot = Arc<Mutex<Option<CapsuleToolsStage>>>;

    pub struct LinuxToolsLayerMounter {
        layers_root: PathBuf,
        stages: Mutex<HashMap<CapsuleId, StageSlot>>,
    }

    impl LinuxToolsLayerMounter {
        pub fn new(layers_root: PathBuf) -> Self {
            Self {
                layers_root,
                stages: Mutex::default(),
            }
        }

        fn stage_slot(&self, id: &CapsuleId) -> Option<StageSlot> {
            self.stages
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(id)
                .cloned()
        }

        pub fn unmount_capsule_layers(&self, id: &CapsuleId) -> Result<(), String> {
            let Some(slot) = self.stage_slot(id) else {
                return Ok(());
            };
            let mut state = slot.lock().unwrap_or_else(|e| e.into_inner());
            let Some(stage) = state.as_mut() else {
                return Ok(());
            };
            let mut failures = Vec::new();
            stage.mounted.retain(|cap| {
                let dst = stage.stage_dir.join(cap);
                let result = match unmount(&dst, UnmountFlags::DETACH) {
                    Ok(()) | Err(Errno::INVAL | Errno::NOENT) => fs::remove_dir(&dst),
                    Err(e) => Err(io::Error::from(e)),
                };
                if let Err(e) = result
                    && e.kind() != io::ErrorKind::NotFound
                {
                    failures.push(format!("unmount {}: {e}", dst.display()));
                    return true;
                }
                false
            });
            if failures.is_empty() {
                Ok(())
            } else {
                Err(failures.join(", "))
            }
        }
    }

    impl CapabilityLayerMounter for LinuxToolsLayerMounter {
        fn register_capsule_tools_stage(&self, id: &CapsuleId, stage_dir: PathBuf) {
            let mut stages = self.stages.lock().unwrap_or_else(|e| e.into_inner());
            let stage = CapsuleToolsStage {
                stage_dir,
                mounted: HashSet::new(),
            };
            if let Some(old) = stages.insert(id.clone(), Arc::new(Mutex::new(Some(stage)))) {
                old.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
        }

        fn unregister_capsule_tools_stage(&self, id: &CapsuleId) {
            let mut stages = self.stages.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = stages.remove(id) {
                slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
        }

        fn mount_readonly_layer(&self, id: &CapsuleId, cap: &str) -> Result<String, String> {
            validate_capability_layer_id(cap)?;
            let missing = || {
                format!(
                    "capsule '{}' has no active Linux tools stage directory",
                    id.0
                )
            };
            let slot = self.stage_slot(id).ok_or_else(missing)?;
            let mut state = slot
                .lock()
                .map_err(|_| "capsule tools stage lock poisoned")?;
            let stage = state.as_mut().ok_or_else(missing)?;
            let guest_path = format!("/run/karyon/tools/{cap}");
            if stage.mounted.contains(cap)
                && fs::symlink_metadata(stage.stage_dir.join(cap)).is_ok_and(|m| m.is_dir())
            {
                return Ok(guest_path);
            }
            mount_layer(&self.layers_root, &stage.stage_dir, cap).map_err(|e| {
                format!(
                    "mount capability '{cap}' in {}: {e}",
                    stage.stage_dir.display()
                )
            })?;
            stage.mounted.insert(cap.to_owned());
            Ok(guest_path)
        }
    }

    fn mount_layer(layers_root: &Path, stage: &Path, cap: &str) -> io::Result<()> {
        let root = layers_root.canonicalize()?;
        let source = root.join(cap);
        if !fs::symlink_metadata(&source)?.is_dir()
            || source.canonicalize()?.parent() != Some(&root)
        {
            return Err(io::Error::other(format!(
                "invalid layer directory {}",
                source.display()
            )));
        }
        if !fs::symlink_metadata(stage)?.is_dir() {
            return Err(io::Error::other(format!(
                "invalid stage directory {}",
                stage.display()
            )));
        }
        // Pin both directories. A replacement symlink cannot redirect chmod or attachment.
        let dir_flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
        let root_fd = open(&root, dir_flags, Mode::empty())?;
        let src = openat(root_fd, cap, dir_flags, Mode::empty())?;
        let stage_fd = open(stage, dir_flags, Mode::empty())?;
        let mode = Mode::from_raw_mode(0o755);
        let created = match mkdirat(&stage_fd, cap, mode) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(e) => return Err(e.into()),
        };
        let result = (|| {
            let dst = openat(&stage_fd, cap, dir_flags, Mode::empty())?;
            if !created {
                let id = mount_id(&dst)?;
                if id != mount_id(&stage_fd)? {
                    // The resident's shared stage outlives the Hub's cache. Do not
                    // chmod or stack a second mount on an existing tools tree.
                    return validate_existing_layer(&src, &dst, &id);
                }
            }
            fchmod(&dst, mode)?;
            attach_readonly_tree(&src, &dst)
        })();
        if created && result.is_err() {
            let _ = unlinkat(&stage_fd, cap, AtFlags::REMOVEDIR);
        }
        result
    }

    fn mount_id(fd: &OwnedFd) -> io::Result<String> {
        fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", fd.as_raw_fd()))?
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .map(|id| id.trim().to_owned())
            .ok_or_else(|| io::Error::other("missing layer mount id"))
    }

    fn validate_existing_layer(src: &OwnedFd, dst: &OwnedFd, id: &str) -> io::Result<()> {
        let source = fstat(src)?;
        let target = fstat(dst)?;
        if (source.st_dev, source.st_ino) != (target.st_dev, target.st_ino) {
            return Err(io::Error::other("existing layer source changed"));
        }

        // Check all submounts too. A read-only parent does not imply read-only
        // descendants. Use mount IDs so escaped pathnames and prefixes cannot alias.
        // The mounting thread may be in a different mount namespace than
        // the process leader (including during isolated containment tests).
        let info = fs::read_to_string("/proc/thread-self/mountinfo")?;
        let mut children: HashMap<_, Vec<_>> = HashMap::new();
        let mut protected = HashSet::new();
        for line in info.lines() {
            let mut fields = line.split_ascii_whitespace();
            let (Some(mount), Some(parent), Some(flags)) =
                (fields.next(), fields.next(), fields.nth(3))
            else {
                return Err(io::Error::other("invalid mountinfo record"));
            };
            children.entry(parent).or_default().push(mount);
            if ["ro", "nosuid", "nodev"]
                .iter()
                .all(|required| flags.split(',').any(|flag| flag == *required))
            {
                protected.insert(mount);
            }
        }
        let mut pending = vec![id];
        while let Some(mount) = pending.pop() {
            if !protected.remove(mount) {
                return Err(io::Error::other("existing layer lacks mount protections"));
            }
            if let Some(descendants) = children.remove(mount) {
                pending.extend(descendants);
            }
        }
        Ok(())
    }

    fn attach_readonly_tree(src: &OwnedFd, dst: &OwnedFd) -> io::Result<()> {
        #[repr(C)]
        struct KernelMountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }

        let tree = open_tree(
            src,
            "",
            OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC
                | OpenTreeFlags::AT_RECURSIVE
                | OpenTreeFlags::AT_EMPTY_PATH,
        )?;
        let attr = KernelMountAttr {
            attr_set: libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        // SAFETY: tree owns a detached mount and the repr(C) mount_attr and C string live
        // through this call. Set the attributes recursively before publishing to slave mounts.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
                &attr,
                size_of::<KernelMountAttr>(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        move_mount(
            &tree,
            "",
            dst,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )?;
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryLayerMounter {
    mounted: RwLock<HashSet<(CapsuleId, String)>>,
}

impl InMemoryLayerMounter {
    pub fn is_mounted(&self, capsule_id: &CapsuleId, capability_id: &str) -> bool {
        self.mounted
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(capsule_id.clone(), capability_id.to_owned()))
    }
}

impl CapabilityLayerMounter for InMemoryLayerMounter {
    fn mount_readonly_layer(
        &self,
        capsule_id: &CapsuleId,
        capability_id: &str,
    ) -> Result<String, String> {
        self.mounted
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((capsule_id.clone(), capability_id.to_owned()));
        Ok(format!("/opt/karyon/caps/{capability_id}"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateCapabilityRequest {
    pub capability_id: String,
    #[serde(default)]
    pub scope: Option<GrantScope>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActivateCapabilityResponse {
    pub capability_id: String,
    pub status: String,
    pub mount_path: Option<String>,
    pub approval_id: Option<String>,
    pub elapsed_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpJsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpJsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<McpJsonRpcError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpJsonRpcError {
    pub code: i32,
    pub message: String,
}

impl McpJsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(McpJsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub struct McpCapsuleContext<'a> {
    pub capsule_id: &'a CapsuleId,
    pub namespace: &'a Namespace,
    pub epoch: Epoch,
    pub policy: &'a CapabilityPolicy,
    pub grants: &'a Arc<GrantManager>,
    pub mounter: &'a Arc<dyn CapabilityLayerMounter>,
    pub now_ms: i64,
}

/// Evaluates capability activation for both HTTP `POST /v1/plugins/activate` and MCP
/// `tools/call` -> `karyon.capabilities.activate`.
pub fn activate_capability(
    ctx: &McpCapsuleContext<'_>,
    req: &ActivateCapabilityRequest,
) -> (u16, ActivateCapabilityResponse) {
    let start = Instant::now();
    let cap = req.capability_id.as_str();

    // 1. Pre-mounted or on-demand read-only capability -> immediate <1ms layer hot-mount
    if ctx.policy.pre_mounted.iter().any(|c| c == cap)
        || ctx.policy.on_demand.iter().any(|c| c == cap)
    {
        match ctx.mounter.mount_readonly_layer(ctx.capsule_id, cap) {
            Ok(mount_path) => {
                return (
                    200,
                    ActivateCapabilityResponse {
                        capability_id: cap.to_owned(),
                        status: "MOUNTED".to_owned(),
                        mount_path: Some(mount_path),
                        approval_id: None,
                        elapsed_us: start.elapsed().as_micros() as u64,
                    },
                );
            }
            Err(e) => {
                return (
                    500,
                    ActivateCapabilityResponse {
                        capability_id: cap.to_owned(),
                        status: format!("MOUNT_FAILED: {e}"),
                        mount_path: None,
                        approval_id: None,
                        elapsed_us: start.elapsed().as_micros() as u64,
                    },
                );
            }
        }
    }

    // 2. Approval-required restricted capability -> reuse active Grant or park ApprovalRequest
    if ctx.policy.approval_required.iter().any(|c| c == cap) {
        if ctx
            .grants
            .has_active_grant(ctx.capsule_id, ctx.namespace, cap, ctx.now_ms)
        {
            return (
                200,
                ActivateCapabilityResponse {
                    capability_id: cap.to_owned(),
                    status: "ACTIVE".to_owned(),
                    mount_path: None,
                    approval_id: None,
                    elapsed_us: start.elapsed().as_micros() as u64,
                },
            );
        }

        let scope = req.scope.clone().unwrap_or_else(|| GrantScope::Generic {
            resource: cap.to_owned(),
            actions: vec!["use".to_owned()],
        });
        match ctx.grants.request_approval(
            ctx.capsule_id.clone(),
            ctx.namespace.clone(),
            cap.to_owned(),
            scope,
            ctx.now_ms,
        ) {
            Ok(approval) => {
                return (
                    202,
                    ActivateCapabilityResponse {
                        capability_id: cap.to_owned(),
                        status: match approval.status {
                            ApprovalStatus::Pending => "PENDING_APPROVAL".to_owned(),
                            other => format!("{other:?}"),
                        },
                        mount_path: None,
                        approval_id: Some(approval.approval_id),
                        elapsed_us: start.elapsed().as_micros() as u64,
                    },
                );
            }
            Err(e) => {
                return (
                    403,
                    ActivateCapabilityResponse {
                        capability_id: cap.to_owned(),
                        status: format!("DENIED: {e}"),
                        mount_path: None,
                        approval_id: None,
                        elapsed_us: start.elapsed().as_micros() as u64,
                    },
                );
            }
        }
    }

    (
        403,
        ActivateCapabilityResponse {
            capability_id: cap.to_owned(),
            status: "FORBIDDEN".to_owned(),
            mount_path: None,
            approval_id: None,
            elapsed_us: start.elapsed().as_micros() as u64,
        },
    )
}

/// Dispatches an MCP JSON-RPC 2.0 request bound strictly to the physical UDS Capsule origin.
pub fn handle_mcp_jsonrpc(
    ctx: &McpCapsuleContext<'_>,
    req: McpJsonRpcRequest,
) -> McpJsonRpcResponse {
    handle_mcp_jsonrpc_http(ctx, req).1
}

pub(crate) fn handle_mcp_jsonrpc_http(
    ctx: &McpCapsuleContext<'_>,
    req: McpJsonRpcRequest,
) -> (u16, McpJsonRpcResponse) {
    if req.jsonrpc != "2.0" {
        return (
            400,
            McpJsonRpcResponse::err(req.id, -32600, "invalid jsonrpc version; expected 2.0"),
        );
    }

    let mut status = 200;
    let response = match req.method.as_str() {
        "initialize" => McpJsonRpcResponse::ok(
            req.id,
            json!({
                "protocolVersion": "2025-03-26",
                "serverInfo": {
                    "name": "karyon-hub",
                    "version": "0.1.0"
                },
                "capabilities": {
                    "tools": {}
                },
                "capsuleId": ctx.capsule_id.0,
                "epoch": ctx.epoch.0
            }),
        ),
        "tools/list" => McpJsonRpcResponse::ok(
            req.id,
            json!({
                "tools": [
                    {
                        "name": "karyon.capabilities.list",
                        "description": "List pre-mounted, on-demand, approval-required capabilities and active grants for this Capsule"
                    },
                    {
                        "name": "karyon.capabilities.activate",
                        "description": "Hot-mount a read-only on-demand Capability layer or park a scoped ApprovalRequest"
                    }
                ]
            }),
        ),
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match tool_name {
                "karyon.capabilities.list" => {
                    let active = ctx
                        .grants
                        .list_active_for_capsule(ctx.capsule_id, ctx.now_ms);
                    McpJsonRpcResponse::ok(
                        req.id,
                        json!({
                            "capsuleId": ctx.capsule_id.0,
                            "policy": ctx.policy,
                            "activeGrants": active
                        }),
                    )
                }
                "karyon.capabilities.activate" => {
                    match serde_json::from_value::<ActivateCapabilityRequest>(args) {
                        Ok(act_req) => {
                            let (http_status, resp) = activate_capability(ctx, &act_req);
                            if http_status == 200 || http_status == 202 {
                                McpJsonRpcResponse::ok(
                                    req.id,
                                    serde_json::to_value(resp).unwrap_or(Value::Null),
                                )
                            } else {
                                status = http_status;
                                McpJsonRpcResponse::err(
                                    req.id,
                                    -32003,
                                    format!(
                                        "capability activation failed ({http_status}): {}",
                                        resp.status
                                    ),
                                )
                            }
                        }
                        Err(e) => {
                            status = 400;
                            McpJsonRpcResponse::err(
                                req.id,
                                -32602,
                                format!("invalid activate arguments: {e}"),
                            )
                        }
                    }
                }
                other => {
                    McpJsonRpcResponse::err(req.id, -32601, format!("unknown MCP tool '{other}'"))
                }
            }
        }
        other => McpJsonRpcResponse::err(req.id, -32601, format!("method '{other}' not found")),
    };
    (status, response)
}
