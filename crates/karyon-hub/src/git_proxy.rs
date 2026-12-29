use crate::HubError;
use crate::grants::GrantManager;
use karyon_schema::{CapsuleId, Epoch, Namespace, OperationId};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub fn zero_oid(self) -> String {
        "0".repeat(self.hex_len())
    }

    pub fn is_valid_oid(self, s: &str) -> bool {
        s.len() == self.hex_len() && s.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[derive(Clone, Debug)]
pub struct GitRemoteConfig {
    pub canonical_repo: String,
    pub bare_repo_path: PathBuf,
    pub object_format: GitObjectFormat,
    /// Host-only upstream secret (kept strictly on outbound host leg; NEVER returned to guest).
    pub host_auth_secret: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedReceiveCommand {
    pub old_oid: String,
    pub new_oid: String,
    pub full_ref: String,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GitRefAction {
    Create,
    FastForwardUpdate,
    NonFastForwardUpdate,
    Delete,
}

impl GitRefAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::FastForwardUpdate => "FAST_FORWARD",
            Self::NonFastForwardUpdate => "NON_FAST_FORWARD",
            Self::Delete => "DELETE",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "CREATE" => Self::Create,
            "FAST_FORWARD" => Self::FastForwardUpdate,
            "NON_FAST_FORWARD" => Self::NonFastForwardUpdate,
            _ => Self::Delete,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GitOperationStatus {
    Pending,
    Succeeded,
    Rejected,
    Unknown,
    ReconciledConfirmed,
}

impl GitOperationStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Succeeded => "SUCCEEDED",
            Self::Rejected => "REJECTED",
            Self::Unknown => "UNKNOWN",
            Self::ReconciledConfirmed => "RECONCILED_CONFIRMED",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "PENDING" => Self::Pending,
            "SUCCEEDED" => Self::Succeeded,
            "REJECTED" => Self::Rejected,
            "RECONCILED_CONFIRMED" => Self::ReconciledConfirmed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitRefOpRecord {
    pub full_ref: String,
    pub old_oid: String,
    pub new_oid: String,
    pub action: GitRefAction,
    pub status: GitOperationStatus,
    pub observed_oid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitOperationRecord {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub repo: String,
    pub status: GitOperationStatus,
    pub dispatch_count: u64,
    pub detail: String,
    pub refs: Vec<GitRefOpRecord>,
}

/// Fault injection modes for closed-loop ADR-0008 dropped-reply & reconciliation testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GitRemoteFault {
    #[default]
    None,
    /// Upstream receives and applies the push, then the reply drops before status is parsed.
    DropReplyAfterApply,
    /// Upstream dispatch occurs, reply drops BEFORE remote ref moves (remote still shows old_oid).
    DropReplyBeforeApply,
}

#[derive(Clone, Debug)]
pub struct GitReceiveResponse {
    pub operation: GitOperationRecord,
    pub raw_reply_pkt: Vec<u8>,
}

/// Parses a standard Git Smart-HTTP `git-receive-pack` request payload into its pkt-line command
/// list `(old_oid, new_oid, full_ref)` and trailing raw PACK bytes (ADR-0010).
pub fn parse_receive_pack_request(
    body: &[u8],
    format: GitObjectFormat,
) -> Result<(Vec<ParsedReceiveCommand>, Vec<u8>), HubError> {
    let mut pos = 0usize;
    let mut commands = Vec::new();
    let mut seen_refs = HashSet::new();
    let zero = format.zero_oid();

    loop {
        if pos + 4 > body.len() {
            return Err(HubError::Protocol(
                "truncated git-receive-pack pkt-line header".into(),
            ));
        }
        let len_hex = std::str::from_utf8(&body[pos..pos + 4])
            .map_err(|_| HubError::Protocol("non-UTF8 pkt-line length".into()))?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .map_err(|_| HubError::Protocol(format!("invalid pkt-line hex length '{len_hex}'")))?;

        if pkt_len == 0 {
            pos += 4;
            break;
        }
        if pkt_len < 4 || pos + pkt_len > body.len() {
            return Err(HubError::Protocol(format!(
                "invalid pkt-line length {pkt_len} at offset {pos}"
            )));
        }

        let payload = &body[pos + 4..pos + pkt_len];
        pos += pkt_len;

        let (cmd_bytes, caps) = if let Some(nul) = payload.iter().position(|&b| b == 0) {
            let cap_str = std::str::from_utf8(&payload[nul + 1..])
                .map_err(|_| HubError::Protocol("non-UTF8 receive-pack capabilities".into()))?;
            let caps_vec = cap_str
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (&payload[..nul], caps_vec)
        } else {
            (payload, Vec::new())
        };

        let line = std::str::from_utf8(cmd_bytes)
            .map_err(|_| HubError::Protocol("non-UTF8 receive-pack command".into()))?
            .trim_end_matches(['\r', '\n']);

        let mut parts = line.split(' ');
        let (Some(old_oid), Some(new_oid), Some(full_ref), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(HubError::Protocol(format!(
                "malformed receive-pack command line '{line}'"
            )));
        };

        if !format.is_valid_oid(old_oid) || !format.is_valid_oid(new_oid) {
            return Err(HubError::Protocol(format!(
                "invalid OID format for negotiated {:?}: old='{old_oid}' new='{new_oid}'",
                format
            )));
        }
        if old_oid == zero && new_oid == zero {
            return Err(HubError::Protocol(
                "invalid no-op receive-pack command (zero -> zero)".into(),
            ));
        }
        if !full_ref.starts_with("refs/")
            || full_ref.contains("..")
            || full_ref.contains("@{")
            || full_ref
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(HubError::Protocol(format!("invalid git ref '{full_ref}'")));
        }
        if !seen_refs.insert(full_ref.to_owned()) {
            return Err(HubError::Protocol(format!(
                "duplicate ref '{full_ref}' in receive-pack request"
            )));
        }

        commands.push(ParsedReceiveCommand {
            old_oid: old_oid.to_ascii_lowercase(),
            new_oid: new_oid.to_ascii_lowercase(),
            full_ref: full_ref.to_owned(),
            capabilities: caps,
        });
    }

    if commands.is_empty() {
        return Err(HubError::Protocol(
            "receive-pack request contained zero commands".into(),
        ));
    }

    let pack_bytes = body[pos..].to_vec();
    Ok((commands, pack_bytes))
}

/// Encodes `(old_oid, new_oid, full_ref)` commands + raw PACK bytes into standard Git Smart-HTTP
/// `git-receive-pack` pkt-line framing (with `report-status` capability negotiated on command 0).
pub fn encode_receive_pack_request(cmds: &[(&str, &str, &str)], packfile: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, (old_oid, new_oid, full_ref)) in cmds.iter().enumerate() {
        let mut line = Vec::new();
        line.extend_from_slice(old_oid.as_bytes());
        line.push(b' ');
        line.extend_from_slice(new_oid.as_bytes());
        line.push(b' ');
        line.extend_from_slice(full_ref.as_bytes());
        if idx == 0 {
            line.push(0);
            line.extend_from_slice(b"report-status");
        }
        line.push(b'\n');
        let total_len = line.len() + 4;
        out.extend_from_slice(format!("{total_len:04x}").as_bytes());
        out.extend_from_slice(&line);
    }
    out.extend_from_slice(b"0000");
    out.extend_from_slice(packfile);
    out
}

type PerRefReportMap = HashMap<String, Result<(), String>>;

/// Parses standard Git `report-status` pkt-line output into `(unpack_ok, per_ref_ok_map)`.
fn parse_report_status(reply: &[u8]) -> Result<(bool, PerRefReportMap), HubError> {
    if reply.is_empty() {
        return Err(HubError::Protocol("empty git-receive-pack report-status".into()));
    }
    let mut pos = 0usize;
    let mut unpack_ok = None;
    let mut per_ref = HashMap::new();
    let mut saw_flush = false;

    while pos < reply.len() {
        if pos + 4 > reply.len() {
            return Err(HubError::Protocol("truncated report-status pkt-line".into()));
        }
        let len_hex = std::str::from_utf8(&reply[pos..pos + 4])
            .map_err(|_| HubError::Protocol("non-UTF8 report-status length".into()))?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .map_err(|_| HubError::Protocol(format!("invalid report-status len '{len_hex}'")))?;
        if pkt_len == 0 {
            saw_flush = true;
            break;
        }
        if pkt_len < 4 || pos + pkt_len > reply.len() {
            return Err(HubError::Protocol("corrupt report-status pkt-line length".into()));
        }
        let line = std::str::from_utf8(&reply[pos + 4..pos + pkt_len])
            .map_err(|_| HubError::Protocol("non-UTF8 report-status payload".into()))?
            .trim_end_matches(['\r', '\n']);
        pos += pkt_len;

        if let Some(rest) = line.strip_prefix("unpack ") {
            unpack_ok = Some(rest == "ok");
        } else if let Some(ref_name) = line.strip_prefix("ok ") {
            per_ref.insert(ref_name.to_owned(), Ok(()));
        } else if let Some(rest) = line.strip_prefix("ng ") {
            if let Some((ref_name, reason)) = rest.split_once(' ') {
                per_ref.insert(ref_name.to_owned(), Err(reason.to_owned()));
            } else {
                per_ref.insert(rest.to_owned(), Err("rejected".to_owned()));
            }
        }
    }

    if !saw_flush {
        return Err(HubError::Protocol(
            "report-status missing terminating flush-pkt".into(),
        ));
    }
    let Some(u_ok) = unpack_ok else {
        return Err(HubError::Protocol("report-status missing unpack line".into()));
    };
    Ok((u_ok, per_ref))
}

/// Host-side zero-token Git Smart-HTTP proxy guard & durable reconciliation store
/// (ADR-0003, ADR-0008, ADR-0010).
///
/// - Enforces per-Capsule `CapabilityGrant` repo/ref scope + independent `allow_force` and
///   `allow_delete` permissions before forwarding a single byte upstream.
/// - Classifies fast-forward vs non-fast-forward updates strictly against the trusted host object
///   graph (`git merge-base --is-ancestor`), never trusting caller flags.
/// - Persists durable operation & ref journal in SQLite `WAL FULL`, pauses auto-retry & takeover
///   for ambiguous `Unknown` refs across restarts (even under new `op_id` or higher `Epoch`), and
///   reconciles via host-side `git ls-remote`.
pub struct GitSmartHttpGuard {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    grants: Arc<GrantManager>,
    remotes: RwLock<HashMap<String, GitRemoteConfig>>,
    /// Serializes final authorization check + dispatch transition against concurrent revocations.
    dispatch_gate: Mutex<()>,
    next_fault: Mutex<GitRemoteFault>,
    total_remote_dispatches: AtomicUsize,
}

impl GitSmartHttpGuard {
    pub fn open(sqlite_path: &Path, grants: Arc<GrantManager>) -> Result<Self, HubError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(sqlite_path)
            .map_err(|e| HubError::Storage(format!("open git guard sqlite: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS git_operations (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                repo TEXT NOT NULL,
                status TEXT NOT NULL,
                dispatch_count INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL DEFAULT '',
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, operation_id)
            );

            CREATE TABLE IF NOT EXISTS git_operation_refs (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                repo TEXT NOT NULL,
                full_ref TEXT NOT NULL,
                old_oid TEXT NOT NULL,
                new_oid TEXT NOT NULL,
                action TEXT NOT NULL,
                ref_status TEXT NOT NULL,
                observed_oid TEXT,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, operation_id, full_ref)
            );

            CREATE INDEX IF NOT EXISTS idx_git_unknown_refs
                ON git_operation_refs(repo, full_ref, ref_status);
            ",
        )
        .map_err(|e| HubError::Storage(format!("init git guard schema: {e}")))?;

        Ok(Self {
            db_path: sqlite_path.to_path_buf(),
            conn: Mutex::new(conn),
            grants,
            remotes: RwLock::new(HashMap::new()),
            dispatch_gate: Mutex::new(()),
            next_fault: Mutex::new(GitRemoteFault::None),
            total_remote_dispatches: AtomicUsize::new(0),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn register_remote(&self, cfg: GitRemoteConfig) {
        let mut map = self.remotes.write().unwrap_or_else(|e| e.into_inner());
        map.insert(cfg.canonical_repo.clone(), cfg);
    }

    /// Queries only durable operations whose last remote acknowledgement was ambiguous.
    pub fn reconcile_unknown(&self) -> Result<(), HubError> {
        let pending = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut query = conn.prepare("SELECT namespace, operation_id FROM git_operations WHERE status='UNKNOWN' ORDER BY updated_at_ms LIMIT 32")
                .map_err(|e| HubError::Storage(e.to_string()))?;
            query.query_map([], |r| Ok((Namespace::new(r.get::<_, String>(0)?), OperationId::new(r.get::<_, String>(1)?))))
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
                .map_err(|e| HubError::Storage(e.to_string()))?
        };
        for (namespace, id) in pending { self.reconcile_operation(&namespace, &id, now_ms())?; }
        Ok(())
    }

    pub fn set_next_fault(&self, fault: GitRemoteFault) {
        *self.next_fault.lock().unwrap_or_else(|e| e.into_inner()) = fault;
    }

    pub fn total_remote_dispatches(&self) -> usize {
        self.total_remote_dispatches.load(Ordering::SeqCst)
    }

    /// Serves standard Git Smart-HTTP `GET /info/refs?service=git-receive-pack` using the trusted
    /// host remote without ever leaking host-side credentials to the guest.
    pub fn advertise_receive_pack_refs(&self, repo: &str) -> Result<Vec<u8>, HubError> {
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .cloned()
            .ok_or_else(|| HubError::NotFound(format!("unknown git repository '{repo}'")))?;

        let out = Command::new("git")
            .arg("receive-pack")
            .arg("--stateless-rpc")
            .arg("--advertise-refs")
            .arg(&remote.bare_repo_path)
            .output()?;
        if !out.status.success() {
            return Err(HubError::Git(format!(
                "git receive-pack --advertise-refs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }

        // Prepend Smart-HTTP service announcement pkt-line + flush
        let header = b"# service=git-receive-pack\n";
        let mut resp = Vec::with_capacity(header.len() + 8 + out.stdout.len());
        resp.extend_from_slice(format!("{:04x}", header.len() + 4).as_bytes());
        resp.extend_from_slice(header);
        resp.extend_from_slice(b"0000");
        resp.extend_from_slice(&out.stdout);
        Ok(resp)
    }

    /// Authorizes, durably journals, and dispatches a `git-receive-pack` Smart-HTTP request bound
    /// strictly to the physical per-Capsule origin `(capsule_id, namespace, epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_receive_pack(
        &self,
        bound_capsule_id: &CapsuleId,
        namespace: &Namespace,
        epoch: Epoch,
        repo: &str,
        operation_id: &OperationId,
        request_body: &[u8],
        now_ms: i64,
    ) -> Result<GitReceiveResponse, HubError> {
        // 1. Resolve canonical repository from trusted host configuration
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .cloned()
            .ok_or_else(|| HubError::Forbidden(format!("repository '{repo}' not configured")))?;

        // 2. Parse ALL pkt-line commands using the repository's negotiated object format
        let (commands, pack_bytes) = parse_receive_pack_request(request_body, remote.object_format)?;

        // 3. Enter atomic admission & durable journal gate FIRST so idempotent replays and
        //    paused Unknown refs are checked before any object-graph or upstream work.
        let _gate = self.dispatch_gate.lock().unwrap_or_else(|e| e.into_inner());

        // 3a. Check idempotency for `(namespace, operation_id)`
        if let Some(existing) = self.get_operation(namespace, operation_id)? {
            match existing.status {
                GitOperationStatus::Succeeded | GitOperationStatus::ReconciledConfirmed => {
                    return Ok(GitReceiveResponse {
                        operation: existing,
                        raw_reply_pkt: b"000eunpack ok\n0000".to_vec(),
                    });
                }
                GitOperationStatus::Unknown | GitOperationStatus::Pending => {
                    return Err(HubError::RetryPausedUnknown {
                        repo: existing.repo,
                        full_ref: existing
                            .refs
                            .first()
                            .map(|r| r.full_ref.clone())
                            .unwrap_or_default(),
                        operation_id: operation_id.0.clone(),
                        detail: "operation outcome is Unknown; automatic retry is paused until reconciled".into(),
                    });
                }
                GitOperationStatus::Rejected => {
                    return Err(HubError::Forbidden(format!(
                        "operation '{}:{}' was already rejected",
                        namespace.0, operation_id.0
                    )));
                }
            }
        }

        // 3b. Check if ANY target ref has an unresolved `UNKNOWN` operation (pauses both
        //     same-Capsule retries under a NEW op_id AND takeover by another Capsule / higher Epoch!)
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            for cmd in &commands {
                let paused_op: Option<(String, Option<String>)> = conn
                    .query_row(
                        "SELECT operation_id, observed_oid FROM git_operation_refs
                         WHERE repo = ?1 AND full_ref = ?2 AND ref_status = 'UNKNOWN'
                         LIMIT 1",
                        params![repo, cmd.full_ref],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| HubError::Storage(e.to_string()))?;
                if let Some((blocking_op, obs)) = paused_op {
                    return Err(HubError::RetryPausedUnknown {
                        repo: repo.to_owned(),
                        full_ref: cmd.full_ref.clone(),
                        operation_id: blocking_op,
                        detail: format!(
                            "automatic retry and takeover paused pending operator reconciliation (observed_oid={obs:?})"
                        ),
                    });
                }
            }
        }

        // 4. Classify EVERY command using the trusted host object graph (`git merge-base --is-ancestor`)
        let classified = classify_commands_with_host_graph(&remote, &commands, &pack_bytes)?;

        // 4c. Whole-push atomic scope authorization: EVEN ONE unauthorized ref/action denies the
        //     ENTIRE push before forwarding any part of the write!
        for (cmd, action) in &classified {
            let needs_force = *action == GitRefAction::NonFastForwardUpdate;
            let needs_delete = *action == GitRefAction::Delete;
            let grant = self.grants.find_matching_git_grant(
                bound_capsule_id,
                namespace,
                epoch,
                repo,
                &cmd.full_ref,
                needs_force,
                needs_delete,
                now_ms,
            );
            if grant.is_none() {
                return Err(HubError::Forbidden(format!(
                    "capsule '{}' lacks active scoped Git grant for repo='{}' ref='{}' action={:?} (needs_force={needs_force}, needs_delete={needs_delete})",
                    bound_capsule_id.0, repo, cmd.full_ref, action
                )));
            }
        }

        // 4d. Durably persist PENDING operation + expected old/new OIDs BEFORE upstream dispatch
        self.persist_pending_operation(
            namespace,
            operation_id,
            bound_capsule_id,
            epoch,
            repo,
            &classified,
            now_ms,
        )?;

        // Take any single-shot test fault mode
        let fault = {
            let mut f = self.next_fault.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *f)
        };

        // 5. Dispatch to trusted host upstream remote (incrementing durable dispatch count)
        self.total_remote_dispatches.fetch_add(1, Ordering::SeqCst);
        self.increment_dispatch_count(namespace, operation_id)?;

        match fault {
            GitRemoteFault::DropReplyBeforeApply => {
                // Simulate network dropping before upstream applied or while push is in-flight!
                self.mark_operation_unknown(
                    namespace,
                    operation_id,
                    "remote reply lost before confirmation (simulated DropReplyBeforeApply)",
                    now_ms,
                )?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: "remote reply lost; affected refs recorded as Unknown and retries paused".into(),
                });
            }
            GitRemoteFault::DropReplyAfterApply => {
                // Upstream ACTUALLY applies the push, then the reply drops before status parsing!
                let _ = run_git_receive_pack(&remote.bare_repo_path, request_body)?;
                self.mark_operation_unknown(
                    namespace,
                    operation_id,
                    "remote reply dropped after upstream dispatch (simulated DropReplyAfterApply)",
                    now_ms,
                )?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: "remote reply dropped after dispatch; affected refs recorded as Unknown and retries paused".into(),
                });
            }
            GitRemoteFault::None => {}
        }

        let raw_reply = match run_git_receive_pack(&remote.bare_repo_path, request_body) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.mark_operation_unknown(
                    namespace,
                    operation_id,
                    &format!("upstream receive-pack transport error: {e}"),
                    now_ms,
                )?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: e.to_string(),
                });
            }
        };

        // Scrub host-only secret defensively from reply bytes
        let raw_reply = scrub_host_secret(raw_reply, remote.host_auth_secret.as_deref());

        // 6. Parse per-ref report-status from remote reply
        let (unpack_ok, per_ref_status) = match parse_report_status(&raw_reply) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.mark_operation_unknown(
                    namespace,
                    operation_id,
                    &format!("partial or unparseable remote reply: {e}"),
                    now_ms,
                )?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: e.to_string(),
                });
            }
        };

        let op_record = self.finalize_from_report_status(
            namespace,
            operation_id,
            unpack_ok,
            &per_ref_status,
            now_ms,
        )?;

        Ok(GitReceiveResponse {
            operation: op_record,
            raw_reply_pkt: raw_reply,
        })
    }

    /// Reconciles an `Unknown` Git operation by querying the trusted host remote via real
    /// `git ls-remote` (ADR-0008).
    ///
    /// - A matching `new_oid` (or ref absence for a `Delete`) confirms the visible state and
    ///   transitions that ref to `ReconciledConfirmed`.
    /// - Seeing `old_oid` alone CANNOT exclude an in-flight push; seeing `old_oid` or a divergent
    ///   OID retains `Unknown`, records `observed_oid` for the operator, and keeps automatic retry
    ///   and takeover PAUSED!
    pub fn reconcile_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        now_ms: i64,
    ) -> Result<GitOperationRecord, HubError> {
        let op = self
            .get_operation(namespace, operation_id)?
            .ok_or_else(|| {
                HubError::NotFound(format!(
                    "git operation '{}:{}'",
                    namespace.0, operation_id.0
                ))
            })?;
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&op.repo)
            .cloned()
            .ok_or_else(|| HubError::NotFound(format!("unknown git repository '{}'", op.repo)))?;

        let observed_refs = run_git_ls_remote(&remote.bare_repo_path)?;

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut all_confirmed = true;
        for r in &op.refs {
            let obs = observed_refs.get(&r.full_ref).cloned();
            let confirmed = match r.action {
                GitRefAction::Delete => obs.is_none(),
                GitRefAction::Create
                | GitRefAction::FastForwardUpdate
                | GitRefAction::NonFastForwardUpdate => {
                    obs.as_deref() == Some(r.new_oid.as_str())
                }
            };
            let next_status = if confirmed {
                GitOperationStatus::ReconciledConfirmed
            } else {
                all_confirmed = false;
                GitOperationStatus::Unknown
            };
            conn.execute(
                "UPDATE git_operation_refs
                 SET ref_status = ?1, observed_oid = ?2, updated_at_ms = ?3
                 WHERE namespace = ?4 AND operation_id = ?5 AND full_ref = ?6",
                params![
                    next_status.as_str(),
                    obs,
                    now_ms,
                    namespace.0,
                    operation_id.0,
                    r.full_ref,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }

        let op_status = if all_confirmed {
            GitOperationStatus::ReconciledConfirmed
        } else {
            GitOperationStatus::Unknown
        };
        let detail = if all_confirmed {
            "reconciled via host git ls-remote: visible remote ref matches proposed state"
        } else {
            "reconciled via host git ls-remote: remote state remains inconclusive or divergent; retry and takeover remain paused"
        };
        conn.execute(
            "UPDATE git_operations
             SET status = ?1, detail = ?2, updated_at_ms = ?3
             WHERE namespace = ?4 AND operation_id = ?5",
            params![
                op_status.as_str(),
                detail,
                now_ms,
                namespace.0,
                operation_id.0,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        drop(conn);

        self.get_operation(namespace, operation_id)?
            .ok_or_else(|| HubError::NotFound(operation_id.0.clone()))
    }

    pub fn is_retry_paused_for_ref(&self, repo: &str, full_ref: &str) -> Result<bool, HubError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM git_operation_refs
                 WHERE repo = ?1 AND full_ref = ?2 AND ref_status = 'UNKNOWN'
                 LIMIT 1",
                params![repo, full_ref],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(exists.is_some())
    }

    pub fn get_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Result<Option<GitOperationRecord>, HubError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        struct OpRow {
            capsule_id: String,
            epoch: i64,
            repo: String,
            status: String,
            dispatch_count: i64,
            detail: String,
        }
        let row: Option<OpRow> = conn
            .query_row(
                "SELECT capsule_id, epoch, repo, status, dispatch_count, detail
                 FROM git_operations
                 WHERE namespace = ?1 AND operation_id = ?2",
                params![namespace.0, operation_id.0],
                |r| {
                    Ok(OpRow {
                        capsule_id: r.get(0)?,
                        epoch: r.get(1)?,
                        repo: r.get(2)?,
                        status: r.get(3)?,
                        dispatch_count: r.get(4)?,
                        detail: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        let Some(r) = row else {
            return Ok(None);
        };

        let mut stmt = conn
            .prepare(
                "SELECT full_ref, old_oid, new_oid, action, ref_status, observed_oid
                 FROM git_operation_refs
                 WHERE namespace = ?1 AND operation_id = ?2
                 ORDER BY full_ref ASC",
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        let refs = stmt
            .query_map(params![namespace.0, operation_id.0], |rr| {
                Ok(GitRefOpRecord {
                    full_ref: rr.get(0)?,
                    old_oid: rr.get(1)?,
                    new_oid: rr.get(2)?,
                    action: GitRefAction::parse(&rr.get::<_, String>(3)?),
                    status: GitOperationStatus::parse(&rr.get::<_, String>(4)?),
                    observed_oid: rr.get(5)?,
                })
            })
            .map_err(|e| HubError::Storage(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        Ok(Some(GitOperationRecord {
            namespace: namespace.clone(),
            operation_id: operation_id.clone(),
            capsule_id: CapsuleId::new(r.capsule_id),
            epoch: Epoch(r.epoch.max(0) as u64),
            repo: r.repo,
            status: GitOperationStatus::parse(&r.status),
            dispatch_count: r.dispatch_count.max(0) as u64,
            detail: r.detail,
            refs,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_pending_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        capsule_id: &CapsuleId,
        epoch: Epoch,
        repo: &str,
        classified: &[(ParsedReceiveCommand, GitRefAction)],
        now_ms: i64,
    ) -> Result<(), HubError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO git_operations (
                namespace, operation_id, capsule_id, epoch, repo, status, dispatch_count,
                detail, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'PENDING', 0, 'authorized and dispatching', ?6, ?6)",
            params![
                namespace.0,
                operation_id.0,
                capsule_id.0,
                epoch.0 as i64,
                repo,
                now_ms,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        for (cmd, action) in classified {
            tx.execute(
                "INSERT INTO git_operation_refs (
                    namespace, operation_id, capsule_id, repo, full_ref, old_oid, new_oid,
                    action, ref_status, observed_oid, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'PENDING', NULL, ?9)",
                params![
                    namespace.0,
                    operation_id.0,
                    capsule_id.0,
                    repo,
                    cmd.full_ref,
                    cmd.old_oid,
                    cmd.new_oid,
                    action.as_str(),
                    now_ms,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(())
    }

    fn increment_dispatch_count(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Result<(), HubError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE git_operations
             SET dispatch_count = dispatch_count + 1
             WHERE namespace = ?1 AND operation_id = ?2",
            params![namespace.0, operation_id.0],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(())
    }

    fn mark_operation_unknown(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), HubError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE git_operations
             SET status = 'UNKNOWN', detail = ?1, updated_at_ms = ?2
             WHERE namespace = ?3 AND operation_id = ?4",
            params![detail, now_ms, namespace.0, operation_id.0],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE git_operation_refs
             SET ref_status = 'UNKNOWN', updated_at_ms = ?1
             WHERE namespace = ?2 AND operation_id = ?3",
            params![now_ms, namespace.0, operation_id.0],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(())
    }

    fn finalize_from_report_status(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        unpack_ok: bool,
        per_ref_status: &HashMap<String, Result<(), String>>,
        now_ms: i64,
    ) -> Result<GitOperationRecord, HubError> {
        let existing = self
            .get_operation(namespace, operation_id)?
            .ok_or_else(|| HubError::NotFound(operation_id.0.clone()))?;

        let mut all_ok = unpack_ok;
        let mut any_unknown = false;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        for r in &existing.refs {
            let next = if !unpack_ok {
                all_ok = false;
                GitOperationStatus::Rejected
            } else {
                match per_ref_status.get(&r.full_ref) {
                    Some(Ok(())) => GitOperationStatus::Succeeded,
                    Some(Err(_)) => {
                        all_ok = false;
                        GitOperationStatus::Rejected
                    }
                    None => {
                        all_ok = false;
                        any_unknown = true;
                        GitOperationStatus::Unknown
                    }
                }
            };
            tx.execute(
                "UPDATE git_operation_refs
                 SET ref_status = ?1, updated_at_ms = ?2
                 WHERE namespace = ?3 AND operation_id = ?4 AND full_ref = ?5",
                params![
                    next.as_str(),
                    now_ms,
                    namespace.0,
                    operation_id.0,
                    r.full_ref,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }

        let final_status = if any_unknown {
            GitOperationStatus::Unknown
        } else if all_ok {
            GitOperationStatus::Succeeded
        } else {
            GitOperationStatus::Rejected
        };
        let detail = match final_status {
            GitOperationStatus::Succeeded => "all refs confirmed ok by remote report-status",
            GitOperationStatus::Rejected => "remote rejected unpack or one or more refs",
            _ => "missing per-ref status in remote report-status; marked Unknown",
        };
        tx.execute(
            "UPDATE git_operations
             SET status = ?1, detail = ?2, updated_at_ms = ?3
             WHERE namespace = ?4 AND operation_id = ?5",
            params![
                final_status.as_str(),
                detail,
                now_ms,
                namespace.0,
                operation_id.0,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        drop(conn);

        self.get_operation(namespace, operation_id)?
            .ok_or_else(|| HubError::NotFound(operation_id.0.clone()))
    }
}

/// Classifies EVERY receive-pack command against the trusted host object graph (`git merge-base
/// --is-ancestor`), unpacking incoming pack objects into an isolated host scratch repo sharing
/// read-only alternates with the trusted upstream bare repository (ADR-0010).
fn classify_commands_with_host_graph(
    remote: &GitRemoteConfig,
    commands: &[ParsedReceiveCommand],
    pack_bytes: &[u8],
) -> Result<Vec<(ParsedReceiveCommand, GitRefAction)>, HubError> {
    let zero = remote.object_format.zero_oid();
    let remote_refs = run_git_ls_remote(&remote.bare_repo_path)?;
    let needs_object_graph = commands.iter().any(|c| {
        c.new_oid != zero && (c.old_oid != zero || remote_refs.contains_key(&c.full_ref))
    });

    // Prepare an isolated scratch repo with alternates pointing to the trusted upstream's objects
    let scratch = if needs_object_graph {
        let dir = std::env::temp_dir().join(format!(
            "karyon-git-ancestry-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir)?;
        let init_status = Command::new("git")
            .arg("init")
            .arg("--bare")
            .arg("--quiet")
            .arg(&dir)
            .status()?;
        if !init_status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(HubError::Git("failed to initialize scratch bare repo".into()));
        }
        // Point alternates to trusted upstream objects directory (read-only)
        let alt_file = dir.join("objects/info/alternates");
        if let Some(parent) = alt_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let upstream_objs = std::fs::canonicalize(remote.bare_repo_path.join("objects"))?;
        std::fs::write(&alt_file, format!("{}\n", upstream_objs.display()))?;

        // Unpack the submitted packfile into scratch if non-empty
        if !pack_bytes.is_empty() {
            let mut child = Command::new("git")
                .arg("--git-dir")
                .arg(&dir)
                .arg("unpack-objects")
                .arg("-q")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(pack_bytes)?;
            }
            let unpack_out = child.wait_with_output()?;
            if !unpack_out.status.success() {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(HubError::Git(format!(
                    "failed to unpack submitted packfile for ancestry verification: {}",
                    String::from_utf8_lossy(&unpack_out.stderr)
                )));
            }
        }
        Some(dir)
    } else {
        None
    };

    let result = (|| {
        let mut classified = Vec::with_capacity(commands.len());
        for cmd in commands {
            let remote_tip = remote_refs.get(&cmd.full_ref);
            let action = if cmd.new_oid == zero {
                GitRefAction::Delete
            } else if cmd.old_oid == zero && remote_tip.is_none() {
                GitRefAction::Create
            } else {
                let Some(scratch_dir) = &scratch else {
                    return Err(HubError::Git("missing scratch repo for ancestry check".into()));
                };
                // Anchor ancestry check against the trusted upstream remote's actual tip when
                // present (never allowing a forged caller old_oid to bypass non-FF classification!).
                let expected_base = remote_tip.map(String::as_str).unwrap_or(&cmd.old_oid);
                for oid in [expected_base, cmd.new_oid.as_str()] {
                    if oid == zero {
                        continue;
                    }
                    let exists = Command::new("git")
                        .arg("--git-dir")
                        .arg(scratch_dir)
                        .arg("cat-file")
                        .arg("-e")
                        .arg(format!("{oid}^{{commit}}"))
                        .status()?;
                    if !exists.success() {
                        return Err(HubError::Git(format!(
                            "cannot classify update for '{}': commit '{oid}' missing from host object graph",
                            cmd.full_ref
                        )));
                    }
                }
                let is_anc = Command::new("git")
                    .arg("--git-dir")
                    .arg(scratch_dir)
                    .arg("merge-base")
                    .arg("--is-ancestor")
                    .arg(expected_base)
                    .arg(&cmd.new_oid)
                    .status()?;
                match is_anc.code() {
                    Some(0) => GitRefAction::FastForwardUpdate,
                    Some(1) => GitRefAction::NonFastForwardUpdate,
                    other => {
                        return Err(HubError::Git(format!(
                            "git merge-base --is-ancestor failed with status {other:?}"
                        )));
                    }
                }
            };
            classified.push((cmd.clone(), action));
        }
        Ok(classified)
    })();

    if let Some(dir) = scratch {
        let _ = std::fs::remove_dir_all(&dir);
    }
    result
}

fn run_git_receive_pack(bare_repo: &Path, request_body: &[u8]) -> Result<Vec<u8>, HubError> {
    let mut child = Command::new("git")
        .arg("receive-pack")
        .arg("--stateless-rpc")
        .arg(bare_repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request_body)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(HubError::Git(format!(
            "git receive-pack failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(out.stdout)
}

pub fn run_git_ls_remote(bare_repo: &Path) -> Result<HashMap<String, String>, HubError> {
    let out = Command::new("git")
        .arg("ls-remote")
        .arg(bare_repo)
        .output()?;
    if !out.status.success() {
        return Err(HubError::Git(format!(
            "git ls-remote failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((oid, ref_name)) = line.split_once('\t') {
            map.insert(ref_name.trim().to_owned(), oid.trim().to_ascii_lowercase());
        }
    }
    Ok(map)
}

fn scrub_host_secret(bytes: Vec<u8>, secret: Option<&str>) -> Vec<u8> {
    let Some(sec) = secret else {
        return bytes;
    };
    if sec.is_empty() || !bytes.windows(sec.len()).any(|w| w == sec.as_bytes()) {
        return bytes;
    }
    let s = String::from_utf8_lossy(&bytes).replace(sec, "[REDACTED]");
    s.into_bytes()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
