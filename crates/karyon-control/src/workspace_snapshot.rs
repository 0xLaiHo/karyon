use crate::{ControlCommand, ControlError, ControlService, StateEngine};
use karyon_schema::{CapsuleId, Namespace};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

/// A published, immutable artifact. The timestamp is when this reference was
/// recorded, not the time of the last write to the original workspace.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceArtifactRef {
    pub snapshot_id: String,
    pub sha256: String,
    pub bytes: u64,
    pub download_path: String,
    pub recorded_at_ms: i64,
}

pub(crate) fn record_reference(
    db: &Connection,
    namespace: &Namespace,
    id: &str,
    digest: &str,
    source: Option<&CapsuleId>,
    timestamp: i64,
) -> Result<(), ControlError> {
    crate::validate_sha256_hex(digest)?;
    if id != format!("snap_{}", &digest[..16]) {
        return Err(ControlError::BadRequest(
            "snapshot ID differs from digest".into(),
        ));
    }
    let available: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM cas_blob_locations WHERE sha256=?)",
        [digest],
        |row| row.get(0),
    )?;
    if !available {
        return Err(ControlError::NotFound(
            "CAS placement has not committed".into(),
        ));
    }
    if let Some(cid) = source {
        let owned: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM capsules WHERE namespace=? AND capsule_id=?)",
            params![namespace.0, cid.0],
            |row| row.get(0),
        )?;
        if !owned {
            return Err(ControlError::NotFound(cid.0.clone()));
        }
    }
    let collision: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM workspace_snapshots WHERE namespace=? AND snapshot_id=? AND sha256<>?)",
        params![namespace.0, id, digest], |row| row.get(0),
    )?;
    if collision {
        return Err(ControlError::Conflict(
            "snapshot ID has a different digest".into(),
        ));
    }
    db.execute(
        "INSERT INTO workspace_snapshots(namespace,snapshot_id,sha256,source_capsule,recorded_at_ms)
         VALUES (?,?,?,?,?) ON CONFLICT(namespace,snapshot_id,source_capsule)
         DO UPDATE SET recorded_at_ms=excluded.recorded_at_ms",
        params![namespace.0,id,digest,source.map(|c| c.0.as_str()).unwrap_or(""),timestamp],
    )?;
    Ok(())
}

fn artifact_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceArtifactRef> {
    let snapshot_id: String = row.get(0)?;
    Ok(WorkspaceArtifactRef {
        download_path: format!("/v1/snapshots/{snapshot_id}"),
        snapshot_id,
        sha256: row.get(1)?,
        bytes: row.get(2)?,
        recorded_at_ms: row.get(3)?,
    })
}

pub(crate) fn list_capsule_artifacts(
    db: &Connection,
    namespace: &Namespace,
    capsule: &CapsuleId,
) -> Result<Vec<WorkspaceArtifactRef>, ControlError> {
    let mut stmt = db.prepare(
                "SELECT s.snapshot_id,s.sha256,b.bytes,s.recorded_at_ms
                 FROM workspace_snapshots s JOIN cas_blob_locations b USING(sha256)
                 WHERE s.namespace=?1 AND s.source_capsule=?2
                 UNION ALL
                 SELECT 'winner_'||j.id,b.sha256,b.bytes,
                   COALESCE((SELECT json_extract(e.event,'$.timestampMs') FROM job_events e WHERE e.job_id=j.id
                     AND json_extract(e.event,'$.kind')='winnerArchived' ORDER BY e.seq DESC LIMIT 1),
                     json_extract(j.record,'$.updatedAtMs'))
                 FROM job_runs j JOIN cas_blob_locations b
                   ON b.sha256=json_extract(j.record,'$.execution.snapshotSha256')
                 WHERE j.namespace=?1 AND json_extract(j.record,'$.winningCandidateIndex') IS NOT NULL
                   AND json_extract(j.record,'$.candidateCapsuleIds['||json_extract(j.record,'$.winningCandidateIndex')||']')=?2
                 ORDER BY 4 DESC,1"
            )?;
    let rows = stmt.query_map(params![namespace.0, capsule.0], artifact_row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

impl StateEngine {
    pub fn capsule_snapshot_references(
        &self,
        namespace: &Namespace,
        capsule: &CapsuleId,
    ) -> Result<Vec<WorkspaceArtifactRef>, ControlError> {
        self.with_conn(|db| list_capsule_artifacts(db, namespace, capsule))
    }

    pub fn workspace_snapshot_reference(
        &self,
        namespace: &Namespace,
        id: &str,
    ) -> Result<WorkspaceArtifactRef, ControlError> {
        self.with_conn(|db| {
            let result = if let Some(job) = id.strip_prefix("winner_") {
                db.query_row(
                    "SELECT ?1,b.sha256,b.bytes,
                       COALESCE((SELECT json_extract(e.event,'$.timestampMs') FROM job_events e WHERE e.job_id=j.id
                         AND json_extract(e.event,'$.kind')='winnerArchived' ORDER BY e.seq DESC LIMIT 1),
                         json_extract(j.record,'$.updatedAtMs'))
                     FROM job_runs j JOIN cas_blob_locations b ON b.sha256=json_extract(j.record,'$.execution.snapshotSha256')
                     WHERE j.namespace=?2 AND j.id=?3",
                    params![id,namespace.0,job], artifact_row,
                ).optional()?
            } else {
                db.query_row(
                    "SELECT s.snapshot_id,s.sha256,b.bytes,s.recorded_at_ms
                     FROM workspace_snapshots s JOIN cas_blob_locations b USING(sha256)
                     WHERE s.namespace=? AND s.snapshot_id=? ORDER BY s.recorded_at_ms DESC LIMIT 1",
                    params![namespace.0,id], artifact_row,
                ).optional()?
            };
            result.ok_or_else(|| ControlError::NotFound(id.to_owned()))
        })
    }
}

impl ControlService {
    pub(crate) async fn publish_snapshot_reference(
        &self,
        namespace: Namespace,
        snapshot_id: String,
        sha256: String,
        source_capsule: Option<CapsuleId>,
    ) -> Result<(), ControlError> {
        self.propose(ControlCommand::RecordWorkspaceSnapshot {
            namespace,
            snapshot_id,
            sha256,
            source_capsule,
        })
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HttpAuthConfig, SnapshotUploadResponse};
    use std::sync::Arc;

    #[tokio::test]
    async fn published_reference_survives_restart_and_remains_namespace_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let original = b"archived content";
        let mut snapshot_id = String::new();
        for pass in 0..2 {
            let engine = StateEngine::open(
                &dir.path().join("control.db"),
                Arc::new(karyon_schema::SystemClock),
            )
            .unwrap();
            let service = ControlService::new(
                Arc::new(engine),
                karyon_broker::CapsuleTokenSigner::generate(),
            );
            let app = crate::KaryonServer::router_with_snapshots_dir(
                service,
                HttpAuthConfig::with_admin_token("test"),
                dir.path().join("snapshots"),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            if pass == 0 {
                let result: SnapshotUploadResponse = client
                    .post(format!("{base}/v1/snapshots/upload"))
                    .bearer_auth("test")
                    .header("x-karyon-namespace", "owner")
                    .body(original.as_slice())
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                snapshot_id = result.snapshot_id;
            }
            let url = format!("{base}/v1/snapshots/{snapshot_id}");
            let bytes = client
                .get(&url)
                .bearer_auth("test")
                .header("x-karyon-namespace", "owner")
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert_eq!(original.as_slice(), bytes.as_ref());
            let denied = client
                .get(&url)
                .bearer_auth("test")
                .header("x-karyon-namespace", "other")
                .send()
                .await
                .unwrap();
            assert_eq!(denied.status(), reqwest::StatusCode::NOT_FOUND);
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn oversized_archive_returns_an_error_without_interrupting_the_tunnel() {
        use crate::tunnel_hub::{read_framed_envelope_bounded, write_node_frame};
        use karyon_schema::NodeToControlFrame;
        let frame = NodeToControlFrame::ArchiveResult {
            request_id: "archive".into(),
            ok: true,
            error: None,
            tar_gz: vec![0xff; 2000],
        };
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        write_node_frame(&mut tx, &frame, 1024).await.unwrap();
        let pong = NodeToControlFrame::Pong {
            request_id: "ping".into(),
            sent_at_us: 1,
        };
        write_node_frame(&mut tx, &pong, 1024).await.unwrap();
        let result: NodeToControlFrame = read_framed_envelope_bounded(&mut rx, 1024)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(result, NodeToControlFrame::ArchiveResult {ok:false,tar_gz,error:Some(_),..} if tar_gz.is_empty())
        );
        let next: NodeToControlFrame = read_framed_envelope_bounded(&mut rx, 1024)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(next, NodeToControlFrame::Pong { .. }));
    }
}
