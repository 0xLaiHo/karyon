use super::{
    ApprovalEvent, ApprovalsApi, CapsuleId, CapsulesApi, JobEvent, JobsApi, KaryonClient,
    KaryonEvent, SdkError, encode_path_segment,
};
use futures::StreamExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{sync::atomic::Ordering, time::Duration};
use tokio::sync::mpsc;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Parses an RFC/WHATWG Server-Sent Events (`text/event-stream`) payload into discrete `SseFrame`s.
pub fn parse_sse_frames(raw: &str) -> Vec<SseFrame> {
    let mut frames = Vec::new();
    let mut id: Option<String> = None;
    let mut event: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if id.is_some() || event.is_some() || !data_lines.is_empty() {
                frames.push(SseFrame {
                    id: id.take(),
                    event: event.take(),
                    data: data_lines.join("\n"),
                });
                data_lines.clear();
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(v) = line.strip_prefix("id:") {
            id = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("data:") {
            data_lines.push(v.trim_start().to_owned());
        }
    }
    if id.is_some() || event.is_some() || !data_lines.is_empty() {
        frames.push(SseFrame {
            id,
            event,
            data: data_lines.join("\n"),
        });
    }
    frames
}

impl JobsApi<'_> {
    pub async fn events_since(
        &self,
        job_id: &str,
        after_seq: u64,
    ) -> Result<Vec<JobEvent>, SdkError> {
        let id = encode_path_segment(job_id);
        self.client
            .events_since(&format!("/v1/jobs/{id}/events"), after_seq)
            .await
    }
}

impl CapsulesApi<'_> {
    pub async fn events_since(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> Result<Vec<KaryonEvent>, SdkError> {
        let id = encode_path_segment(&capsule_id.0);
        self.client
            .events_since(&format!("/v1/capsules/{id}/events"), after_seq)
            .await
    }

    /// Follow capsule events with automatic Last-Event-ID resume across seeds.
    pub fn stream_events_ha(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> mpsc::Receiver<Result<KaryonEvent, SdkError>> {
        let id = encode_path_segment(&capsule_id.0);
        self.client
            .follow_events(format!("/v1/capsules/{id}/events"), after_seq)
    }
}

impl ApprovalsApi<'_> {
    pub async fn events_since(&self, after_seq: u64) -> Result<Vec<ApprovalEvent>, SdkError> {
        self.client
            .events_since("/v1/approvals/events", after_seq)
            .await
    }

    /// Follow approval transitions from the exclusive cursor. Dropping the receiver
    /// cancels both a pending connection and an idle stream.
    pub fn stream_events_live(
        &self,
        after_seq: u64,
    ) -> mpsc::Receiver<Result<ApprovalEvent, SdkError>> {
        self.client
            .follow_events("/v1/approvals/events".into(), after_seq)
    }
}

trait LiveEvent: DeserializeOwned + Send + 'static {
    const REPLAY_GAPS: bool;
    fn sequence(&self) -> u64;
}

impl LiveEvent for KaryonEvent {
    // The capsule event type can surface evictionGap directly.
    const REPLAY_GAPS: bool = false;
    fn sequence(&self) -> u64 {
        self.seq
    }
}

impl LiveEvent for ApprovalEvent {
    // Approval transitions are durable. Reconnect from the last delivered
    // event to recover evictions instead of advancing past missing decisions.
    const REPLAY_GAPS: bool = true;
    fn sequence(&self) -> u64 {
        self.seq
    }
}

impl KaryonClient {
    async fn events_since<T: DeserializeOwned>(
        &self,
        path: &str,
        after_seq: u64,
    ) -> Result<Vec<T>, SdkError> {
        let response = self
            .send_with_failover(true, |base| {
                self.http
                    .get(format!("{base}{path}"))
                    .header("Last-Event-ID", after_seq)
            })
            .await?;
        parse_sse_frames(&response.text().await?)
            .into_iter()
            .filter(|frame| !frame.data.trim().is_empty())
            .map(|frame| serde_json::from_str(&frame.data).map_err(SdkError::from))
            .collect()
    }

    fn follow_events<T: LiveEvent>(
        &self,
        path: String,
        after_seq: u64,
    ) -> mpsc::Receiver<Result<T, SdkError>> {
        let (tx, rx) = mpsc::channel(256);
        let client = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = tx.closed() => {}
                result = client.run_stream(&path, after_seq, &tx) => {
                    if let Err(error) = result {
                        let _ = tx.send(Err(error)).await;
                    }
                }
            }
        });
        rx
    }

    async fn run_stream<T: LiveEvent>(
        &self,
        path: &str,
        mut cursor: u64,
        tx: &mpsc::Sender<Result<T, SdkError>>,
    ) -> Result<(), SdkError> {
        loop {
            let (idx, response) = self
                .send_to_seeds(true, |base| {
                    self.apply_headers(
                        self.http
                            .get(format!("{base}{path}?follow=true"))
                            .header("Last-Event-ID", cursor),
                    )
                })
                .await?;
            let mut stream = response.bytes_stream();
            let mut buf = Vec::new();
            let mut interrupted = false;
            'read: while let Some(chunk) = stream.next().await {
                let Ok(bytes) = chunk else {
                    interrupted = true;
                    break;
                };
                // HTTP chunks may split a UTF-8 codepoint or a CRLF delimiter.
                for part in bytes.split_inclusive(|&b| b == b'\n') {
                    buf.extend_from_slice(part);
                    if !buf.ends_with(b"\n\n") && !buf.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let raw = std::str::from_utf8(&buf)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    for frame in parse_sse_frames(raw) {
                        if T::REPLAY_GAPS && frame.event.as_deref() == Some("evictionGap") {
                            interrupted = true;
                            break 'read;
                        }
                        if frame.data.trim().is_empty() {
                            continue;
                        }
                        let event = match serde_json::from_str::<T>(&frame.data) {
                            Ok(event) => event,
                            // Capsule streams have always surfaced malformed frames
                            // (including short eviction markers) without closing.
                            Err(error) if !T::REPLAY_GAPS => {
                                if let Some(id) = frame.id.and_then(|s| s.parse::<u64>().ok()) {
                                    cursor = cursor.max(id);
                                }
                                if tx.send(Err(SdkError::Json(error))).await.is_err() {
                                    return Ok(());
                                }
                                continue;
                            }
                            Err(error) => return Err(error.into()),
                        };
                        let seq = event.sequence();
                        if seq <= cursor {
                            continue;
                        }
                        if tx.send(Ok(event)).await.is_err() {
                            return Ok(());
                        }
                        cursor = seq;
                    }
                    buf.clear();
                }
            }

            if self.base_urls.len() > 1 {
                let _ = self.active_seed.compare_exchange(
                    idx,
                    (idx + 1) % self.base_urls.len(),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            } else if !interrupted && !T::REPLAY_GAPS {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use karyon_schema::{Epoch, KaryonAgentEvent, KaryonEventPayload, Namespace};

    #[tokio::test]
    async fn short_capsule_eviction_marker_does_not_end_the_stream() {
        let namespace = Namespace::new("team");
        let capsule_id = CapsuleId::new("cap");
        let next = KaryonEvent {
            seq: 2,
            namespace: namespace.clone(),
            capsule_id: capsule_id.clone(),
            epoch: Epoch(1),
            timestamp_ms: 1000,
            payload: KaryonEventPayload::Agent(KaryonAgentEvent::OutputText {
                text: "resumed".into(),
            }),
        };
        let marker = serde_json::json!({
            "seq": 1,
            "payload": {"type": "evictionGap", "dropped_before_seq": 1, "dropped_count": 1}
        });
        let data = serde_json::to_string(&next).unwrap();
        let app = Router::new().route(
            "/v1/capsules/cap/events",
            get(move || async move {
                format!("id: 1\nevent: evictionGap\ndata: {marker}\n\nid: 2\ndata: {data}\n\n")
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = KaryonClient::new(url, None, namespace).unwrap();
        let mut events = client.capsules().stream_events_ha(&capsule_id, 0);
        assert!(matches!(events.recv().await, Some(Err(SdkError::Json(_)))));
        assert_eq!(events.recv().await.unwrap().unwrap(), next);
        server.abort();
    }
}
