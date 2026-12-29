use super::{
    CapsuleId, CapsulesApi, SdkError, SeedRetries, api_error, cluster_ws_connector,
    encode_path_segment, http_to_ws_base, is_retryable_status, retry_after,
};
use futures::{SinkExt, StreamExt};
use std::{io, sync::atomic::Ordering};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{Error, Message, client::IntoClientRequest},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

impl CapsulesApi<'_> {
    /// Open an interactive WebSocket PTY. Only the handshake can fail over.
    pub async fn open_pty(
        &self,
        capsule_id: &CapsuleId,
        command: &[&str],
        cols: u16,
        rows: u16,
    ) -> Result<PtySession, SdkError> {
        let mut query = vec![
            ("cols", cols.max(1).to_string()),
            ("rows", rows.max(1).to_string()),
        ];
        if !command.is_empty() {
            query.push(("cmd", serde_json::to_string(command)?));
        }
        self.open_socket(capsule_id, "pty", &query)
            .await
            .map(PtySession)
    }

    /// Open a raw TCP tunnel. Once connected, bytes are never replayed across seeds.
    pub async fn open_port_forward(
        &self,
        capsule_id: &CapsuleId,
        remote_port: u16,
    ) -> Result<PortForwardSession, SdkError> {
        if remote_port == 0 {
            return Err(bad_request("port must be >= 1"));
        }
        self.open_socket(
            capsule_id,
            "port-forward",
            &[("port", remote_port.to_string())],
        )
        .await
        .map(PortForwardSession)
    }

    async fn open_socket(
        &self,
        capsule_id: &CapsuleId,
        endpoint: &str,
        query: &[(&str, String)],
    ) -> Result<Socket, SdkError> {
        let client = self.client;
        let id = encode_path_segment(&capsule_id.0);
        let mut retries = SeedRetries::new(client);
        let mut timeout = client.timeout;
        loop {
            let base = http_to_ws_base(&client.base_urls[retries.idx]);
            let url = reqwest::Url::parse_with_params(
                &format!("{base}/v1/capsules/{id}/{endpoint}"),
                query,
            )
            .map_err(bad_request)?;
            let mut req = url.as_str().into_client_request().map_err(bad_request)?;
            let headers = req.headers_mut();
            headers.insert(
                "X-Karyon-Namespace",
                client.namespace.0.parse().map_err(bad_request)?,
            );
            if let Some(key) = &client.api_key {
                headers.insert(
                    "Authorization",
                    format!("Bearer {key}").parse().map_err(bad_request)?,
                );
            }
            if let Some(tp) = &client.traceparent {
                headers.insert(
                    karyon_schema::TRACEPARENT_HEADER,
                    tp.parse().map_err(bad_request)?,
                );
            }
            let connector = if url.scheme() == "wss" && !client.cluster_ca_certs_der.is_empty() {
                Some(cluster_ws_connector(&client.cluster_ca_certs_der)?)
            } else {
                None
            };
            let connect = connect_async_tls_with_config(req, None, false, connector);
            let result = tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| SdkError::Timeout(format!("{endpoint} WebSocket handshake")))?;
            let error = match result {
                Ok((ws, _)) => {
                    client.active_seed.store(retries.idx, Ordering::Relaxed);
                    return Ok(ws);
                }
                Err(Error::Http(response)) => {
                    let status = response.status();
                    let body = response.body().as_deref().unwrap_or_default();
                    let error = api_error(status, String::from_utf8_lossy(body).into_owned());
                    if !is_retryable_status(status) {
                        return Err(error);
                    }
                    retries.hint = retries.hint.max(retry_after(response.headers()));
                    error
                }
                Err(e) => SdkError::Api {
                    status: 503,
                    message: format!("{endpoint} WebSocket connect failed: {e}"),
                },
            };
            let Some(remaining) = retries.advance().await else {
                return Err(error);
            };
            timeout = remaining;
        }
    }
}

fn bad_request(reason: impl ToString) -> SdkError {
    SdkError::Api {
        status: 400,
        message: reason.to_string(),
    }
}

fn socket_error(error: Error) -> SdkError {
    SdkError::Io(io::Error::other(error))
}

async fn read(ws: &mut Socket, allow_text: bool) -> Option<Result<Vec<u8>, SdkError>> {
    while let Some(item) = ws.next().await {
        match item {
            Ok(Message::Binary(bytes)) => return Some(Ok(bytes.to_vec())),
            Ok(Message::Text(text)) if allow_text => return Some(Ok(text.as_bytes().to_vec())),
            Ok(Message::Text(_)) => {
                return Some(Err(SdkError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a binary port-forward frame",
                ))));
            }
            Ok(Message::Close(_)) => return None,
            Ok(_) => continue,
            Err(e) => return Some(Err(socket_error(e))),
        }
    }
    None
}

/// Live WebSocket PTY session returned by `client.capsules().open_pty(...)`.
pub struct PtySession(Socket);

impl PtySession {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), SdkError> {
        self.0
            .send(Message::Binary(bytes.to_vec().into()))
            .await
            .map_err(socket_error)
    }

    pub async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), SdkError> {
        let frame = serde_json::json!({ "type": "resize", "cols": cols, "rows": rows }).to_string();
        self.0
            .send(Message::Text(frame.into()))
            .await
            .map_err(socket_error)
    }

    pub async fn read(&mut self) -> Option<Result<Vec<u8>, SdkError>> {
        read(&mut self.0, true).await
    }

    pub async fn close(mut self) -> Result<(), SdkError> {
        let _ = self.0.close(None).await;
        Ok(())
    }
}

/// Raw TCP data carried in binary WebSocket frames.
pub struct PortForwardSession(Socket);

impl PortForwardSession {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), SdkError> {
        self.0
            .send(Message::Binary(bytes.to_vec().into()))
            .await
            .map_err(socket_error)
    }

    pub async fn read(&mut self) -> Option<Result<Vec<u8>, SdkError>> {
        read(&mut self.0, false).await
    }

    pub async fn close(mut self) -> Result<(), SdkError> {
        self.0.close(None).await.map_err(socket_error)
    }
}
