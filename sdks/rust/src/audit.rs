use super::{
    AuditChainCheckpoint, GovernanceAuditEvent, KaryonClient, SdkError,
    verify_audit_chain_from_checkpoint,
};
use karyon_control::GENESIS_AUDIT_HASH;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditListResponse {
    pub events: Vec<GovernanceAuditEvent>,
    pub checkpoint: Option<AuditChainCheckpoint>,
    pub chain_valid: bool,
    pub head_hash: Option<String>,
    pub chain_error: Option<String>,
}

impl AuditListResponse {
    /// Independently verify a contiguous prefix starting at genesis or the archive checkpoint.
    /// The server's head hash may cover more events than this page.
    pub fn verify(&self) -> Result<(), String> {
        self.verify_from(self.checkpoint.as_ref())
    }

    fn verify_from(&self, anchor: Option<&AuditChainCheckpoint>) -> Result<(), String> {
        if self.events.windows(2).any(|pair| pair[0].seq == u64::MAX) {
            return Err("audit sequence overflow".into());
        }
        verify_audit_chain_from_checkpoint(&self.events, anchor)
    }
}

pub struct AuditApi<'a> {
    pub(crate) client: &'a KaryonClient,
}

impl AuditApi<'_> {
    pub async fn list(
        &self,
        after_seq: Option<u64>,
        limit: Option<usize>,
    ) -> Result<AuditListResponse, SdkError> {
        self.fetch_page(after_seq, limit, None).await
    }

    async fn fetch_page(
        &self,
        after_seq: Option<u64>,
        limit: Option<usize>,
        verify: Option<bool>,
    ) -> Result<AuditListResponse, SdkError> {
        #[derive(Serialize)]
        struct Query {
            after_seq: Option<u64>,
            limit: Option<usize>,
            verify: Option<bool>,
        }
        let query = Query {
            after_seq,
            limit,
            verify,
        };
        let response = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/audit"))
                    .query(&query)
            })
            .await?;
        Ok(response.json().await?)
    }

    /// Verify the entire retained chain locally, returning its head hash. Requires
    /// visibility of every namespace represented in the global chain.
    pub async fn verify(&self) -> Result<String, SdkError> {
        let mut cursor = 0;
        let mut checkpoint = None;
        let mut anchor = None;
        loop {
            let page = self
                .fetch_page(Some(cursor), Some(1000), Some(false))
                .await?;
            if cursor == 0 {
                checkpoint = page.checkpoint.clone();
                anchor = checkpoint.clone();
            } else if page.checkpoint != checkpoint {
                return Err(invalid_chain("audit checkpoint changed during pagination"));
            }
            page.verify_from(anchor.as_ref()).map_err(invalid_chain)?;
            let Some(last) = page.events.last() else {
                return Ok(
                    anchor.map_or_else(|| GENESIS_AUDIT_HASH.to_owned(), |cp| cp.checkpoint_hash)
                );
            };
            // Retain only the verified boundary between pages, never trust a
            // server-provided head hash to anchor the next page.
            cursor = last.seq;
            anchor = Some(AuditChainCheckpoint {
                archived_through_seq: cursor,
                checkpoint_hash: last.entry_hash.clone(),
                archived_at_ms: last.timestamp_ms,
                archive_cutpoint_id: None,
            });
        }
    }
}

fn invalid_chain(message: impl Into<String>) -> SdkError {
    SdkError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.into(),
    ))
}
