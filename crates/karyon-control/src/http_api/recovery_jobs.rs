use super::*;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RetryRequest {
    parent_capsule_id: Option<CapsuleId>,
}

pub(super) async fn retry(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    body: Option<Json<RetryRequest>>,
) -> Result<Json<JobRunRecord>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let original = state.service.workloads().get_job(&id, &caller.namespace)?;
    if let Some(template) = original
        .execution
        .submission
        .as_ref()
        .and_then(|input| input.template.as_ref())
    {
        let mut checked = template.clone();
        state.service.authorize_and_resolve_mounts(
            &mut checked,
            &caller.namespace,
            caller.is_admin,
        )?;
        if checked != *template {
            return Err(ControlError::Conflict(
                "original Job mount configuration has changed".into(),
            ));
        }
    }
    let parent = body.and_then(|Json(req)| req.parent_capsule_id);
    Ok(Json(
        state
            .service
            .retry_lost_job(caller.namespace, id, parent)
            .await?,
    ))
}
