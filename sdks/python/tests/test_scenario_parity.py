from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from karyon import (
    AgentJobSpec,
    ApprovalRequest,
    AsyncKaryonClient,
    AuditChainCheckpoint,
    AuditListResponse,
    BudgetPoolSpec,
    BudgetPoolState,
    CandidateTurn,
    CandidateVerification,
    CapabilityGrant,
    ForkManyOutcome,
    ForkManyRequestParams,
    ForkOutcome,
    GovernanceAuditEvent,
    KaryonAPIError,
    KaryonClient,
    ParkedJobApproval,
    SubmitJobRequest,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "contract_fixtures.json"
FX = json.loads(FIXTURES.read_text(encoding="utf-8"))["scenarioParity"]


@pytest.fixture(params=["sync", "async"])
def invoke(request):
    """Check the same HTTP contract against each client, including any retry."""

    def call(expected, operation):
        cases = list(expected) if isinstance(expected, list) else [expected]

        def handler(req: httpx.Request) -> httpx.Response:
            assert cases, f"Unexpected request: {req.method} {req.url}"
            case = cases.pop(0)
            if "host" in case:
                assert req.url.host == case["host"]
            assert req.method == case["method"]
            assert req.url.raw_path.decode() == case["path"]
            assert req.headers["X-Karyon-Namespace"] == "team-sdk"
            assert req.headers.get("Idempotency-Key") == case.get("idempotencyKey")
            if "requestBody" in case:
                assert json.loads(req.content) == case["requestBody"]
            else:
                assert not req.content
            if case.get("disconnect"):
                raise httpx.ReadError("lost acknowledgement", request=req)
            return httpx.Response(case.get("responseStatus", 200), json=case["responseBody"])

        seeds = ["http://a.local", "http://b.local"]
        transport = httpx.MockTransport(handler)

        async def run():
            async with AsyncKaryonClient(seeds, "team-sdk", transport=transport) as client:
                return await operation(client)

        if request.param == "async":
            result = asyncio.run(run())
        else:
            with KaryonClient(seeds, "team-sdk", transport=transport) as client:
                result = operation(client)
        assert not cases, "Expected more requests"
        return result

    return call


def test_fork_many_retries_with_same_key_and_lists_labeled_children(invoke) -> None:
    fx = FX["forkMany"]
    params = ForkManyRequestParams.model_validate(fx["requestBody"])
    outcome = invoke(
        [{**fx, "host": "a.local", "responseStatus": 503}, {**fx, "host": "b.local"}],
        lambda c: c.fork_many_capsule(params.parent_id, fx["idempotencyKey"], params),
    )
    assert isinstance(outcome, ForkManyOutcome)
    assert outcome.sealed_generation_id == fx["responseBody"]["sealedGenerationId"]
    assert all(isinstance(child, ForkOutcome) and child.ready for child in outcome.children)
    records = invoke(
        {"method": "GET", "path": fx["listPath"], "responseBody": fx["capsuleRecords"]},
        lambda c: c.list_capsules(),
    )
    assert [r.capsule_id for r in records] == [child.child_id for child in outcome.children]
    assert [r.branch_label for r in records] == ["exp-0", "exp-1"]


@pytest.mark.parametrize("typed", [True, False], ids=["model", "dict"])
def test_issue_and_revoke_grant_with_empty_responses(invoke, typed) -> None:
    fx = FX["grants"]
    body = fx["requestBody"]
    grant = CapabilityGrant.model_validate(body) if typed else body
    assert invoke(fx, lambda c: c.issue_grant(body["capsuleId"], grant)) is None
    assert invoke(
        fx["revoke"], lambda c: c.revoke_grant(body["capsuleId"], body["grantId"])
    ) is None


@pytest.mark.parametrize("typed", [True, False], ids=["model", "dict"])
def test_create_and_get_budget_pool(invoke, typed) -> None:
    fx = FX["budgetPools"]
    spec = BudgetPoolSpec.model_validate(fx["requestBody"]) if typed else fx["requestBody"]
    created = invoke(fx, lambda c: c.create_budget_pool(spec))
    assert isinstance(created, BudgetPoolState)
    assert created.max_cost_micro_usd == fx["requestBody"]["maxCostMicroUsd"]
    pool = invoke(fx["get"], lambda c: c.get_budget_pool(created.pool_id))
    assert isinstance(pool, BudgetPoolState)
    assert pool.available_micro_usd == created.max_cost_micro_usd
    assert pool.pending_unknown_micro_usd == 0
    assert pool.pending_unknown_spends == pool.active_slices == []


@pytest.mark.parametrize(
    "failure",
    [{"responseStatus": 503}, {"disconnect": True}, {"responseStatus": 200}],
    ids=["503", "disconnect", "incomplete-ack"],
)
def test_budget_pool_lost_acknowledgement_uses_get_only(invoke, failure) -> None:
    fx = FX["budgetPools"]
    post = {**fx, **failure, "responseBody": {"error": "unknown", "safeToRetry": False}}

    def create(client):
        return client.create_budget_pool(fx["requestBody"])

    pool = invoke([post, fx["get"]], create)
    assert pool.pool_id == fx["requestBody"]["poolId"]
    mismatched = {**fx["get"]["responseBody"], "pricingVersion": "different"}
    with pytest.raises(KaryonAPIError) as conflict:
        invoke([post, {**fx["get"], "responseBody": mismatched}], create)
    assert conflict.value.status_code == 409
    missing = {**fx["get"], "responseStatus": 404, "responseBody": {"error": "not found"}}
    with pytest.raises(KaryonAPIError, match="outcome unknown") as unknown:
        invoke([post, missing], create)
    assert unknown.value.status_code == 503


def test_budget_pool_rejection_is_final(invoke) -> None:
    fx = FX["budgetPools"]
    rejected = {**fx, "responseStatus": 403, "responseBody": {"error": "forbidden"}}
    with pytest.raises(KaryonAPIError) as denied:
        invoke(rejected, lambda c: c.create_budget_pool(fx["requestBody"]))
    assert denied.value.status_code == 403


def test_list_approve_and_deny_approvals(invoke) -> None:
    deny = FX["approvalEvents"]["deny"]
    pending = {**deny["responseBody"], "approvalId": "approval_1", "status": "PENDING"}
    job_id = FX["matrixJob"]["responseBody"]["jobId"]
    parked = {"request": pending, "jobId": job_id, "epoch": 1}
    listing = {"method": "GET", "path": f"/v1/approvals?jobId={job_id}", "responseBody": [parked]}
    [item] = invoke(listing, lambda c: c.list_approvals(job_id=job_id))
    assert isinstance(item, ParkedJobApproval)
    assert isinstance(item.request, ApprovalRequest)
    assert item.job_id == job_id and item.request.status == "PENDING"

    grant = {**FX["grants"]["requestBody"], "expiresAtMs": 1700000060000}
    approve = {
        "method": "POST",
        "path": "/v1/approvals/approval_1/approve",
        "requestBody": {"scopeOverride": grant["scope"], "expiresAtMs": grant["expiresAtMs"]},
        "responseBody": {"approval": {**pending, "status": "APPROVED"}, "grant": grant},
    }
    issued = invoke(
        approve,
        lambda c: c.approve_approval(
            item.request.approval_id,
            scope_override=grant["scope"],
            expires_at_ms=grant["expiresAtMs"],
        ),
    )
    assert isinstance(issued, CapabilityGrant)
    assert issued.expires_at_ms == grant["expiresAtMs"]
    scoped = {**approve, "requestBody": {"scopeOverride": pending["scope"]}}
    assert invoke(
        scoped, lambda c: c.approve_scoped(item.request.approval_id, pending["scope"])
    ) == issued
    denied = invoke(deny, lambda c: c.deny_approval(deny["responseBody"]["approvalId"]))
    assert isinstance(denied, ApprovalRequest)
    assert denied.status == "DENIED"


def test_list_audit_events_and_checkpoint(invoke) -> None:
    fx = FX["audit"]
    page = invoke(fx, lambda c: c.list_audit_events(after_seq=0, limit=200))
    assert isinstance(page, AuditListResponse)
    assert page.chain_valid and page.checkpoint is None
    first, last = page.events
    assert isinstance(first, GovernanceAuditEvent)
    assert first.entry_hash == last.prev_hash and last.entry_hash == page.head_hash
    checkpoint = {
        "archivedThroughSeq": first.seq,
        "checkpointHash": first.entry_hash,
        "archivedAtMs": first.timestamp_ms,
    }
    body = fx["responseBody"]
    archived = {
        "method": "GET",
        "path": "/v1/audit?verify=false",
        "responseBody": {**body, "events": body["events"][1:], "checkpoint": checkpoint},
    }
    resumed = invoke(archived, lambda c: c.list_audit_events(verify=False))
    assert isinstance(resumed.checkpoint, AuditChainCheckpoint)
    assert resumed.checkpoint.checkpoint_hash == resumed.events[0].prev_hash


def test_submit_and_get_matrix_job(invoke) -> None:
    fx = FX["matrixJob"]
    req = SubmitJobRequest.model_validate(fx["requestBody"])
    assert all(isinstance(turn, CandidateTurn) for turn in req.candidate_turns)
    submitted = invoke(fx, lambda c: c.submit_job(req, fx["idempotencyKey"]))
    get = {"method": "GET", "path": "/v1/jobs/job_matrix_1", "responseBody": fx["responseBody"]}
    job = invoke(get, lambda c: c.get_job(submitted.job_id))
    assert job.winning_candidate_index == 1
    results = fx["responseBody"]["verifications"]
    for verification, expected in zip(job.verifications, results, strict=True):
        assert isinstance(verification, CandidateVerification)
        assert verification.label == req.candidate_turns[verification.candidate_index].label
        assert verification.score == expected["score"]
        assert verification.metrics == expected["metrics"]
        assert verification.spent_micro_usd == expected["spentMicroUsd"]


def test_submit_job_keeps_in_place_edits_to_default_collections(invoke) -> None:
    fx = FX["matrixJob"]
    req = SubmitJobRequest(spec=AgentJobSpec(verify_command=["test"]))
    req.spec.protected_test_paths.append("tests")
    req.baseline_files["tests/check.sh"] = "test -f answer.txt"
    req.candidate_turns.extend([CandidateTurn(prompt="Try A"), CandidateTurn(prompt="Try B")])
    expected = {
        "spec": {"verifyCommand": ["test"], "protectedTestPaths": ["tests"]},
        "candidateCount": 2,
        "sharedBudgetMicroUsd": 5_000_000,
        "baselineFiles": {"tests/check.sh": "test -f answer.txt"},
        "candidateTurns": [{"prompt": "Try A"}, {"prompt": "Try B"}],
    }
    invoke({**fx, "requestBody": expected}, lambda c: c.submit_job(req, fx["idempotencyKey"]))


def test_pre_matrix_candidate_defaults() -> None:
    turn = CandidateTurn(prompt="Run the tests")
    assert turn.label is turn.driver is turn.model is turn.args is None
    result = FX["matrixJob"]["responseBody"]["verifications"][0]
    optional = {"label", "score", "metrics", "spentMicroUsd"}
    legacy = CandidateVerification.model_validate(
        {k: v for k, v in result.items() if k not in optional}
    )
    assert legacy.label is legacy.score is None
    assert legacy.metrics == {} and legacy.spent_micro_usd == 0
