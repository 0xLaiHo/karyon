import assert from "node:assert/strict";
import fs from "node:fs";
import test, { type TestContext } from "node:test";
import {
  BudgetPoolOutcomeUnknown, KaryonClient,
  type ApprovalEvent, type ApprovalRequest, type BudgetPoolSpec, type CapabilityGrant,
  type ForkManyRequestParams, type GrantScope, type SubmitJobRequest,
} from "../src/index.ts";

const { forkMany, approvalEvents, grants, budgetPools, audit, matrixJob } = JSON.parse(
  fs.readFileSync(new URL("../../fixtures/contract_fixtures.json", import.meta.url), "utf8"),
).scenarioParity;
const namespace = "team-sdk";
const baseUrls = ["http://first", "http://second"];

interface Example {
  method: string;
  path: string;
  idempotencyKey?: string;
  requestBody?: unknown;
  responseStatus?: number;
  responseBody: unknown;
}

function replay(t: TestContext, ...examples: Example[]) {
  t.after(() => assert.equal(examples.length, 0, "unused fixture responses"));
  return new KaryonClient({
    baseUrl: baseUrls[0], namespace, failoverBudgetMs: 0,
    fetchImpl: async (url, init) => {
      const example = examples.shift();
      assert.ok(example, "unexpected request");
      assert.equal(String(url), baseUrls[0] + example.path);
      assert.equal(init?.method, example.method);
      const headers = new Headers(init.headers);
      assert.equal(headers.get("X-Karyon-Namespace"), namespace);
      assert.equal(headers.get("Idempotency-Key"), example.idempotencyKey ?? null);
      if (example.requestBody !== undefined) {
        assert.equal(headers.get("Content-Type"), "application/json");
        assert.deepEqual(JSON.parse(String(init.body)), example.requestBody);
      } else {
        assert.equal(init.body, undefined);
      }
      const status = example.responseStatus ?? 200;
      return example.responseBody === null
        ? new Response(null, { status })
        : Response.json(example.responseBody, { status });
    },
  });
}

test("fork-many sends a stable key and returns the labeled capsule lineage", async (t) => {
  const client = replay(t, forkMany, {
    method: "GET", path: forkMany.listPath, responseBody: forkMany.capsuleRecords,
  });
  const params: ForkManyRequestParams = forkMany.requestBody;
  const result = await client.capsules.forkManyWithKey(params.parentId, forkMany.idempotencyKey, params);
  const records = await client.capsules.list();
  assert.equal(result.children.length, params.count);
  assert.deepEqual(result, forkMany.responseBody);
  assert.equal(records.length, params.count);
  for (const [i, record] of records.entries()) {
    assert.equal(record.capsuleId, result.children[i].childId);
    assert.equal(record.parentId, params.parentId);
    assert.equal(record.budgetPoolId, result.budgetPoolId);
    assert.equal(record.branchLabel, params.label + "-" + i);
  }
});

test("only the keyed fork can be retried after ambiguous writes", async () => {
  const attempts: string[] = [];
  const client = new KaryonClient({
    baseUrls, namespace,
    fetchImpl: async (url, init) => {
      attempts.push(String(url));
      if (String(url).endsWith("/fork-many")) {
        assert.equal(new Headers(init?.headers).get("Idempotency-Key"), forkMany.idempotencyKey);
        assert.deepEqual(JSON.parse(String(init?.body)), forkMany.requestBody);
      }
      return String(url).startsWith(baseUrls[0])
        ? new Response(null, { status: 503 })
        : Response.json(forkMany.responseBody);
    },
  });
  const grant: CapabilityGrant = grants.requestBody;
  const { capsuleId, capabilityId, scope, grantId } = grant;
  await assert.rejects(client.approvals.park(capsuleId, capabilityId, scope), { status: 503 });
  await assert.rejects(client.approvals.approve("approval_1"), { status: 503 });
  await assert.rejects(client.approvals.deny("approval_2"), { status: 503 });
  await assert.rejects(client.capsules.issueGrant(capsuleId, grant), { status: 503 });
  await assert.rejects(client.capsules.revokeGrant(capsuleId, grantId), { status: 503 });
  assert.equal(attempts.length, 5);
  const result = await client.capsules.forkManyWithKey(
    forkMany.requestBody.parentId, forkMany.idempotencyKey, forkMany.requestBody,
  );
  assert.deepEqual(result, forkMany.responseBody);
  assert.deepEqual(attempts.slice(5), baseUrls.map((base) => base + forkMany.path));
  assert.equal(client.baseUrl, baseUrls[1]);
});

test("grant mutations accept empty 201 and 204 responses and escape path segments", async (t) => {
  const client = replay(t, grants, grants.revoke, {
    ...grants.revoke, path: "/v1/capsules/cap%2Fa/grants/g%3F%23/revoke",
  });
  const grant: CapabilityGrant = grants.requestBody;
  assert.equal(await client.capsules.issueGrant(grant.capsuleId, grant), undefined);
  assert.equal(await client.capsules.revokeGrant(grant.capsuleId, grant.grantId), undefined);
  await client.capsules.revokeGrant("cap/a", "g?#");
});

test("park, list, approve and deny use the Control approval shapes", async (t) => {
  const { deny } = approvalEvents;
  const pending: ApprovalRequest = { ...deny.responseBody, approvalId: "approval/1", status: "PENDING" };
  const { capsuleId, capabilityId, scope, approvalId } = pending;
  const jobId = "job/1?";
  const parked = { request: pending, jobId, epoch: 1 };
  const grant: CapabilityGrant = grants.requestBody;
  const result = { approval: { ...pending, status: "APPROVED" }, grant };
  const park = {
    method: "POST", path: "/v1/approvals", requestBody: { capsuleId, capabilityId, scope, jobId },
    responseStatus: 202, responseBody: pending,
  };
  const approve = {
    method: "POST", path: "/v1/approvals/approval%2F1/approve", responseBody: result,
    requestBody: { scopeOverride: null },
  };
  const scopeOverride: GrantScope = { kind: "generic", resource: "ops", actions: ["ack"] };
  const options = { scopeOverride, expiresAtMs: 1700000001011 };
  const client = replay(t, park,
    { ...park, requestBody: { ...park.requestBody, jobId: null } },
    { method: "GET", path: "/v1/approvals?jobId=job%2F1%3F", responseBody: [parked] },
    { method: "GET", path: "/v1/approvals", responseBody: [parked] },
    { ...approve, requestBody: options }, approve,
    { ...approve, requestBody: { scopeOverride } }, deny,
  );
  const api = client.approvals;
  assert.deepEqual(await api.park(capsuleId, capabilityId, scope, jobId), pending);
  assert.deepEqual(await api.park(capsuleId, capabilityId, scope), pending);
  assert.deepEqual((await api.list(jobId))[0].request, pending);
  assert.deepEqual(await api.list(), [parked]);
  assert.deepEqual(await api.approve(approvalId, options), grant);
  assert.deepEqual(await api.approve(approvalId), grant);
  assert.deepEqual(await api.approveScoped(approvalId, scopeOverride), result);
  assert.deepEqual(await api.deny(deny.responseBody.approvalId), deny.responseBody);
});

test("pool creation and detailed reads retain the existing budgets.getPool API", async (t) => {
  const client = replay(t, budgetPools, budgetPools.get, budgetPools.get);
  const spec: BudgetPoolSpec = budgetPools.requestBody;
  assert.deepEqual(await client.budgetPools.create(spec), budgetPools.responseBody);
  const pool = await client.budgetPools.get(spec.poolId);
  assert.equal(pool.availableMicroUsd, spec.maxCostMicroUsd);
  assert.deepEqual(pool, budgetPools.get.responseBody);
  assert.deepEqual(await client.budgets.getPool(spec.poolId), pool);
});

test("a lost pool acknowledgment is reconciled by ID, without repeating creation", async () => {
  const calls: string[] = [];
  const spec: BudgetPoolSpec = { ...budgetPools.requestBody, poolId: "pool/1?#" };
  const stored = { ...budgetPools.get.responseBody, ...spec };
  const client = new KaryonClient({
    baseUrls, namespace,
    fetchImpl: async (url, init) => {
      calls.push(init?.method + " " + url);
      if (init?.method === "POST") throw new TypeError("connection reset");
      if (String(url).startsWith(baseUrls[0])) return new Response(null, { status: 503 });
      return Response.json(stored);
    },
  });
  const pending = client.budgetPools.create(spec);
  // Reusing the caller's object must not change the recovery lookup or receipt checks.
  spec.poolId = "another";
  spec.maxCostMicroUsd = 1;
  assert.deepEqual(await pending, stored);
  assert.deepEqual(calls, [
    "POST http://first/v1/budget-pools",
    "GET http://first/v1/budget-pools/pool%2F1%3F%23",
    "GET http://second/v1/budget-pools/pool%2F1%3F%23",
  ]);
});

test("pool creation distinguishes unknown outcomes, conflicts and rejected writes", async (t) => {
  const lost = { ...budgetPools, responseStatus: 504, responseBody: { error: "lost ack" } };
  const state = budgetPools.get.responseBody;
  const client = replay(t,
    lost, { ...budgetPools.get, responseStatus: 404 },
    lost, { ...budgetPools.get, responseBody: { ...state, namespace: "different" } },
    lost, { ...budgetPools.get, responseBody: { ...state, pricingVersion: "different" } },
    { ...budgetPools, responseStatus: 403 },
  );
  const create = () => client.budgetPools.create(budgetPools.requestBody);
  await assert.rejects(create(), BudgetPoolOutcomeUnknown);
  await assert.rejects(create(), BudgetPoolOutcomeUnknown);
  await assert.rejects(create(), { status: 409 });
  await assert.rejects(create(), { status: 403 });
});

test("audit pagination uses after_seq and preserves explicit false and omitted options", async (t) => {
  const client = replay(t, audit,
    { ...audit, path: "/v1/audit?verify=false" },
    { ...audit, path: "/v1/audit" },
  );
  const page = await client.audit.list({ afterSeq: 0, limit: 200 });
  assert.equal(page.events.at(-1)?.entryHash, page.headHash);
  assert.deepEqual(page, audit.responseBody);
  await client.audit.list({ verify: false });
  await client.audit.list();
});

test("matrix jobs preserve candidate overrides and scored verifications", async (t) => {
  const client = replay(t, matrixJob, {
    method: "GET", path: "/v1/jobs/job_matrix_1", responseBody: matrixJob.responseBody,
  });
  const input: SubmitJobRequest = matrixJob.requestBody;
  const job = await client.jobs.submitWithKey(input, matrixJob.idempotencyKey);
  assert.deepEqual(job.verifications, matrixJob.responseBody.verifications);
  assert.ok(job.winningCandidateIndex !== null);
  const best = job.verifications?.[job.winningCandidateIndex];
  assert.ok(best);
  assert.equal(best.label, input.candidateTurns?.[1].label);
  assert.equal(best.score, 0.95);
  assert.equal(best.metrics?.coverage, 0.96);
  assert.equal(best.spentMicroUsd, 3750);
  assert.deepEqual(await client.jobs.get(job.jobId), job);
});

const rawApprovalStream: string = approvalEvents.rawStream;
const [parkedFrame, approvedFrame] = rawApprovalStream.split("\n\n");

test("finite approval SSE reads the fixture from an exclusive cursor and forwards cancellation", async () => {
  const { signal } = new AbortController();
  const client = new KaryonClient({
    baseUrl: baseUrls[0], namespace, failoverBudgetMs: 0,
    fetchImpl: async (url, init) => {
      assert.equal(String(url), "http://first/v1/approvals/events");
      assert.equal(init?.method, approvalEvents.method);
      assert.equal(init?.signal, signal);
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("Accept"), "text/event-stream");
      assert.equal(headers.get("Last-Event-ID"), "1");
      return new Response(approvedFrame + "\n\n");
    },
  });
  const events: ApprovalEvent[] = [];
  for await (const event of client.approvals.streamEvents(1, signal)) events.push(event);
  assert.equal(events.length, 1);
  assert.equal(events[0].status, "APPROVED");
  assert.equal(events[0].detail.grantId, "grant_approved");
});

test("approval SSE resumes across seeds from the last complete decision and skips replay", async () => {
  const requests: Array<[string, string | null]> = [];
  let cancelled = false;
  const client = new KaryonClient({
    baseUrls, namespace,
    fetchImpl: async (url, init) => {
      const headers = new Headers(init?.headers);
      assert.equal(init?.method, approvalEvents.method);
      assert.equal(headers.get("Accept"), "text/event-stream");
      requests.push([String(url), headers.get("Last-Event-ID")]);
      if (requests.length === 1) {
        return new Response(parkedFrame + "\n\n" + approvedFrame.slice(0, -10));
      }
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(rawApprovalStream));
        },
        cancel() { cancelled = true; },
      }));
    },
  });
  const events: ApprovalEvent[] = [];
  for await (const event of client.approvals.streamEventsLive(approvalEvents.afterSeq, {
    reconnectDelayMs: 0, maxReconnects: 1,
  })) {
    events.push(event);
    if (events.length === 2) break;
  }
  assert.deepEqual(events.map((event) => [event.seq, event.kind, event.approvalId]), [
    [1, "approvalParked", "approval_1"], [2, "approvalApproved", "approval_1"],
  ]);
  assert.deepEqual(requests, [
    [baseUrls[0] + approvalEvents.path, "0"], [baseUrls[1] + approvalEvents.path, "1"],
  ]);
  assert.equal(client.baseUrl, baseUrls[1]);
  assert.equal(cancelled, true);
});

test("a broken approval stream keeps a healthy seed promoted by a concurrent request", async () => {
  const urls: string[] = [];
  const client = new KaryonClient({
    baseUrls, namespace,
    fetchImpl: async (url) => {
      urls.push(String(url));
      if (urls.length === 1) {
        return new Response(new ReadableStream<Uint8Array>({
          start(controller) { controller.enqueue(new TextEncoder().encode(parkedFrame + "\n\n")); },
          pull(controller) { controller.error(new TypeError("connection reset")); },
        }));
      }
      if (String(url).endsWith("/approvals")) {
        return String(url).startsWith(baseUrls[0]) ? new Response(null, { status: 503 }) : Response.json([]);
      }
      return new Response(approvedFrame + "\n\n");
    },
  });
  const stream = client.approvals.streamEventsLive(0, { reconnectDelayMs: 0, maxReconnects: 1 });
  assert.equal((await stream.next()).value?.seq, 1);
  await client.approvals.list();
  assert.equal(client.baseUrl, baseUrls[1]);
  assert.equal((await stream.next()).value?.seq, 2);
  await stream.return();
  assert.equal(urls.at(-1), baseUrls[1] + approvalEvents.path);
});

test("an approval eviction marker triggers replay without advancing the cursor", async () => {
  const cursors: Array<string | null> = [];
  const client = new KaryonClient({
    baseUrl: baseUrls[0], namespace,
    fetchImpl: async (_, init) => {
      cursors.push(new Headers(init?.headers).get("Last-Event-ID"));
      if (cursors.length === 1) return new Response('id: 10\nevent: evictionGap\ndata: {"seq":10}\n\n');
      return new Response(approvedFrame + "\n\n");
    },
  });
  const stream = client.approvals.streamEventsLive(1, { reconnectDelayMs: 0, maxReconnects: 1 });
  const next = await stream.next();
  assert.equal(next.value?.seq, 2);
  await stream.return();
  assert.deepEqual(cursors, ["1", "1"]);
});

test("approval streams stop on cancellation, malformed data or exhausted setup retries", async () => {
  const controller = new AbortController();
  let attempts = 0;
  const client = new KaryonClient({
    baseUrls, namespace, failoverBudgetMs: 0,
    fetchImpl: async () => {
      attempts++;
      if (attempts === 1) return new Response(rawApprovalStream);
      if (attempts === 2) return new Response("data: malformed\n\n");
      return new Response(null, { status: 503 });
    },
  });
  const stream = client.approvals.streamEventsLive(0, { signal: controller.signal });
  assert.equal((await stream.next()).value?.seq, 1);
  controller.abort();
  assert.equal((await stream.next()).done, true);
  await assert.rejects(client.approvals.streamEventsLive().next(), SyntaxError);
  await assert.rejects(client.approvals.streamEventsLive().next(), { status: 503 });
  assert.equal(attempts, 3);
});
