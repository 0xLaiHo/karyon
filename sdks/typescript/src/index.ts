import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { Readable, Transform, promises as streams } from "node:stream";
import type { Writable } from "node:stream";
import timers from "node:timers";
import zlib from "node:zlib";
import { dialWebSocket, PortForwardSession, PtySession, WebSocketUpgradeError } from "./pty.ts";
import type { OpenPtyOptions, SessionConstructor } from "./pty.ts";
import type {
  ApprovalEvent, ApprovalRequest, AuditListResponse, BudgetPoolSpec, BudgetPoolState,
  CandidateTurn, CandidateVerification, CapabilityGrant, GrantScope, ParkedJobApproval, WinnerArchive,
} from "./scenarios.ts";
import { parseSseStream } from "./sse.ts";

export { parseSseStream } from "./sse.ts";
export type { SseFrame } from "./sse.ts";
export { DEFAULT_HUB_SOCKET, KaryonGuestClient } from "./guest.ts";
export type { GuestActivateResponse, GuestCapabilitiesResponse } from "./guest.ts";
export { PortForwardSession, PtySession } from "./pty.ts";
export type { OpenPtyOptions } from "./pty.ts";
export type * from "./scenarios.ts";

export const DEFAULT_SNAPSHOT_MAX_BYTES = 512 * 1024 * 1024;
const APPROVAL_EVENTS_PATH = "/v1/approvals/events";

export class SnapshotChecksumError extends Error {
  override name = "SnapshotChecksumError";
}

export type RecoveryState =
  | "available" | "recovering" | "temporarilyUnreachable" | "permanentlyLost" | "released" | "faulted";

export interface DiskLossReceipt {
  nodeId: string;
  nodeEpoch: number;
  confirmedAtMs: number;
  reason: string;
}

export interface NodeRecovery {
  nodeId: string;
  epoch: number;
  state: RecoveryState;
  leaseDeadlineMs: number;
  diskLoss: DiskLossReceipt | null;
}

export interface WorkspaceArtifactRef {
  snapshotId: string;
  sha256: string;
  bytes: number;
  downloadPath: string;
  recordedAtMs: number;
}

export interface CapsuleRecovery {
  capsuleId: string;
  nodeId: string;
  nodeEpoch: number;
  lifecycle: string;
  workspaceState: RecoveryState;
  artifacts: WorkspaceArtifactRef[];
}

export interface SnapshotDownloadResult {
  sha256: string;
  bytes: number;
}

export class KaryonApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(`Karyon API error (HTTP ${status}): ${message}`);
    this.name = "KaryonApiError";
    this.status = status;
  }

  isCapsuleBusy(): boolean {
    return this.status === 409 && this.message.toLowerCase().includes("busy");
  }

  isConflict(): boolean {
    return this.status === 409;
  }
}

export interface CapsuleMount {
  hostPath: string;
  guestPath: string;
  readOnly: boolean;
  forkableHint: boolean;
}

export interface CapsuleSpec {
  namespace: string;
  image: string;
  driver?: string;
  workingDir?: string;
  mounts?: CapsuleMount[];
  env?: Record<string, string>;
  budgetPoolId?: string;
}

export interface CapsuleRecord {
  capsuleId: string;
  namespace: string;
  nodeId: string;
  parentId?: string | null;
  branchLabel?: string | null;
  familyBaselineId?: string;
  generation?: number;
  currentGenerationId?: string;
  epoch: number;
  lifecycle: string;
  budgetPoolId?: string;
  createdAtMs?: number;
  updatedAtMs?: number;
}

export interface AcquireResponse {
  record: CapsuleRecord;
  capsuleToken?: string;
  nodeElapsedUs?: number;
}

export interface ForkRequestParams {
  parentId: string;
  timeoutMs?: number;
  label?: string;
}

export interface ForkOutcome {
  forkKey: { namespace: string; requestId: string };
  status: string;
  parentId: string;
  childId: string;
  budgetPoolId?: string;
  decisionSeq: number;
  childLifecycle: string;
  parentLifecycle: string;
  ready: boolean;
  errorReason: string | null;
  nodeTimingsUs: unknown;
}

export interface ForkManyRequestParams {
  parentId: string;
  count: number;
  timeoutMs: number;
  label?: string | null;
}

export interface ForkManyOutcome {
  forkKey: ForkOutcome["forkKey"];
  parentId: string;
  sealedGenerationId: string;
  budgetPoolId: string;
  children: ForkOutcome[];
}

export interface KaryonEventPayload {
  type: "evictionGap" | "agent" | "forkCommitted" | "forkReady" | string;
  dropped_before_seq?: number;
  kind?: string;
  text?: string;
  turn_seq?: number;
  workspace_digest?: string;
}

export interface KaryonEvent {
  seq: number;
  namespace: string;
  capsuleId: string;
  epoch: number;
  timestampMs: number;
  payload: KaryonEventPayload;
}

export interface SnapshotUploadResponse {
  snapshotId: string;
  sha256: string;
  bytes: number;
  preservedGit: boolean;
}

export interface AgentJobSpec {
  verifyCommand: string[];
  protectedTestPaths: string[];
}

export interface SubmitJobRequest {
  name?: string | null;
  spec: AgentJobSpec;
  candidateCount?: number;
  sharedBudgetMicroUsd?: number;
  parentCapsuleId?: string | null;
  baselineWorkspaceDir?: string | null;
  template?: CapsuleSpec | null;
  baselineFiles?: Record<string, string>;
  candidateTurns?: CandidateTurn[];
}

export interface JobRunRecord {
  jobId: string;
  namespace: string;
  revision?: number;
  name?: string | null;
  status: string;
  budgetPoolId: string;
  spec: AgentJobSpec;
  candidateCount: number;
  candidateCapsuleIds: string[];
  verifications?: CandidateVerification[];
  winningCandidateIndex: number | null;
  winnerArchive?: WinnerArchive | null;
  winnerFiles?: Record<string, string>;
  createdAtMs?: number;
  updatedAtMs?: number;
  execution?: {
    submission?: SubmitJobRequest | null;
    parentCapsuleId?: string | null;
    nodeId?: string | null;
    baselineDigest?: string | null;
    protectedDigests?: Record<string, string>;
    verifierCapsuleIds?: string[];
    candidateErrors?: Record<string, string>;
    snapshotSha256?: string | null;
    diffSha256?: string | null;
    failure?: string | null;
    lostNodeId?: string | null;
    interruptedOnNode?: string | null;
    retryOf?: string | null;
    retriedBy?: string | null;
  };
}

export interface KaryonClientOptions {
  /** Single Karyon Control server URL (backward-compatible). */
  baseUrl?: string;
  /** Multi-Server HA seed URLs for automatic health probing & failover. */
  baseUrls?: string[];
  namespace: string;
  apiKey?: string;
  traceparent?: string;
  timeoutMs?: number;
  /** Total window for retrying through receipt of headers. Defaults to 5,000 ms. */
  failoverBudgetMs?: number;
  fetchImpl?: typeof fetch;
  caCertPem?: string | Buffer;
  caCertPath?: string;
}

export interface StreamEventsLiveOptions {
  signal?: AbortSignal;
  maxReconnects?: number;
  reconnectDelayMs?: number;
}

function isRetryableStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

function requestEvents(client: KaryonClient, path: string, cursor: number, signal?: AbortSignal) {
  return client.request("GET", path, {
    headers: { Accept: "text/event-stream", "Last-Event-ID": String(cursor) },
    signal,
  });
}

async function* readResponseFrames(body: ReadableStream<Uint8Array>, live = false) {
  try {
    yield* parseSseStream(body, !live);
  } finally {
    // The parser releases the reader lock. Closing its HTTP body also stops a live producer.
    await body.cancel().catch(() => {});
  }
}

async function* readEvents<T>(
  client: KaryonClient, path: string, afterSeq: number, signal?: AbortSignal,
): AsyncGenerator<T, void, void> {
  const resp = await requestEvents(client, path, afterSeq, signal);
  if (!resp.body) return;
  for await (const frame of readResponseFrames(resp.body)) {
    if (frame.data.trim()) yield JSON.parse(frame.data) as T;
  }
}

async function* followEvents<T extends KaryonEvent | ApprovalEvent>(
  client: KaryonClient, path: string, cursor: number, opts?: StreamEventsLiveOptions,
): AsyncGenerator<T, void, void> {
  const { signal, reconnectDelayMs = 50, maxReconnects = 16 } = opts ?? {};
  const approvalStream = path === APPROVAL_EVENTS_PATH;
  let reconnects = 0;
  while (!signal?.aborted) {
    let connectedSeed: number | undefined;
    try {
      const resp = await requestEvents(client, `${path}?follow=true`, cursor, signal);
      if (!resp.body) return;
      connectedSeed = client.activeSeedIndex();
      for await (const frame of readResponseFrames(resp.body, true)) {
        if (signal?.aborted) return;
        // Approval decisions are durable. Replay from the last delivered decision
        // instead of advancing the cursor past an eviction marker.
        if (approvalStream && frame.event === "evictionGap") break;
        if (!frame.data.trim()) continue;
        const event = JSON.parse(frame.data) as T;
        if (approvalStream) {
          if (!Number.isSafeInteger(event?.seq)) throw new SyntaxError("Invalid approval event sequence");
          if (event.seq <= cursor) continue;
        }
        const seq = event.seq > cursor ? event.seq : Number(frame.id);
        if (Number.isFinite(seq) && seq > cursor) {
          cursor = seq;
          reconnects = 0;
        }
        yield event;
      }
      if ((!approvalStream && client.seedCount() === 1) || reconnects >= maxReconnects) return;
    } catch (err) {
      if (signal?.aborted) return;
      // Setup has already used the election window. Only reconnect established streams.
      if (connectedSeed === undefined || reconnects >= maxReconnects || (approvalStream && err instanceof SyntaxError)) {
        throw err;
      }
    }
    reconnects++;
    // Another request may already have promoted a healthy seed.
    if (client.activeSeedIndex() === connectedSeed) client.setActiveSeedIndex(connectedSeed + 1);
    try {
      await sleep(reconnectDelayMs, signal);
    } catch (err) {
      if (signal?.aborted) return;
      throw err;
    }
  }
}

function isIdempotentCall(method: string, headers?: Record<string, string>): boolean {
  const upper = method.toUpperCase();
  if (upper === "GET" || upper === "HEAD" || upper === "OPTIONS" || upper === "PUT") {
    return true;
  }
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === "idempotency-key" && v.trim().length > 0) {
        return true;
      }
    }
  }
  return false;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("aborted"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function normalizeCaToPem(input: string | Buffer): string {
  const raw = typeof input === "string" ? Buffer.from(input, "latin1") : input;
  if (raw.includes("-----BEGIN CERTIFICATE-----")) return raw.toString("utf8");
  if (!raw.length) throw new Error("empty cluster CA certificate");
  const lines = raw.toString("base64").match(/.{1,64}/g) ?? [];
  return ["-----BEGIN CERTIFICATE-----", ...lines, "-----END CERTIFICATE-----", ""].join("\n");
}

type SeedFetch = (url: string, init: RequestInit) => Promise<Response>;

class UnsupportedRequestBody extends TypeError {}

function createNodeTlsFetch(ca: string): SeedFetch {
  return async (url, init) => {
    const target = new URL(url);
    const headers = new Headers(init.headers);
    let payload: Buffer | undefined;
    if (typeof init.body === "string") {
      payload = Buffer.from(init.body, "utf8");
    } else if (init.body instanceof ArrayBuffer) {
      payload = Buffer.from(init.body);
    } else if (init.body instanceof Uint8Array) {
      payload = Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength);
    } else if (init.body != null) {
      throw new UnsupportedRequestBody("cluster CA transport expects a string or binary request body");
    }
    if (payload && !headers.has("Content-Length")) headers.set("Content-Length", String(payload.length));

    return new Promise<Response>((resolve, reject) => {
      const transport = target.protocol === "https:" ? https : http;
      const options: https.RequestOptions = {
        method: init.method, headers: Object.fromEntries(headers), ca,
        signal: init.signal ?? undefined,
      };
      const req = transport.request(target, options, (res) => {
        const status = res.statusCode ?? 500;
        const responseHeaders = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          responseHeaders.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        }
        const empty = init.method === "HEAD" || status === 204 || status === 205 || status === 304;
        if (empty) res.resume();
        const body = empty ? null : Readable.toWeb(res, {
          strategy: { highWaterMark: res.readableHighWaterMark, size: (chunk: Uint8Array) => chunk.byteLength },
        }) as ReadableStream<Uint8Array>;
        resolve(new Response(body, { status, statusText: res.statusMessage, headers: responseHeaders }));
      });
      req.on("error", reject);
      req.end(payload);
    });
  };
}

export class KaryonClient {
  readonly baseUrls: readonly string[];
  private activeSeedIdx = 0;
  readonly namespace: string;
  readonly apiKey?: string;
  readonly traceparent?: string;
  readonly timeoutMs: number;
  readonly failoverBudgetMs: number;
  private readonly fetchImpl: SeedFetch;
  readonly clusterCaPem?: string;

  readonly nodes: NodesApi;
  readonly capsules: CapsulesApi;
  readonly snapshots: SnapshotsApi;
  readonly jobs: JobsApi;
  readonly approvals: ApprovalsApi;
  readonly budgets: BudgetsApi;
  readonly budgetPools: BudgetsApi;
  readonly audit: AuditApi;
  readonly services: ServicesApi;

  constructor(options: KaryonClientOptions) {
    const rawSeeds: string[] = [];
    if (options.baseUrls && options.baseUrls.length > 0) {
      rawSeeds.push(...options.baseUrls);
    } else if (options.baseUrl) {
      rawSeeds.push(options.baseUrl);
    }
    const cleaned = rawSeeds
      .map((u) => u.trim().replace(/\/+$/, ""))
      .filter((u) => u.length > 0);
    if (cleaned.length === 0) {
      throw new Error("KaryonClient requires baseUrl or non-empty baseUrls");
    }
    this.baseUrls = cleaned;
    this.namespace = options.namespace;
    this.apiKey = options.apiKey;
    this.traceparent = options.traceparent?.trim() || undefined;
    this.timeoutMs = options.timeoutMs ?? 60_000;
    this.failoverBudgetMs = options.failoverBudgetMs ?? 5_000;
    if (!Number.isFinite(this.failoverBudgetMs) || this.failoverBudgetMs < 0) {
      throw new RangeError("failoverBudgetMs must be finite and non-negative");
    }
    const ca = options.caCertPem ?? (options.caCertPath === undefined ? undefined : fs.readFileSync(options.caCertPath));
    this.clusterCaPem = ca === undefined ? undefined : normalizeCaToPem(ca);
    this.fetchImpl = options.fetchImpl ?? (this.clusterCaPem ? createNodeTlsFetch(this.clusterCaPem) : globalThis.fetch);

    this.nodes = new NodesApi(this);
    this.capsules = new CapsulesApi(this);
    this.snapshots = new SnapshotsApi(this);
    this.jobs = new JobsApi(this);
    this.approvals = new ApprovalsApi(this);
    this.budgets = new BudgetsApi(this);
    this.budgetPools = this.budgets;
    this.audit = new AuditApi(this);
    this.services = new ServicesApi(this);
  }

  get baseUrl(): string {
    return this.activeBaseUrl();
  }

  getOpenApi(): Promise<Record<string, unknown>> {
    return this.requestJson("GET", "/v1/openapi.json");
  }

  activeBaseUrl(): string {
    return this.baseUrls[this.activeSeedIdx % this.baseUrls.length];
  }

  /** @internal */
  seedCount(): number {
    return this.baseUrls.length;
  }

  /** @internal */
  activeSeedIndex(): number {
    return this.activeSeedIdx % this.baseUrls.length;
  }

  /** @internal */
  setActiveSeedIndex(idx: number): void {
    this.activeSeedIdx = ((idx % this.baseUrls.length) + this.baseUrls.length) % this.baseUrls.length;
  }

  /** @internal */
  defaultHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      "X-Karyon-Namespace": this.namespace,
      ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
      ...(this.traceparent ? { traceparent: this.traceparent } : {}),
      ...(extra ?? {}),
    };
  }

  /** Probes `/v1/health` across configured seeds and promotes the first healthy Server replica. */
  async probeHealthySeed(signal?: AbortSignal): Promise<string> {
    const { resp, base } = await this.fetchWithFailover("/v1/health", {
      method: "GET",
      headers: this.traceparent ? { traceparent: this.traceparent } : undefined,
      signal: signal ?? AbortSignal.timeout(Math.min(this.timeoutMs, 5_000)),
    }, true);
    await resp.body?.cancel().catch(() => {});
    if (!resp.ok) throw new KaryonApiError(resp.status, `unhealthy server seed ${base}`);
    return base;
  }

  private fetchWithFailover(
    apiPath: string,
    init: RequestInit & { signal: AbortSignal },
    retryable: boolean,
  ): Promise<{ resp: Response; base: string }> {
    return this.sendToSeeds(retryable, init.signal, (base, signal) =>
      this.fetchImpl(`${base}${apiPath}`, { ...init, signal }));
  }

  /** @internal Only the WebSocket handshake may be retried. */
  async openSocket<T extends PtySession | PortForwardSession>(
    Session: SessionConstructor<T>,
    pathAndQuery: string,
    timeoutMs = this.timeoutMs,
    signal = new AbortController().signal,
  ): Promise<T> {
    const headers = this.defaultHeaders();
    const { resp } = await this.sendToSeeds(true, signal, (base, attemptSignal) =>
      dialWebSocket(Session, base, pathAndQuery, headers, timeoutMs, this.clusterCaPem, attemptSignal));
    return resp;
  }

  private async sendToSeeds<T extends Response | PtySession | PortForwardSession>(
    retryable: boolean,
    signal: AbortSignal,
    send: (base: string, signal: AbortSignal) => Promise<T>,
  ): Promise<{ resp: T; base: string }> {
    const deadline = performance.now() + this.failoverBudgetMs;
    const start = this.activeSeedIndex();
    let idx = start;
    let backoffMs = 50;
    let retryAfterMs = 0;
    let lastErr: unknown;
    for (let attempt = 0; ; attempt++) {
      signal.throwIfAborted();
      const budget = deadline - performance.now();
      if (attempt > 0 && budget <= 0) throw lastErr;
      const base = this.baseUrls[idx];
      let resp: T | undefined;
      let hint: string | null | undefined;
      // The first request keeps its usual timeout. On retries, limit the wait
      // for headers without cutting off a successful download or event stream.
      const timeout = attempt > 0 ? new AbortController() : undefined;
      const timer = timeout && timers.setTimeout(() => {
        timeout.abort(new DOMException("failover budget exhausted", "TimeoutError"));
      }, Math.ceil(budget));
      try {
        resp = await send(base, timeout ? AbortSignal.any([signal, timeout.signal]) : signal);
      } catch (err) {
        if (timeout?.signal.aborted) throw timeout.signal.reason;
        if (!retryable || signal.aborted || err instanceof UnsupportedRequestBody) throw err;
        if (err instanceof Error && err.name === "AbortError") throw err;
        if (err instanceof KaryonApiError && !isRetryableStatus(err.status)) throw err;
        if (err instanceof WebSocketUpgradeError) {
          if (!isRetryableStatus(err.status)) throw err;
          hint = err.retryAfter;
        }
        lastErr = err;
      } finally {
        if (timer) timers.clearTimeout(timer);
      }
      if (resp) {
        if (!retryable || !("status" in resp) || !isRetryableStatus(resp.status)) {
          this.setActiveSeedIndex(idx);
          return { resp, base };
        }
        hint = resp.headers.get("Retry-After");
      }
      if (hint && /^(?:\d+|\d*\.\d+)$/.test(hint)) {
        retryAfterMs = Math.max(retryAfterMs, Math.min(Number(hint) * 1_000, 500));
      }

      // Retry each other seed immediately. Only back off when the sweep wraps.
      idx = (idx + 1) % this.baseUrls.length;
      let delay = 0;
      if (idx === start) {
        const jittered = backoffMs * (0.75 + Math.random() * 0.5);
        delay = Math.max(jittered, retryAfterMs);
        backoffMs = Math.min(backoffMs * 2, 800);
        retryAfterMs = 0;
      }
      const remaining = deadline - performance.now();
      if (delay >= remaining) {
        // Keep the last response for the normal API error parser.
        await sleep(remaining, signal);
        if (resp) return { resp, base };
        throw lastErr;
      }
      if (resp && "status" in resp) {
        await resp.body?.cancel().catch(() => {});
        lastErr = new KaryonApiError(resp.status, `transient HTTP ${resp.status} from ${base}`);
      }
      if (delay > 0) await sleep(Math.min(delay, deadline - performance.now()), signal);
    }
  }

  /** @internal */
  async request(
    method: string,
    apiPath: string,
    opts?: {
      headers?: Record<string, string>;
      body?: BodyInit;
      signal?: AbortSignal;
      forceFailover?: boolean;
    },
  ): Promise<Response> {
    const retryable = opts?.forceFailover ?? isIdempotentCall(method, opts?.headers);
    const { resp } = await this.fetchWithFailover(apiPath, {
      method,
      headers: this.defaultHeaders(opts?.headers),
      body: opts?.body,
      signal: opts?.signal ?? AbortSignal.timeout(this.timeoutMs),
    }, retryable);
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      let msg = text;
      try {
        const parsed = JSON.parse(text) as { error?: string };
        if (parsed.error) msg = parsed.error;
      } catch {
        // leave raw text
      }
      throw new KaryonApiError(resp.status, msg);
    }
    return resp;
  }

  /** @internal */
  async requestJson<T>(
    method: string,
    apiPath: string,
    opts?: {
      headers?: Record<string, string>;
      json?: unknown;
      signal?: AbortSignal;
      forceFailover?: boolean;
    },
  ): Promise<T> {
    const headers: Record<string, string> = {
      ...(opts?.json !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(opts?.headers ?? {}),
    };
    const resp = await this.request(method, apiPath, {
      headers,
      body: opts?.json !== undefined ? JSON.stringify(opts.json) : undefined,
      signal: opts?.signal,
      forceFailover: opts?.forceFailover,
    });
    return (await resp.json()) as T;
  }
}

export class NodesApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  getRecovery(nodeId: string): Promise<NodeRecovery> {
    return this.client.requestJson("GET", `/v1/nodes/${encodeURIComponent(nodeId)}/recovery`);
  }

  confirmDiskLoss(nodeId: string, expectedEpoch: number, reason: string): Promise<DiskLossReceipt> {
    return this.client.requestJson("POST", `/v1/nodes/${encodeURIComponent(nodeId)}/disk-loss`, {
      json: { expectedEpoch, reason }, forceFailover: true,
    });
  }
}

export class CapsulesApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  spawn(spec: CapsuleSpec, idempotencyKey?: string): Promise<AcquireResponse> {
    return this.client.requestJson("POST", "/v1/capsules", {
      headers: idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined,
      json: spec,
    });
  }

  get(capsuleId: string): Promise<CapsuleRecord> {
    return this.client.requestJson("GET", `/v1/capsules/${encodeURIComponent(capsuleId)}`);
  }

  list(): Promise<CapsuleRecord[]> {
    return this.client.requestJson("GET", "/v1/capsules");
  }

  getRecovery(capsuleId: string): Promise<CapsuleRecovery> {
    return this.client.requestJson("GET", `/v1/capsules/${encodeURIComponent(capsuleId)}/recovery`);
  }

  snapshot(capsuleId: string): Promise<SnapshotUploadResponse> {
    return this.client.requestJson("POST", `/v1/capsules/${encodeURIComponent(capsuleId)}/snapshots`, {
      forceFailover: true,
    });
  }

  forkWithKey(
    parentId: string,
    idempotencyKey: string,
    params: ForkRequestParams,
  ): Promise<ForkOutcome> {
    return this.client.requestJson(
      "POST",
      `/v1/capsules/${encodeURIComponent(parentId)}/fork`,
      {
        headers: { "Idempotency-Key": idempotencyKey },
        json: params,
      },
    );
  }

  forkManyWithKey(
    parentId: string,
    idempotencyKey: string,
    params: ForkManyRequestParams,
  ): Promise<ForkManyOutcome> {
    return this.client.requestJson("POST", `/v1/capsules/${encodeURIComponent(parentId)}/fork-many`, {
      headers: { "Idempotency-Key": idempotencyKey },
      json: params,
    });
  }

  async issueGrant(capsuleId: string, grant: CapabilityGrant): Promise<void> {
    const resp = await this.client.request("POST", `/v1/capsules/${encodeURIComponent(capsuleId)}/grants`, {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(grant),
    });
    await resp.body?.cancel().catch(() => {});
  }

  async revokeGrant(capsuleId: string, grantId: string): Promise<void> {
    const path = `/v1/capsules/${encodeURIComponent(capsuleId)}/grants/${encodeURIComponent(grantId)}/revoke`;
    const resp = await this.client.request("POST", path);
    await resp.body?.cancel().catch(() => {});
  }

  runTurn(capsuleId: string, prompt: string): Promise<Record<string, unknown>> {
    return this.client.requestJson(
      "POST",
      `/v1/capsules/${encodeURIComponent(capsuleId)}/turns`,
      { json: { prompt } },
    );
  }

  exec(capsuleId: string, command: string[]): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    return this.client.requestJson(
      "POST",
      `/v1/capsules/${encodeURIComponent(capsuleId)}/exec`,
      { json: { command } },
    );
  }

  streamEvents(
    capsuleId: string,
    afterSeq: number = 0,
    signal?: AbortSignal,
  ): AsyncGenerator<KaryonEvent, void, void> {
    return readEvents(this.client, `/v1/capsules/${encodeURIComponent(capsuleId)}/events`, afterSeq, signal);
  }

  /** Follow live events with Last-Event-ID resume across seeds. */
  streamEventsLive(
    capsuleId: string,
    afterSeq: number = 0,
    opts?: StreamEventsLiveOptions,
  ): AsyncGenerator<KaryonEvent, void, void> {
    return followEvents(this.client, `/v1/capsules/${encodeURIComponent(capsuleId)}/events`, afterSeq, opts);
  }

  /**
   * Opens an interactive RFC 6455 WebSocket PTY session to `/v1/capsules/{id}/pty` with
   * automatic failover across configured Server seeds.
   */
  async openPty(capsuleId: string, opts?: OpenPtyOptions): Promise<PtySession> {
    const cols = opts?.cols && opts.cols > 0 ? opts.cols : 80;
    const rows = opts?.rows && opts.rows > 0 ? opts.rows : 24;
    const params = new URLSearchParams({ cols: String(cols), rows: String(rows) });
    if (opts?.command && opts.command.length > 0) {
      params.set("cmd", JSON.stringify(opts.command));
    }
    const pathAndQuery = `/v1/capsules/${encodeURIComponent(capsuleId)}/pty?${params.toString()}`;
    return this.client.openSocket(PtySession, pathAndQuery, opts?.timeoutMs);
  }

  /** Opens a binary WebSocket tunnel to a TCP port inside the capsule. */
  async openPortForward(
    capsuleId: string,
    remotePort: number,
    opts?: { signal?: AbortSignal },
  ): Promise<PortForwardSession> {
    if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
      throw new RangeError("remotePort must be an integer between 1 and 65535");
    }
    const path = `/v1/capsules/${encodeURIComponent(capsuleId)}/port-forward?port=${remotePort}`;
    return this.client.openSocket(PortForwardSession, path, this.client.timeoutMs, opts?.signal);
  }

  release(capsuleId: string): Promise<{ capsuleId: string; released: boolean }> {
    return this.client.requestJson(
      "POST",
      `/v1/capsules/${encodeURIComponent(capsuleId)}/release`,
      { forceFailover: true },
    );
  }
}

interface DownloadOptions {
  signal?: AbortSignal;
}

async function downloadVerifiedStream(
  client: KaryonClient, apiPath: string, dst: Writable, opts?: DownloadOptions,
): Promise<SnapshotDownloadResult> {
  const resp = await client.request("GET", apiPath, { forceFailover: true, signal: opts?.signal });
  const expected = resp.headers.get("x-karyon-sha256");
  if (!expected || !/^[0-9a-fA-F]{64}$/.test(expected)) {
    await resp.body?.cancel().catch(() => {});
    throw new SnapshotChecksumError(`snapshot '${apiPath}' missing or invalid X-Karyon-Sha256 header`);
  }
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  const verify = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      hash.update(chunk);
      bytes += chunk.length;
      callback(null, chunk);
    },
    flush(callback) {
      const actual = hash.digest("hex");
      if (actual === expected.toLowerCase()) callback();
      else callback(new SnapshotChecksumError(`snapshot '${apiPath}' SHA-256 mismatch: expected ${expected}, got ${actual}`));
    },
  });
  const source = resp.body
    ? Readable.fromWeb(resp.body as Parameters<typeof Readable.fromWeb>[0])
    : Readable.from([]);
  await streams.pipeline(source, verify, dst, { signal: opts?.signal });
  return { sha256: expected.toLowerCase(), bytes };
}

async function downloadVerifiedFile(
  client: KaryonClient, apiPath: string, filePath: string, opts?: DownloadOptions,
): Promise<SnapshotDownloadResult> {
  const partial = path.join(path.dirname(filePath), `.karyon-${crypto.randomUUID()}.part`);
  const file = await fs.promises.open(partial, "wx", 0o600);
  const dst = file.createWriteStream();
  const closed = new Promise<void>((resolve) => dst.once("close", resolve));
  try {
    const receipt = await downloadVerifiedStream(client, apiPath, dst, opts);
    await closed;
    await fs.promises.rename(partial, filePath);
    return receipt;
  } catch (err) {
    dst.destroy();
    await closed;
    await fs.promises.rm(partial, { force: true });
    throw err;
  }
}

export class SnapshotsApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  /**
   * Packs `dir` into a gzipped POSIX USTAR archive filtering `.gitignore` build artifacts
   * while **strictly preserving `.git/`**, enforces `maxBytes` (default `512 MiB`), and
   * uploads it to `POST /v1/snapshots/upload`.
   */
  async uploadDir(
    dir: string,
    opts?: { maxBytes?: number; signal?: AbortSignal },
  ): Promise<SnapshotUploadResponse> {
    const maxBytes = opts?.maxBytes ?? DEFAULT_SNAPSHOT_MAX_BYTES;
    const gzipped = packDirPreservingGit(dir, maxBytes);
    const resp = await this.client.request("POST", "/v1/snapshots/upload", {
      headers: { "Content-Type": "application/gzip" },
      body: gzipped,
      signal: opts?.signal,
      forceFailover: true,
    });
    return (await resp.json()) as SnapshotUploadResponse;
  }

  downloadToStream(snapshotId: string, dst: Writable, opts?: DownloadOptions): Promise<SnapshotDownloadResult> {
    return downloadVerifiedStream(this.client, `/v1/snapshots/${encodeURIComponent(snapshotId)}`, dst, opts);
  }

  downloadToFile(snapshotId: string, filePath: string, opts?: DownloadOptions): Promise<SnapshotDownloadResult> {
    return downloadVerifiedFile(this.client, `/v1/snapshots/${encodeURIComponent(snapshotId)}`, filePath, opts);
  }
}

export class JobsApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  submitWithKey(reqBody: SubmitJobRequest, idempotencyKey: string): Promise<JobRunRecord> {
    return this.client.requestJson("POST", "/v1/jobs", {
      headers: { "Idempotency-Key": idempotencyKey },
      json: reqBody,
    });
  }

  get(jobId: string): Promise<JobRunRecord> {
    return this.client.requestJson("GET", `/v1/jobs/${encodeURIComponent(jobId)}`);
  }

  archive(jobId: string): Promise<Record<string, unknown>> {
    return this.client.requestJson("GET", `/v1/jobs/${encodeURIComponent(jobId)}/archive`);
  }

  downloadSnapshotToStream(jobId: string, dst: Writable, opts?: DownloadOptions): Promise<SnapshotDownloadResult> {
    return downloadVerifiedStream(this.client, `/v1/jobs/${encodeURIComponent(jobId)}/archive/snapshot`, dst, opts);
  }

  downloadSnapshotToFile(jobId: string, filePath: string, opts?: DownloadOptions): Promise<SnapshotDownloadResult> {
    return downloadVerifiedFile(this.client, `/v1/jobs/${encodeURIComponent(jobId)}/archive/snapshot`, filePath, opts);
  }

  retryLost(jobId: string, replacementParentId?: string): Promise<JobRunRecord> {
    return this.client.requestJson("POST", `/v1/jobs/${encodeURIComponent(jobId)}/retry`, {
      json: replacementParentId === undefined ? {} : { parentCapsuleId: replacementParentId },
      forceFailover: true,
    });
  }
}

export class ApprovalsApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  list(jobId?: string): Promise<ParkedJobApproval[]> {
    const qs = jobId ? `?jobId=${encodeURIComponent(jobId)}` : "";
    return this.client.requestJson("GET", `/v1/approvals${qs}`);
  }

  park(
    capsuleId: string,
    capabilityId: string,
    scope: GrantScope,
    jobId?: string | null,
  ): Promise<ApprovalRequest> {
    return this.client.requestJson("POST", "/v1/approvals", {
      json: { capsuleId, capabilityId, scope, jobId: jobId ?? null },
    });
  }

  async approve(
    approvalId: string,
    opts?: { scopeOverride?: GrantScope | null; expiresAtMs?: number | null },
  ): Promise<CapabilityGrant> {
    const { grant } = await this.postApproval(approvalId, opts?.scopeOverride, opts?.expiresAtMs);
    return grant;
  }

  approveScoped(approvalId: string, scopeOverride?: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.postApproval(approvalId, scopeOverride);
  }

  private postApproval(
    approvalId: string,
    scopeOverride?: Record<string, unknown> | null,
    expiresAtMs?: number | null,
  ): Promise<{ approval: ApprovalRequest; grant: CapabilityGrant }> {
    return this.client.requestJson("POST", `/v1/approvals/${encodeURIComponent(approvalId)}/approve`, {
      json: { scopeOverride: scopeOverride ?? null, expiresAtMs },
    });
  }

  deny(approvalId: string): Promise<ApprovalRequest> {
    return this.client.requestJson("POST", `/v1/approvals/${encodeURIComponent(approvalId)}/deny`);
  }

  streamEvents(afterSeq = 0, signal?: AbortSignal): AsyncGenerator<ApprovalEvent, void, void> {
    return readEvents(this.client, APPROVAL_EVENTS_PATH, afterSeq, signal);
  }

  streamEventsLive(afterSeq = 0, opts?: StreamEventsLiveOptions): AsyncGenerator<ApprovalEvent, void, void> {
    return followEvents(this.client, APPROVAL_EVENTS_PATH, afterSeq, opts);
  }
}

export class BudgetPoolOutcomeUnknown extends Error {
  readonly poolId: string;

  constructor(poolId: string, cause?: unknown) {
    super(`Budget pool creation outcome unknown for ${poolId}. Reconcile using the original pool ID and parameters.`, { cause });
    this.name = "BudgetPoolOutcomeUnknown";
    this.poolId = poolId;
  }
}

export class BudgetsApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  /** Reconcile an ambiguous write by pool identity without replaying the POST. */
  async create(spec: BudgetPoolSpec): Promise<BudgetPoolState> {
    const requested = { ...spec };
    let pool: BudgetPoolState;
    try {
      pool = await this.client.requestJson("POST", "/v1/budget-pools", { json: requested });
    } catch (err) {
      if (err instanceof KaryonApiError && err.status < 500) throw err;
      try {
        pool = await this.get(requested.poolId);
      } catch (cause) {
        throw new BudgetPoolOutcomeUnknown(requested.poolId, cause);
      }
    }
    if (pool?.poolId !== requested.poolId || pool.namespace !== this.client.namespace) {
      throw new BudgetPoolOutcomeUnknown(requested.poolId);
    }
    if (pool.maxCostMicroUsd !== requested.maxCostMicroUsd || pool.pricingVersion !== requested.pricingVersion) {
      throw new KaryonApiError(409, "poolId already bound to different creation parameters");
    }
    return pool;
  }

  async get(poolId: string): Promise<BudgetPoolState> {
    if (!poolId.trim() || poolId === "." || poolId === "..") throw new KaryonApiError(400, "invalid poolId");
    return this.client.requestJson("GET", `/v1/budget-pools/${encodeURIComponent(poolId)}`);
  }

  getPool(poolId: string): Promise<Record<string, unknown>> {
    return this.get(poolId);
  }
}

export class AuditApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  list(opts?: { afterSeq?: number; limit?: number; verify?: boolean }): Promise<AuditListResponse> {
    const query = new URLSearchParams();
    if (opts?.afterSeq !== undefined) query.set("after_seq", String(opts.afterSeq));
    if (opts?.limit !== undefined) query.set("limit", String(opts.limit));
    if (opts?.verify !== undefined) query.set("verify", String(opts.verify));
    return this.client.requestJson("GET", query.size ? `/v1/audit?${query}` : "/v1/audit");
  }
}

export class ServicesApi {
  private readonly client: KaryonClient;
  constructor(client: KaryonClient) {
    this.client = client;
  }

  create(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.client.requestJson("POST", "/v1/services", { json: body });
  }

  list(): Promise<Record<string, unknown>[]> {
    return this.client.requestJson("GET", "/v1/services");
  }

  get(serviceId: string): Promise<Record<string, unknown>> {
    return this.client.requestJson("GET", `/v1/services/${encodeURIComponent(serviceId)}`);
  }

  async delete(serviceId: string): Promise<void> {
    await this.client.request("DELETE", `/v1/services/${encodeURIComponent(serviceId)}`);
  }

  /**
   * Signs an AgentService webhook event with HMAC-SHA256 (`X-Karyon-Signature: sha256=<hex>`)
   * and delivers it to `POST /v1/services/{id}/events` with idempotent multi-Server failover.
   */
  async ingestWebhook(
    serviceId: string,
    webhookSecret: string,
    eventId: string,
    payload: unknown,
  ): Promise<Record<string, unknown>> {
    const raw = JSON.stringify({ eventId, payload });
    const sigHex = crypto
      .createHmac("sha256", webhookSecret)
      .update(raw, "utf8")
      .digest("hex");
    const resp = await this.client.request(
      "POST",
      `/v1/services/${encodeURIComponent(serviceId)}/events`,
      {
        headers: {
          "Content-Type": "application/json",
          "X-Karyon-Signature": `sha256=${sigHex}`,
        },
        body: raw,
        forceFailover: true,
      },
    );
    return (await resp.json()) as Record<string, unknown>;
  }
}

interface GitIgnoreRule {
  baseDir: string;
  pattern: string;
  negated: boolean;
  dirOnly: boolean;
  anchored: boolean;
}

function parseGitIgnoreRules(baseDir: string, content: string): GitIgnoreRule[] {
  const rules: GitIgnoreRule[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine;
    while (line.endsWith(" ") && !line.endsWith("\\ ")) {
      line = line.slice(0, -1);
    }
    line = line.replaceAll("\\ ", " ");
    if (!line || line.startsWith("#")) {
      continue;
    }
    let negated = false;
    let rest = line;
    if (line.startsWith("!")) {
      negated = true;
      rest = line.slice(1);
    } else if (line.startsWith("\\#") || line.startsWith("\\!")) {
      rest = line.slice(1);
    }
    const dirOnly = rest.endsWith("/");
    rest = rest.replace(/\/+$/, "");
    const hasLeadingSlash = rest.startsWith("/");
    const pat = rest.replace(/^\/+/, "");
    if (!pat || pat === ".git") {
      continue;
    }
    const anchored = hasLeadingSlash || pat.includes("/");
    rules.push({ baseDir, pattern: pat, negated, dirOnly, anchored });
  }
  return rules;
}

function globMatchSegment(pat: string, text: string): boolean {
  const p = Array.from(pat);
  const t = Array.from(text);
  const m = p.length;
  const n = t.length;
  const dp: boolean[][] = Array.from({ length: m + 1 }, () => Array<boolean>(n + 1).fill(false));
  dp[m][n] = true;
  for (let i = m - 1; i >= 0; i--) {
    if (p[i] === "*") dp[i][n] = dp[i + 1][n];
  }
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (p[i] === "*") {
        dp[i][j] = dp[i + 1][j] || dp[i][j + 1];
      } else if (p[i] === "?") {
        dp[i][j] = dp[i + 1][j + 1];
      } else if (p[i] === "[") {
        const closeIdx = p.indexOf("]", i + 1);
        if (closeIdx > i + 1) {
          let cls = p.slice(i + 1, closeIdx);
          let neg = false;
          if (cls.length > 0 && (cls[0] === "!" || cls[0] === "^")) {
            neg = true;
            cls = cls.slice(1);
          }
          let matched = false;
          for (let k = 0; k < cls.length; ) {
            if (k + 2 < cls.length && cls[k + 1] === "-") {
              if (t[j] >= cls[k] && t[j] <= cls[k + 2]) matched = true;
              k += 3;
            } else {
              if (t[j] === cls[k]) matched = true;
              k += 1;
            }
          }
          if (neg) matched = !matched;
          dp[i][j] = matched && dp[closeIdx + 1][j + 1];
        } else {
          dp[i][j] = p[i] === t[j] && dp[i + 1][j + 1];
        }
      } else {
        dp[i][j] = p[i] === t[j] && dp[i + 1][j + 1];
      }
    }
  }
  return dp[0][0];
}

function globMatchPath(pat: string, rel: string): boolean {
  const pSegs = pat.split("/");
  const tSegs = rel.split("/");
  const m = pSegs.length;
  const n = tSegs.length;
  const dp: boolean[][] = Array.from({ length: m + 1 }, () => Array<boolean>(n + 1).fill(false));
  dp[m][n] = true;
  for (let i = m - 1; i >= 0; i--) {
    if (pSegs[i] === "**") dp[i][n] = dp[i + 1][n];
  }
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (pSegs[i] === "**") {
        dp[i][j] = dp[i + 1][j] || dp[i][j + 1];
      } else {
        dp[i][j] = globMatchSegment(pSegs[i], tSegs[j]) && dp[i + 1][j + 1];
      }
    }
  }
  return dp[0][0];
}

function gitIgnoreRuleMatches(rule: GitIgnoreRule, relPosix: string, isDir: boolean): boolean {
  if (rule.dirOnly && !isDir) return false;
  let subRel = relPosix;
  if (rule.baseDir !== "") {
    const prefix = `${rule.baseDir}/`;
    if (!relPosix.startsWith(prefix)) return false;
    subRel = relPosix.slice(prefix.length);
  }
  if (rule.anchored) return globMatchPath(rule.pattern, subRel);
  if (rule.pattern === "**") return true;
  const slash = subRel.lastIndexOf("/");
  const base = slash >= 0 ? subRel.slice(slash + 1) : subRel;
  return globMatchSegment(rule.pattern, base);
}

function isIgnoredByRules(rules: GitIgnoreRule[], relPosix: string, isDir: boolean): boolean {
  if (relPosix === ".git" || relPosix.startsWith(".git/")) return false;
  let ignored = false;
  for (const r of rules) {
    if (gitIgnoreRuleMatches(r, relPosix, isDir)) {
      ignored = !r.negated;
    }
  }
  return ignored;
}

export function packDirPreservingGit(rootDir: string, maxBytes: number) {
  const baseRules = parseGitIgnoreRules(
    "",
    "target/\nnode_modules/\n__pycache__/\n.venv/\ndist/\n",
  );
  const tarChunks: Buffer[] = [];

  const walk = (currentDir: string, relDirPosix: string, inherited: GitIgnoreRule[]): void => {
    const rules = [...inherited];
    if (relDirPosix !== ".git" && !relDirPosix.startsWith(".git/")) {
      const giPath = path.join(currentDir, ".gitignore");
      try {
        const st = fs.lstatSync(giPath);
        if (st.isFile() && !st.isSymbolicLink()) {
          rules.push(...parseGitIgnoreRules(relDirPosix, fs.readFileSync(giPath, "utf8")));
        }
      } catch {
        // no nested .gitignore
      }
    }

    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const relPosix = relDirPosix === "" ? entry.name : `${relDirPosix}/${entry.name}`;
      const isDir = entry.isDirectory();
      if (isIgnoredByRules(rules, relPosix, isDir)) {
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (isDir) {
        walk(fullPath, relPosix, rules);
      } else if (entry.isFile()) {
        const content = fs.readFileSync(fullPath);
        tarChunks.push(buildUstarHeader(relPosix, content.length));
        tarChunks.push(content);
        const pad = (512 - (content.length % 512)) % 512;
        if (pad > 0) tarChunks.push(Buffer.alloc(pad));
      }
    }
  };
  walk(rootDir, "", baseRules);
  tarChunks.push(Buffer.alloc(1024));

  const gzipped = zlib.gzipSync(Buffer.concat(tarChunks), { level: zlib.constants.Z_BEST_SPEED });
  if (gzipped.length > maxBytes) {
    throw new Error(
      `Snapshot upload exceeded maxBytes limit (${gzipped.length} > ${maxBytes})`,
    );
  }
  return gzipped;
}

function buildUstarHeader(name: string, size: number): Buffer {
  const hdr = Buffer.alloc(512);
  hdr.write(name.slice(0, 100), 0, "utf8");
  hdr.write("0000644\0", 100, "ascii");
  hdr.write("0000000\0", 108, "ascii");
  hdr.write("0000000\0", 116, "ascii");
  hdr.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "ascii");
  hdr.write(`${Math.floor(Date.now() / 1000).toString(8).padStart(11, "0")}\0`, 136, "ascii");
  hdr.fill(0x20, 148, 156);
  hdr.write("0", 156, "ascii");
  hdr.write("ustar\0", 257, "ascii");
  hdr.write("00", 263, "ascii");
  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += hdr[i];
  hdr.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
  return hdr;
}
