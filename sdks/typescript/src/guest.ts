import http from "node:http";

export const DEFAULT_HUB_SOCKET = "/run/karyon/hub.sock";

export interface GuestCapabilitiesResponse {
  capsuleId: string;
  namespace?: string;
  epoch?: number;
  activeGrants: unknown[];
  policy?: unknown;
}

export interface GuestActivateResponse {
  capabilityId: string;
  status: string;
  mountPath?: string | null;
  approvalId?: string | null;
  elapsedUs?: number;
}

/**
 * Zero-MCP-dependency in-Capsule guest helper (`karyon-guest`) talking local HTTP JSON
 * directly over `/run/karyon/hub.sock` (ADR-0003).
 */
export class KaryonGuestClient {
  readonly socketPath: string;
  readonly timeoutMs: number;

  constructor(socketPath: string = DEFAULT_HUB_SOCKET, timeoutMs: number = 15_000) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  async listCapabilities(): Promise<GuestCapabilitiesResponse> {
    return this.requestJson<GuestCapabilitiesResponse>("GET", "/v1/capabilities");
  }

  async activateCapability(
    capabilityId: string,
    scope?: Record<string, unknown>,
  ): Promise<GuestActivateResponse> {
    return this.requestJson<GuestActivateResponse>("POST", "/v1/plugins/activate", {
      capabilityId,
      scope: scope ?? null,
    });
  }

  private requestJson<T>(
    method: string,
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : undefined;
      const req = http.request(
        {
          socketPath: this.socketPath,
          path,
          method,
          timeout: this.timeoutMs,
          headers: {
            Host: "karyon-hub.local",
            ...(payload
              ? {
                  "Content-Type": "application/json",
                  "Content-Length": String(payload.length),
                }
              : {}),
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            const raw = Buffer.concat(chunks).toString("utf8");
            const status = res.statusCode ?? 500;
            if (status >= 400) {
              reject(new Error(`karyon-guest hub error (HTTP ${status}): ${raw}`));
              return;
            }
            try {
              resolve(JSON.parse(raw) as T);
            } catch (err) {
              reject(err);
            }
          });
        },
      );
      req.on("timeout", () => {
        req.destroy(new Error(`karyon-guest UDS request timed out after ${this.timeoutMs}ms`));
      });
      req.on("error", reject);
      if (payload) {
        req.write(payload);
      }
      req.end();
    });
  }
}
