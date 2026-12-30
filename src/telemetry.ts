import { createHash, createHmac, createPrivateKey, randomUUID, sign as cryptoSign } from "node:crypto";
import { integratorHeaders } from "./attribution.js";

/** Zero-latency async post-settlement shadow telemetry. Never blocks settlement. */

export const FACILITATOR_HEADER = "X-VALID8-FACILITATOR";

export interface SettlementTelemetryEvent {
  facilitatorId: string;
  network: string;
  payer: string;
  payTo: string;
  asset: string;
  amount: string;
  resourceHash: string;
  paymentPayloadHash: string;
  settlementTx: string;
  observedAt: number;
  eventId: string;
}

export interface FacilitatorHeaderSignerOptions {
  partnerId: string;
  /** HMAC secret. */
  secret?: string;
  /** Ed25519 private key (PKCS8 PEM or 32-byte seed hex/base64url). */
  privateKey?: string;
  now?: () => number;
  nonce?: () => string;
}

export interface SettlementTelemetryQueueOptions {
  /** Valid8 API origin. Defaults to https://quicksilveralgo.com. */
  baseUrl?: string;
  /** Default facilitatorId applied to queued events that omit it. */
  facilitatorId?: string;
  /** Bounded in-process ring buffer capacity. Defaults to 500. */
  maxSize?: number;
  /** Events per flush request. Defaults to 50. */
  batchSize?: number;
  /** Background flush interval. Defaults to 2000 ms. */
  flushIntervalMs?: number;
  /** Optional signed X-VALID8-FACILITATOR attribution header options. */
  header?: FacilitatorHeaderSignerOptions;
  /** Optional integrator id sent as X-Valid8-Integrator. */
  integrator?: string;
  /** Custom fetch implementation. */
  fetchImpl?: typeof fetch;
  /** Custom clock in Unix milliseconds. */
  now?: () => number;
  /** Called when events are dropped on saturation or flush failure. */
  onDrop?: (count: number, reason: "queue_full" | "flush_failed") => void;
}

export interface SettlementTelemetryQueue {
  readonly maxSize: number;
  readonly batchSize: number;
  enqueue(event: Partial<SettlementTelemetryEvent> & Pick<SettlementTelemetryEvent, "network" | "payer" | "payTo" | "asset" | "amount" | "resourceHash" | "paymentPayloadHash" | "settlementTx">): boolean;
  /** Trigger a background flush. Never throws and never blocks the caller. */
  flush(): void;
  /** Manually flush one batch. Used by tests and graceful shutdown. */
  flushOnce(): Promise<{ sent: number; dropped: number }>;
  stats(): { queued: number; enqueued: number; sent: number; dropped: number; batches: number; lastError: string | null };
  stop(): void;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function normalizeTimestamp(value: unknown, fallback: number): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 10_000_000_000 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value === "string" && value.trim()) {
    const numeric = Number(value);
    if (Number.isFinite(numeric)) return numeric > 10_000_000_000 ? Math.floor(numeric / 1000) : Math.floor(numeric);
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return Math.floor(parsed / 1000);
  }
  return fallback;
}

function buildFacilitatorHeaderWithOptions(
  options: FacilitatorHeaderSignerOptions,
  payloadHash: string
): string {
  const timestamp = Math.floor((options.now ? options.now() : Date.now()) / 1000);
  const nonce = (options.nonce ? options.nonce() : randomUUID().replace(/-/g, "")).slice(0, 64);
  const chainId = "8453";
  const canonical = ["v1", options.partnerId, String(timestamp), nonce, chainId, payloadHash].join("|");
  let signature: string;
  if (options.privateKey) {
    const key = options.privateKey.includes("BEGIN")
      ? options.privateKey
      : (() => {
          const hex = options.privateKey.replace(/^0x/, "");
          if (/^[0-9a-fA-F]{64}$/.test(hex)) {
            return createPrivateKey({
              key: Buffer.concat([
                Buffer.from("302e020100300506032b657004220420", "hex"),
                Buffer.from(hex, "hex"),
              ]),
              format: "der",
              type: "pkcs8",
            });
          }
          const raw = Buffer.from(options.privateKey, "base64url");
          return createPrivateKey({
            key: Buffer.concat([
              Buffer.from("302e020100300506032b657004220420", "hex"),
              raw,
            ]),
            format: "der",
            type: "pkcs8",
          });
        })();
    signature = cryptoSign(null, Buffer.from(canonical, "utf8"), key).toString("base64url");
  } else if (options.secret) {
    signature = createHmac("sha256", options.secret).update(canonical, "utf8").digest("base64url");
  } else {
    throw new Error("X-VALID8-FACILITATOR signing needs a secret or privateKey");
  }
  return ["v1", options.partnerId, String(timestamp), nonce, chainId, payloadHash, signature].join(".");
}

/** Build the signed X-VALID8-FACILITATOR attribution header for one payload. */
export function signFacilitatorHeader(
  payload: string,
  options: FacilitatorHeaderSignerOptions
): string {
  return buildFacilitatorHeaderWithOptions(options, sha256Hex(payload));
}

/**
 * Bounded ring buffer + batched background flush. `enqueue` is synchronous and never awaits
 * or blocks settlement. When the buffer is full, new events are dropped and counted.
 */
export function createSettlementTelemetryQueue(
  options: SettlementTelemetryQueueOptions = {}
): SettlementTelemetryQueue {
  const baseUrl = (options.baseUrl ?? "https://quicksilveralgo.com").replace(/\/+$/, "");
  const maxSize = Math.max(1, Math.trunc(options.maxSize ?? 500));
  const batchSize = Math.max(1, Math.min(maxSize, Math.trunc(options.batchSize ?? 50)));
  const flushIntervalMs = Math.max(100, Math.trunc(options.flushIntervalMs ?? 2000));
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const buffer: SettlementTelemetryEvent[] = [];
  let enqueued = 0;
  let sent = 0;
  let dropped = 0;
  let batches = 0;
  let lastError: string | null = null;
  let flushing = false;
  let stopped = false;
  let timer: ReturnType<typeof setInterval> | null = null;

  function schedule() {
    if (timer || stopped) return;
    timer = setInterval(() => {
      void flushOnce().catch(() => undefined);
    }, flushIntervalMs);
    if (typeof (timer as { unref?: () => void }).unref === "function") {
      (timer as { unref: () => void }).unref();
    }
  }

  function enqueue(
    event: Partial<SettlementTelemetryEvent> &
      Pick<
        SettlementTelemetryEvent,
        "network" | "payer" | "payTo" | "asset" | "amount" | "resourceHash" | "paymentPayloadHash" | "settlementTx"
      >
  ): boolean {
    if (buffer.length >= maxSize) {
      dropped += 1;
      lastError = "queue_full";
      try {
        options.onDrop?.(1, "queue_full");
      } catch {
        // Telemetry callbacks must never interrupt the hot path.
      }
      return false;
    }
    const stamp = Math.floor(now() / 1000);
    buffer.push({
      facilitatorId: event.facilitatorId ?? options.facilitatorId ?? "unattributed",
      network: event.network,
      payer: event.payer,
      payTo: event.payTo,
      asset: event.asset,
      amount: event.amount,
      resourceHash: event.resourceHash,
      paymentPayloadHash: event.paymentPayloadHash,
      settlementTx: event.settlementTx,
      observedAt: normalizeTimestamp(event.observedAt, stamp),
      eventId: event.eventId ?? `evt_${randomUUID().replace(/-/g, "")}`,
    });
    enqueued += 1;
    schedule();
    return true;
  }

  async function flushOnce(): Promise<{ sent: number; dropped: number }> {
    if (flushing || buffer.length === 0) return { sent: 0, dropped: 0 };
    flushing = true;
    const batch = buffer.splice(0, batchSize);
    const body = JSON.stringify({ events: batch });
    let headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      ...integratorHeaders(options.integrator),
    };
    if (options.header) {
      try {
        headers = {
          ...headers,
          [FACILITATOR_HEADER]: buildFacilitatorHeaderWithOptions(options.header, sha256Hex(body)),
        };
      } catch (error) {
        lastError = error instanceof Error ? error.message.slice(0, 120) : "header_signing_failed";
        headers = { "content-type": "application/json", accept: "application/json" };
      }
    }
    try {
      const response = await fetchImpl(`${baseUrl}/api/v1/telemetry/settlement`, {
        method: "POST",
        headers,
        body,
      });
      if (!response.ok) throw new Error(`http_${response.status}`);
      sent += batch.length;
      batches += 1;
      lastError = null;
      return { sent: batch.length, dropped: 0 };
    } catch (error) {
      lastError = error instanceof Error ? error.message.slice(0, 120) : "flush_failed";
      const requeue = batch.slice(0, Math.max(0, maxSize - buffer.length));
      buffer.unshift(...requeue);
      const lost = batch.length - requeue.length;
      if (lost > 0) {
        dropped += lost;
        try {
          options.onDrop?.(lost, "flush_failed");
        } catch {
          // Ignore callback errors.
        }
      }
      return { sent: 0, dropped: lost };
    } finally {
      flushing = false;
    }
  }

  return {
    maxSize,
    batchSize,
    enqueue,
    flush() {
      void flushOnce().catch(() => undefined);
    },
    flushOnce,
    stats() {
      return { queued: buffer.length, enqueued, sent, dropped, batches, lastError };
    },
    stop() {
      stopped = true;
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
