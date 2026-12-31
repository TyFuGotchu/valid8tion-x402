/**
 * Agent loop: request a permit, verify offline, enforce, sign, report the txHash.
 * Replace the placeholder client, keys and signer with real values.
 */
import {
  LIVE_RECORD_HOST,
  LiveRecordClient,
  createAsyncPermitSigner,
  verifyPermit,
  withTradePermit,
  type LiveVerificationKey,
  type PermitRequestInput,
} from "valid8tion-x402/live-record";

export async function runAgentTrade(options: {
  client?: LiveRecordClient;
  keys: readonly LiveVerificationKey[];
  request: PermitRequestInput;
  signer: Parameters<typeof createAsyncPermitSigner>[0];
  stateReader?: () => Promise<unknown>;
}) {
  const client = options.client ?? new LiveRecordClient({ baseUrl: LIVE_RECORD_HOST, integrator: "my-agent" });
  const sign = createAsyncPermitSigner(options.signer);

  // Optional offline check before any signing call.
  const preview = await client.createTradePermit(options.request);
  const previewCheck = verifyPermit(preview, options.keys);
  if (!previewCheck.valid) {
    return { signed: false, reasons: previewCheck.reasons };
  }

  // withTradePermit requests a fresh permit, verifies it, enforces the decision,
  // appends Builder Code bc_32m3uifx and reports the txHash.
  const outcome = await withTradePermit(sign, {
    client,
    request: options.request,
    keys: options.keys,
    mode: options.request.mode,
    stateReader: options.stateReader as never,
    onReport: (report) => {
      console.log("permit report", report.stage, report.decision, report.error, report.txHash);
    },
  });

  return { signed: outcome.signed, permitId: outcome.permit?.permitId ?? null, report: outcome.report };
}
