/**
 * Offline demo: Valid8 Mode 1 receipt + EIP-712 ClearancePass for ZeroDev Kernel.
 *
 *   npx vitest run examples/zerodev-receipt-demo
 *
 * No network and no @zerodev/sdk import. Deterministic test-only keys are used.
 * The demo verifies one Mode 1 receipt with verifyReceiptFirstV2PreSettlement,
 * checks the EIP-712 ClearancePass against payer, payTo, asset and amount, consumes
 * the digest once, and then evaluates the same checks Valid8KernelHook.preCheck does.
 */

import { createPrivateKey, createPublicKey, createHash, sign as cryptoSign } from "node:crypto";
import {
  decodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  hashTypedData,
  parseAbiParameters,
  recoverAddress,
  toFunctionSelector,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  computePolicyVersion,
  computeReceiptFirstDigest,
  computeReceiptFirstTermsHash,
  jcsDigest,
  rfc7638Thumbprint,
  verifyReceiptFirstV2PreSettlement,
  type ReceiptFirstV2Jwks,
} from "../../src/index.js";
import {
  BASE_BUILDER_CODE,
  getBuilderCodeCapabilities,
} from "../zerodev-kernel-hook/lib/builderCode.js";

export const DEMO_CHAIN_ID = 84532; // Base Sepolia
export const DEMO_USDC = getAddress("0x036CbD53842c5426634e7929541eC2318f3dCF7e");
export const LIVE_VALID8_SIGNER = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");
export const HOOK_ADDRESS = getAddress("0x0000000000000000000000000000000000007579");
export const SMART_ACCOUNT = getAddress("0x000000000000000000000000000000000000a11c");
export const PAY_TO = getAddress("0x000000000000000000000000000000000000b0b0");
export const OTHER_PAY_TO = getAddress("0x000000000000000000000000000000000000bad0");

export const ISSUER_ORIGIN = "https://issuer.example";
export const RESOURCE_URL = "https://seller.example/api/paid";
export const CHECKED_AT = 1798300060;
export const EXPIRY = 1798300300;
export const NOW = CHECKED_AT + 5;

// Deterministic test-only keys. Never use these on a real network.
const ISSUER_SEED_HEX =
  "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
// viem's documented test key (account index 1).
const PASS_SIGNER_KEY =
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;

export const CLEARANCE_PASS_TYPES = {
  ClearancePass: [
    { name: "smartAccount", type: "address" },
    { name: "target", type: "address" },
    { name: "token", type: "address" },
    { name: "maxAmount", type: "uint256" },
    { name: "validUntil", type: "uint64" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

export type ClearancePass = {
  smartAccount: Address;
  target: Address;
  token: Address;
  maxAmount: bigint;
  validUntil: bigint;
  nonce: Hex;
};

export const TRANSFER_SELECTOR = toFunctionSelector("transfer(address,uint256)");
export const APPROVE_SELECTOR = toFunctionSelector("approve(address,uint256)");
export const REGISTER_SELECTOR = toFunctionSelector(
  "registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)",
);
const EXECUTE_SELECTOR = toFunctionSelector("execute(bytes32,bytes)");
const LOW_S_MAX = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

export function clearancePassDomain(
  hookAddress: Address = HOOK_ADDRESS,
  chainId: number = DEMO_CHAIN_ID,
) {
  return {
    name: "Valid8KernelHook",
    version: "1",
    chainId,
    verifyingContract: hookAddress,
  } as const;
}

export function buildIssuerJwks(): {
  jwks: ReceiptFirstV2Jwks;
  kid: string;
  privateKey: ReturnType<typeof createPrivateKey>;
} {
  const seed = Buffer.from(ISSUER_SEED_HEX, "hex");
  // Ed25519 PKCS#8 prefix for a 32-byte seed.
  const pkcs8 = Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    seed,
  ]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const raw = spki.subarray(spki.length - 32);
  const x = raw.toString("base64url");
  const kid = "demo-ed25519-key";
  const jwks: ReceiptFirstV2Jwks = { keys: [{ kty: "OKP", crv: "Ed25519", kid, x }] };
  return { jwks, kid, privateKey };
}

export function makeAccepted(overrides: Record<string, unknown> = {}) {
  return {
    scheme: "exact",
    network: "eip155:84532",
    asset: DEMO_USDC,
    payTo: PAY_TO,
    amount: "50000",
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
    ...overrides,
  };
}

export function makePolicyObject() {
  return {
    intentBinding: {
      comparisons: [
        ["resource", "resource", "equals"],
        ["network", "network", "equals"],
        ["asset", "asset", "equals"],
        ["payTo", "payTo", "equals"],
        ["maxAmount", "amount", "at_least"],
      ],
    },
  };
}

export interface SessionPolicyInput {
  accepted?: Record<string, unknown>;
  receiptAccepted?: Record<string, unknown>;
  checkedAt?: number;
  expiry?: number;
  now?: number;
  issuer?: string;
  payer?: Address;
  keyId?: string;
  signer?: (digest: string) => string | Promise<string>;
}

export interface SessionDecision {
  allowed: boolean;
  result: string;
  receiptDigest?: string;
  pass?: ClearancePass;
  passSignature?: Hex;
  transactions: Array<Record<string, unknown>>;
}

/**
 * Offchain session policy: verify the Mode 1 receipt before settlement, check the
 * EIP-712 ClearancePass against the payment terms, consume the digest once, and run
 * the Valid8KernelHook.preCheck rules for the planned Base Sepolia USDC transfer.
 */
export async function evaluateSessionPolicy(
  input: SessionPolicyInput = {},
): Promise<SessionDecision> {
  const { jwks, kid: defaultKid, privateKey } = buildIssuerJwks();
  const signerAccount = privateKeyToAccount(PASS_SIGNER_KEY);
  const accepted = makeAccepted(input.accepted);
  const receiptAccepted = makeAccepted(input.receiptAccepted);
  const policyObject = makePolicyObject();
  const publicSuffixes = ["example", "com", "io", "co.uk"];
  const checkedAt = input.checkedAt ?? CHECKED_AT;
  const expiry = input.expiry ?? EXPIRY;
  const now = input.now ?? NOW;
  const issuer = input.issuer ?? ISSUER_ORIGIN;
  const payer = input.payer ?? SMART_ACCOUNT;
  const keyId = input.keyId ?? defaultKid;

  const unsignedReceipt: Record<string, unknown> = {
    version: "1",
    mode: "receipt_first_eip3009_nonce",
    issuer,
    payer,
    resource: RESOURCE_URL,
    termsHash: computeReceiptFirstTermsHash(receiptAccepted),
    verdict: "approve",
    standing: { outcome: "pass" },
    intentBinding: { outcome: "pass", policyVersion: computePolicyVersion(policyObject) },
    payToProof: { outcome: "verified" },
    checkedAt,
    expiry,
    keyId,
    alg: "Ed25519",
  };
  const receiptDigest = computeReceiptFirstDigest(unsignedReceipt);
  const signature = input.signer
    ? await input.signer(receiptDigest)
    : `0x${cryptoSign(null, Buffer.from(receiptDigest.slice(2), "hex"), privateKey).toString("hex")}`;
  const receipt = { ...unsignedReceipt, signature };

  const authorization = {
    from: payer,
    to: accepted.payTo as Address,
    value: accepted.amount as string,
    validAfter: "0",
    validBefore: String(expiry - 10),
    nonce: receiptDigest,
  };

  const verdict = verifyReceiptFirstV2PreSettlement({
    receipt,
    accepted,
    authorization,
    requestedUrl: RESOURCE_URL,
    jwks,
    policyObject,
    publicSuffixes,
    now,
  });
  if (!verdict.bound) {
    return { allowed: false, result: verdict.result, receiptDigest, transactions: [] };
  }

  // EIP-712 ClearancePass must match the verified receipt terms.
  const pass: ClearancePass = {
    smartAccount: payer,
    target: processedAddress(accepted.payTo),
    token: processedAddress(accepted.asset),
    maxAmount: BigInt(String(accepted.amount)),
    validUntil: BigInt(expiry),
    nonce: authorization.nonce as Hex,
  };
  const passSignature = await signerAccount.signTypedData({
    domain: clearancePassDomain(),
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
  });

  const passCheck = await checkClearancePassMatchesTerms(pass, {
    payer,
    payTo: processedAddress(accepted.payTo),
    asset: processedAddress(accepted.asset),
    amount: BigInt(String(accepted.amount)),
  });
  if (!passCheck.ok) {
    return { allowed: false, result: passCheck.reason, receiptDigest, transactions: [] };
  }

  // Single-use digest consumption for this session.
  if (consumedDigests.has(receiptDigest)) {
    return { allowed: false, result: "DIGEST_ALREADY_CONSUMED", receiptDigest, transactions: [] };
  }
  consumedDigests.add(receiptDigest);

  const state: HookState = {
    config: {
      initialized: true,
      valid8Signer: signerAccount.address,
      guardedToken: DEMO_USDC,
    },
    pending: { pass, signature: passSignature },
    usedNonces: new Set<string>(),
  };
  const callData = encodeFunctionData({
    abi: [
      {
        type: "function",
        name: "transfer",
        stateMutability: "nonpayable",
        inputs: [
          { name: "to", type: "address" },
          { name: "value", type: "uint256" },
        ],
        outputs: [{ name: "", type: "bool" }],
      },
    ] as const,
    functionName: "transfer",
    args: [pass.target, pass.maxAmount],
  });
  const msgData = encodeExecuteCall(DEMO_USDC, 0n, callData);
  const preCheck = await evaluateKernelPreCheck(state, msgData, { blockTimestamp: BigInt(NOW) });
  if (!preCheck.ok) {
    return { allowed: false, result: preCheck.reason, receiptDigest, transactions: [] };
  }

  const capabilities = getBuilderCodeCapabilities();
  const transactions = [
    {
      kind: "userOperation",
      purpose: "registerClearancePass",
      hook: HOOK_ADDRESS,
      builderCode: BASE_BUILDER_CODE,
      dataSuffix: capabilities.dataSuffix.value,
    },
    {
      kind: "userOperation",
      purpose: "USDC transfer",
      token: DEMO_USDC,
      to: pass.target,
      amount: pass.maxAmount.toString(),
      builderCode: BASE_BUILDER_CODE,
      dataSuffix: capabilities.dataSuffix.value,
      digest: receiptDigest,
    },
  ];
  return {
    allowed: true,
    result: "BOUND",
    receiptDigest,
    pass,
    passSignature,
    transactions,
  };
}

const consumedDigests = new Set<string>();

function processedAddress(value: unknown): Address {
  return getAddress(String(value));
}

/** Check the ClearancePass fields against the verified payment terms. */
export async function checkClearancePassMatchesTerms(
  pass: ClearancePass,
  expected: { payer: Address; payTo: Address; asset: Address; amount: bigint },
): Promise<{ ok: true } | { ok: false; reason: string }> {
  if (pass.smartAccount.toLowerCase() !== expected.payer.toLowerCase()) {
    return { ok: false, reason: "PASS_ACCOUNT_MISMATCH" };
  }
  if (pass.target.toLowerCase() !== expected.payTo.toLowerCase()) {
    return { ok: false, reason: "PASS_TARGET_MISMATCH" };
  }
  if (pass.token.toLowerCase() !== expected.asset.toLowerCase()) {
    return { ok: false, reason: "PASS_TOKEN_MISMATCH" };
  }
  if (pass.maxAmount !== expected.amount) {
    return { ok: false, reason: "PASS_AMOUNT_MISMATCH" };
  }
  return { ok: true };
}

export interface HookState {
  config: { initialized: boolean; valid8Signer: Address; guardedToken: Address };
  pending: { pass: ClearancePass; signature: Hex } | null;
  usedNonces: Set<string>;
}

export function encodeExecuteCall(target: Address, value: bigint, callData: Hex): Hex {
  const executionCalldata = encodePacked(
    ["address", "uint256", "bytes"],
    [target, value, callData],
  );
  return encodeFunctionData({
    abi: [
      {
        type: "function",
        name: "execute",
        stateMutability: "payable",
        inputs: [
          { name: "mode", type: "bytes32" },
          { name: "executionCalldata", type: "bytes" },
        ],
        outputs: [],
      },
    ] as const,
    functionName: "execute",
    args: [`0x${"00".repeat(32)}`, executionCalldata],
  });
}

/**
 * Offline reference of Valid8KernelHook.preCheck for one single call. The Solidity hook
 * is the source of truth; this mirror covers the same acceptance and rejection rules.
 */
export async function evaluateKernelPreCheck(
  state: HookState,
  msgData: Hex,
  options: { hookAddress?: Address; chainId?: number; blockTimestamp?: bigint; callSender?: Address } = {},
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const hookAddress = options.hookAddress ?? HOOK_ADDRESS;
  const chainId = options.chainId ?? DEMO_CHAIN_ID;
  const blockTimestamp = options.blockTimestamp ?? BigInt(NOW);
  const smartAccount = options.callSender ?? SMART_ACCOUNT;
  const fail = (reason: string) => ({ ok: false as const, reason });

  if (!state.config.initialized) return fail("NOT_INITIALIZED");
  let target: Address;
  let value: bigint;
  let callData: Hex;
  try {
    const selector = msgData.slice(0, 10).toLowerCase();
    if (selector !== EXECUTE_SELECTOR) return fail("UNSUPPORTED_EXECUTE_SELECTOR");
    const args = decodeAbiParameters(parseAbiParameters("bytes32, bytes"), `0x${msgData.slice(10)}` as Hex);
    const mode = args[0];
    const callType = Number((BigInt(mode) >> 248n) & 0xffn);
    if (callType !== 0) return fail("UNSUPPORTED_CALL_TYPE");
    const hex = args[1].slice(2);
    target = getAddress(`0x${hex.slice(0, 40)}` as Address);
    value = BigInt(`0x${hex.slice(40, 104)}`);
    callData = `0x${hex.slice(104)}` as Hex;
  } catch {
    return fail("MALFORMED_EXECUTION");
  }

  if (
    target === hookAddress &&
    value === 0n &&
    callData.slice(0, 10).toLowerCase() === REGISTER_SELECTOR
  ) {
    return { ok: true };
  }
  if (target.toLowerCase() !== state.config.guardedToken.toLowerCase()) {
    return fail("UNSUPPORTED_TARGET");
  }
  if (value !== 0n) return fail("NATIVE_VALUE_NOT_ALLOWED");
  if (!state.pending) return fail("PASS_REQUIRED");

  const { pass, signature } = state.pending;
  if (pass.smartAccount.toLowerCase() !== smartAccount.toLowerCase()) {
    return fail("ACCOUNT_MISMATCH");
  }
  if (pass.token.toLowerCase() !== state.config.guardedToken.toLowerCase()) {
    return fail("TOKEN_MISMATCH");
  }
  if (pass.target === getAddress("0x0000000000000000000000000000000000000000")) {
    return fail("TARGET_ZERO");
  }
  if (blockTimestamp > pass.validUntil) return fail("EXPIRED");
  const nonceKey = `${pass.smartAccount.toLowerCase()}:${pass.nonce.toLowerCase()}`;
  if (state.usedNonces.has(nonceKey)) return fail("REPLAY");

  const hexSig = signature.slice(2);
  if (hexSig.length !== 130) return fail("SIGNATURE_LENGTH");
  const r = BigInt(`0x${hexSig.slice(0, 64)}`);
  const s = BigInt(`0x${hexSig.slice(64, 128)}`);
  const v = parseInt(hexSig.slice(128, 130), 16);
  if (r === 0n) return fail("SIGNATURE_ZERO");
  if (v !== 27 && v !== 28) return fail("SIGNATURE_V");
  if (s > LOW_S_MAX) return fail("HIGH_S");

  const digest = hashTypedData({
    domain: clearancePassDomain(hookAddress, chainId),
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
  });
  let recovered: Address;
  try {
    recovered = await recoverAddress({ hash: digest, signature });
  } catch {
    return fail("SIGNATURE_LENGTH");
  }
  if (recovered === getAddress("0x0000000000000000000000000000000000000000")) {
    return fail("SIGNATURE_SIGNER_ZERO");
  }
  if (recovered.toLowerCase() !== state.config.valid8Signer.toLowerCase()) {
    return fail("SIGNER_MISMATCH");
  }

  if (callData.length !== 138) return fail("BAD_TOKEN_CALLDATA");
  const selector = callData.slice(0, 10).toLowerCase();
  if (selector !== TRANSFER_SELECTOR && selector !== APPROVE_SELECTOR) {
    return fail("UNSUPPORTED_TOKEN_SELECTOR");
  }
  const [recipient, amount] = decodeAbiParameters(
    parseAbiParameters("address, uint256"),
    `0x${callData.slice(10)}` as Hex,
  );
  if (getAddress(recipient).toLowerCase() !== pass.target.toLowerCase()) {
    return fail("TARGET_MISMATCH");
  }
  if (amount > pass.maxAmount) return fail("AMOUNT_EXCEEDS");

  state.usedNonces.add(nonceKey);
  state.pending = null;
  return { ok: true };
}

export interface DemoBlockedCase {
  name: string;
  result: string;
  builderCode: string;
}

export interface DemoReport {
  accepted: SessionDecision;
  blocked: DemoBlockedCase[];
  builderCode: string;
}

/** Run one accepted transfer and several blocked transfers offline. */
export async function runDemo(): Promise<DemoReport> {
  consumedDigests.clear();
  const accepted = await evaluateSessionPolicy();
  const blocked: DemoBlockedCase[] = [];

  const expired = await evaluateSessionPolicy({ now: EXPIRY + 1 });
  blocked.push({ name: "receipt_expired", result: expired.result, builderCode: BASE_BUILDER_CODE });

  const wrongTerms = await evaluateSessionPolicy({
    accepted: makeAccepted({ payTo: OTHER_PAY_TO }),
    receiptAccepted: makeAccepted(),
  });
  blocked.push({ name: "terms_mismatch", result: wrongTerms.result, builderCode: BASE_BUILDER_CODE });

  const replay = await evaluateSessionPolicy();
  blocked.push({ name: "digest_replay", result: replay.result, builderCode: BASE_BUILDER_CODE });

  const badSignature = await evaluateSessionPolicy({
    signer: () => `0x${"00".repeat(64)}`,
  });
  blocked.push({ name: "bad_receipt_signature", result: badSignature.result, builderCode: BASE_BUILDER_CODE });

  // Hook-level rejections on an otherwise valid pass.
  const { jwks } = buildIssuerJwks();
  void jwks;
  const signerAccount = privateKeyToAccount(PASS_SIGNER_KEY);
  const basePass: ClearancePass = {
    smartAccount: SMART_ACCOUNT,
    target: PAY_TO,
    token: DEMO_USDC,
    maxAmount: 50000n,
    validUntil: BigInt(EXPIRY),
    nonce: `0x${createHash("sha256").update("demo-nonce").digest("hex")}` as Hex,
  };
  const baseSig = await signerAccount.signTypedData({
    domain: clearancePassDomain(),
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: basePass,
  });
  const freshState = (): HookState => ({
    config: { initialized: true, valid8Signer: signerAccount.address, guardedToken: DEMO_USDC },
    pending: { pass: basePass, signature: baseSig },
    usedNonces: new Set<string>(),
  });
  const transferData = (to: Address, amount: bigint) =>
    encodeFunctionData({
      abi: [
        {
          type: "function",
          name: "transfer",
          stateMutability: "nonpayable",
          inputs: [
            { name: "to", type: "address" },
            { name: "value", type: "uint256" },
          ],
          outputs: [{ name: "", type: "bool" }],
        },
      ] as const,
      functionName: "transfer",
      args: [to, amount],
    });
  const overAmount = await evaluateKernelPreCheck(
    freshState(),
    encodeExecuteCall(DEMO_USDC, 0n, transferData(PAY_TO, 50001n)),
  );
  blocked.push({ name: "amount_exceeds_pass", result: overAmount.ok ? "ALLOWED" : overAmount.reason, builderCode: BASE_BUILDER_CODE });
  const wrongRecipient = await evaluateKernelPreCheck(
    freshState(),
    encodeExecuteCall(DEMO_USDC, 0n, transferData(OTHER_PAY_TO, 50000n)),
  );
  blocked.push({ name: "recipient_mismatch", result: wrongRecipient.ok ? "ALLOWED" : wrongRecipient.reason, builderCode: BASE_BUILDER_CODE });
  const expiredPass = await evaluateKernelPreCheck(
    freshState(),
    encodeExecuteCall(DEMO_USDC, 0n, transferData(PAY_TO, 50000n)),
    { blockTimestamp: BigInt(EXPIRY) + 1n },
  );
  blocked.push({ name: "pass_expired", result: expiredPass.ok ? "ALLOWED" : expiredPass.reason, builderCode: BASE_BUILDER_CODE });
  const wrongChainState = freshState();
  const wrongChain = await evaluateKernelPreCheck(
    wrongChainState,
    encodeExecuteCall(DEMO_USDC, 0n, transferData(PAY_TO, 50000n)),
    { chainId: 8453 },
  );
  blocked.push({ name: "wrong_chain_pass", result: wrongChain.ok ? "ALLOWED" : wrongChain.reason, builderCode: BASE_BUILDER_CODE });
  const consumed = freshState();
  const transferCalldata = transferData(PAY_TO, 50000n);
  const first = await evaluateKernelPreCheck(
    consumed,
    encodeExecuteCall(DEMO_USDC, 0n, transferCalldata),
  );
  const second = await evaluateKernelPreCheck(
    consumed,
    encodeExecuteCall(DEMO_USDC, 0n, transferCalldata),
  );
  blocked.push({ name: "pass_replay", result: second.ok ? "ALLOWED" : second.reason, builderCode: BASE_BUILDER_CODE });
  void first;

  const report: DemoReport = { accepted, blocked, builderCode: BASE_BUILDER_CODE };
  printReport(report);
  return report;
}

export function printReport(report: DemoReport): void {
  console.log(
    JSON.stringify(
      {
        builderCode: report.builderCode,
        accepted: {
          allowed: report.accepted.allowed,
          result: report.accepted.result,
          receiptDigest: report.accepted.receiptDigest,
          transactions: report.accepted.transactions,
        },
        blocked: report.blocked,
      },
      null,
      2,
    ),
  );
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/")}`) {
  runDemo().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  });
}
