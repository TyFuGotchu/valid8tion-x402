import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  decodeAbiParameters,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  hashTypedData,
  parseAbiParameters,
  recoverAddress,
  type Address,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";

// Reference evaluator for Valid8UniversalHook.sol. It mirrors preCheck and _classify so the
// acceptance/rejection matrix covers the same rules as the compiled Solidity contract.

const HOOK = getAddress("0x0000000000000000000000000000000000007579");
const OTHER_HOOK = getAddress("0x000000000000000000000000000000000000757a");
const SMART_ACCOUNT = getAddress("0x000000000000000000000000000000000000a11c");
const BASE_USDC = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const OTHER_TOKEN = getAddress("0x912ce59144191c1204e64559fe8253a0e49e6548");
const PAY_TO = getAddress("0x000000000000000000000000000000000000b0b0");
const OTHER_PAY_TO = getAddress("0x000000000000000000000000000000000000bad0");
const ZERO = getAddress("0x0000000000000000000000000000000000000000");
const LIVE_SIGNER = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");
const CHAIN_ID = 8453;
const BLOCK_TIMESTAMP = 1_800_000_000n;

const LOW_S_MAX = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const EXECUTE_SELECTOR = "0xe9ae5c53";
const EXECUTE_FROM_EXECUTOR_SELECTOR = "0xd691c964";
const REGISTER_SELECTOR = "0xc8083f60";
const TRANSFER_SELECTOR = "0xa9059cbb";
const TRANSFER_FROM_SELECTOR = "0x23b872dd";
const APPROVE_SELECTOR = "0x095ea7b3";

const CLEARANCE_PASS_TYPE =
  "ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)";
const DOMAIN_TYPE =
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

const CLEARANCE_PASS_TYPES = {
  ClearancePass: [
    { name: "smartAccount", type: "address" },
    { name: "target", type: "address" },
    { name: "token", type: "address" },
    { name: "maxAmount", type: "uint256" },
    { name: "validUntil", type: "uint64" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

const EXECUTE_ABI = [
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
] as const;

const REGISTER_ABI = [
  {
    type: "function",
    name: "registerClearancePass",
    stateMutability: "nonpayable",
    inputs: [
      {
        name: "pass",
        type: "tuple",
        components: [
          { name: "smartAccount", type: "address" },
          { name: "target", type: "address" },
          { name: "token", type: "address" },
          { name: "maxAmount", type: "uint256" },
          { name: "validUntil", type: "uint64" },
          { name: "nonce", type: "bytes32" },
        ],
      },
      { name: "signature", type: "bytes" },
    ],
    outputs: [],
  },
] as const;

const ERC20_ABI = [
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
  {
    type: "function",
    name: "approve",
    stateMutability: "nonpayable",
    inputs: [
      { name: "spender", type: "address" },
      { name: "value", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "transferFrom",
    stateMutability: "nonpayable",
    inputs: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

const EXECUTION_ARRAY_PARAMS = [
  {
    name: "calls",
    type: "tuple[]",
    components: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "callData", type: "bytes" },
    ],
  },
] as const;

type ClearancePass = {
  smartAccount: Address;
  target: Address;
  token: Address;
  maxAmount: bigint;
  validUntil: bigint;
  nonce: Hex;
};

type Execution = { target: Address; value: bigint; callData: Hex };

type HookState = {
  config: { valid8Signer: Address; owner: Address; initialized: boolean };
  pending: { pass: ClearancePass; signature: Hex } | null;
  usedNonces: Set<string>;
};

type Rejection =
  | "NOT_INITIALIZED"
  | "UNSUPPORTED_EXECUTION_SELECTOR"
  | "INVALID_EXECUTION_CALLDATA"
  | "EMPTY_BATCH"
  | "UNSUPPORTED_CALL_TYPE"
  | "REGISTRATION_IN_BATCH"
  | "MULTIPLE_GUARDED_ACTIONS"
  | "MIXED_NATIVE_TOKEN_CALL"
  | "TARGET_ZERO"
  | "PASS_REQUIRED"
  | "ACCOUNT_MISMATCH"
  | "ASSET_MISMATCH"
  | "RECIPIENT_MISMATCH"
  | "AMOUNT_EXCEEDS"
  | "EXPIRED"
  | "REPLAY"
  | "SIGNATURE_LENGTH"
  | "SIGNATURE_V"
  | "HIGH_S"
  | "SIGNATURE_SIGNER_ZERO"
  | "SIGNER_MISMATCH"
  | "INVALID_TOKEN_CALLDATA"
  | "UNSUPPORTED_TRANSFER_FROM";

function domain(verifyingContract: Address = HOOK, chainId: number = CHAIN_ID) {
  return { name: "Valid8KernelHook", version: "1", chainId, verifyingContract } as const;
}

function makePass(overrides: Partial<ClearancePass> = {}): ClearancePass {
  return {
    smartAccount: SMART_ACCOUNT,
    target: PAY_TO,
    token: BASE_USDC,
    maxAmount: 50_000n,
    validUntil: BLOCK_TIMESTAMP + 900n,
    nonce: `0x${"11".repeat(32)}` as Hex,
    ...overrides,
  };
}

async function signPass(
  signer: PrivateKeyAccount,
  pass: ClearancePass,
  d: ReturnType<typeof domain> = domain(),
): Promise<Hex> {
  return signer.signTypedData({
    domain: d,
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
  });
}

function tokenTransfer(to: Address, amount: bigint): Hex {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [to, amount] });
}

function tokenApprove(spender: Address, amount: bigint): Hex {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: "approve", args: [spender, amount] });
}

function tokenTransferFrom(from: Address, to: Address, amount: bigint): Hex {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: "transferFrom", args: [from, to, amount] });
}

function buildSingle(target: Address, value: bigint, callData: Hex): Hex {
  const executionCalldata = encodePacked(["address", "uint256", "bytes"], [target, value, callData]);
  return encodeFunctionData({
    abi: EXECUTE_ABI,
    functionName: "execute",
    args: [`0x${"00".padEnd(64, "0")}` as Hex, executionCalldata],
  });
}

function buildBatch(calls: Execution[]): Hex {
  const executionCalldata = encodeAbiParameters(EXECUTION_ARRAY_PARAMS, [calls]);
  return encodeFunctionData({
    abi: EXECUTE_ABI,
    functionName: "execute",
    args: [`0x${"01".padEnd(64, "0")}` as Hex, executionCalldata],
  });
}

function decodeExecute(msgData: Hex): { error: Rejection } | { calls: Execution[] } {
  const selector = msgData.slice(0, 10).toLowerCase();
  if (selector !== EXECUTE_SELECTOR && selector !== EXECUTE_FROM_EXECUTOR_SELECTOR) {
    return { error: "UNSUPPORTED_EXECUTION_SELECTOR" };
  }
  let mode: Hex;
  let executionCalldata: Hex;
  try {
    [mode, executionCalldata] = decodeAbiParameters(
      parseAbiParameters("bytes32, bytes"),
      `0x${msgData.slice(10)}` as Hex,
    );
  } catch {
    return { error: "INVALID_EXECUTION_CALLDATA" };
  }
  const callType = mode.slice(2, 4);
  if (callType === "00") {
    const hex = executionCalldata.slice(2);
    if (hex.length < 104) return { error: "INVALID_EXECUTION_CALLDATA" };
    return {
      calls: [
        {
          target: getAddress(`0x${hex.slice(0, 40)}` as Address),
          value: BigInt(`0x${hex.slice(40, 104)}`),
          callData: `0x${hex.slice(104)}` as Hex,
        },
      ],
    };
  }
  if (callType === "01") {
    const [calls] = decodeAbiParameters(EXECUTION_ARRAY_PARAMS, executionCalldata) as readonly [
      readonly Execution[],
    ];
    if (calls.length === 0) return { error: "EMPTY_BATCH" };
    return { calls: calls.map((call) => ({ ...call })) };
  }
  return { error: "UNSUPPORTED_CALL_TYPE" };
}

function isTokenSelector(selector: string): boolean {
  return (
    selector === TRANSFER_SELECTOR ||
    selector === TRANSFER_FROM_SELECTOR ||
    selector === APPROVE_SELECTOR
  );
}

function isRegistrationSelfCall(call: Execution): boolean {
  return call.target.toLowerCase() === HOOK.toLowerCase() &&
    call.value === 0n &&
    call.callData.slice(0, 10).toLowerCase() === REGISTER_SELECTOR;
}

type GuardedAction = { kind: "native" | "token"; asset: Address; recipient: Address; amount: bigint };

function classify(call: Execution): { error: Rejection } | { action: GuardedAction | null } {
  if (call.value > 0n) {
    if (call.callData.length >= 10 && isTokenSelector(call.callData.slice(0, 10).toLowerCase())) {
      return { error: "MIXED_NATIVE_TOKEN_CALL" };
    }
    if (call.target === ZERO) return { error: "TARGET_ZERO" };
    return { action: { kind: "native", asset: ZERO, recipient: call.target, amount: call.value } };
  }
  if (call.callData.length < 10) return { action: null };
  const selector = call.callData.slice(0, 10).toLowerCase();
  if (!isTokenSelector(selector)) return { action: null };
  if (call.target === ZERO) return { error: "TARGET_ZERO" };

  if (selector === TRANSFER_SELECTOR || selector === APPROVE_SELECTOR) {
    if (call.callData.length !== 138) return { error: "INVALID_TOKEN_CALLDATA" };
    const [recipient, amount] = decodeAbiParameters(
      parseAbiParameters("address, uint256"),
      `0x${call.callData.slice(10)}` as Hex,
    );
    return { action: { kind: "token", asset: call.target, recipient: getAddress(recipient), amount } };
  }
  if (call.callData.length !== 202) return { error: "INVALID_TOKEN_CALLDATA" };
  const [from, to, amount] = decodeAbiParameters(
    parseAbiParameters("address, address, uint256"),
    `0x${call.callData.slice(10)}` as Hex,
  );
  if (getAddress(from).toLowerCase() !== SMART_ACCOUNT.toLowerCase()) {
    return { error: "UNSUPPORTED_TRANSFER_FROM" };
  }
  return { action: { kind: "token", asset: call.target, recipient: getAddress(to), amount } };
}

function parseSignature(signature: Hex): { r: bigint; s: bigint; v: number } | null {
  const hex = signature.slice(2);
  if (hex.length !== 130) return null;
  return {
    r: BigInt(`0x${hex.slice(0, 64)}`),
    s: BigInt(`0x${hex.slice(64, 128)}`),
    v: parseInt(hex.slice(128, 130), 16),
  };
}

async function evaluatePreCheck(
  state: HookState,
  msgData: Hex,
  options: { hookAddress?: Address; chainId?: number; blockTimestamp?: bigint } = {},
): Promise<{ ok: true } | { ok: false; reason: Rejection }> {
  const hookAddress = options.hookAddress ?? HOOK;
  const chainId = options.chainId ?? CHAIN_ID;
  const blockTimestamp = options.blockTimestamp ?? BLOCK_TIMESTAMP;
  const fail = (reason: Rejection) => ({ ok: false as const, reason });

  if (!state.config.initialized) return fail("NOT_INITIALIZED");
  const decoded = decodeExecute(msgData);
  if ("error" in decoded) return fail(decoded.error);
  const { calls } = decoded;

  if (calls.length === 1 && isRegistrationSelfCall(calls[0])) return { ok: true };

  let guardedCount = 0;
  let covered: GuardedAction | null = null;
  for (const call of calls) {
    if (isRegistrationSelfCall(call)) return fail("REGISTRATION_IN_BATCH");
    const result = classify(call);
    if ("error" in result) return fail(result.error);
    if (result.action) {
      guardedCount += 1;
      if (guardedCount > 1) return fail("MULTIPLE_GUARDED_ACTIONS");
      covered = result.action;
    }
  }
  if (guardedCount === 0) return { ok: true };

  const action = covered as GuardedAction;
  if (!state.pending) return fail("PASS_REQUIRED");
  const { pass, signature } = state.pending;
  if (pass.smartAccount.toLowerCase() !== SMART_ACCOUNT.toLowerCase()) return fail("ACCOUNT_MISMATCH");
  if (action.asset.toLowerCase() !== pass.token.toLowerCase()) return fail("ASSET_MISMATCH");
  if (action.recipient.toLowerCase() !== pass.target.toLowerCase()) return fail("RECIPIENT_MISMATCH");
  if (action.amount > pass.maxAmount) return fail("AMOUNT_EXCEEDS");
  if (blockTimestamp > pass.validUntil) return fail("EXPIRED");
  if (pass.target === ZERO) return fail("TARGET_ZERO");

  const nonceKey = `${pass.smartAccount.toLowerCase()}:${pass.nonce.toLowerCase()}`;
  if (state.usedNonces.has(nonceKey)) return fail("REPLAY");

  const parsed = parseSignature(signature);
  if (!parsed) return fail("SIGNATURE_LENGTH");
  if (parsed.v !== 27 && parsed.v !== 28) return fail("SIGNATURE_V");
  if (parsed.s > LOW_S_MAX) return fail("HIGH_S");
  if (parsed.r === 0n || parsed.s === 0n) return fail("SIGNATURE_SIGNER_ZERO");

  const digest = hashTypedData({
    domain: domain(hookAddress, chainId),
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
  if (recovered === ZERO) return fail("SIGNATURE_SIGNER_ZERO");
  if (recovered.toLowerCase() !== state.config.valid8Signer.toLowerCase()) return fail("SIGNER_MISMATCH");

  state.usedNonces.add(nonceKey);
  state.pending = null;
  return { ok: true };
}

function freshState(): { state: HookState; signer: PrivateKeyAccount } {
  const signer = privateKeyToAccount(generatePrivateKey());
  return {
    signer,
    state: {
      config: { valid8Signer: signer.address, owner: SMART_ACCOUNT, initialized: true },
      pending: null,
      usedNonces: new Set<string>(),
    },
  };
}

describe("Valid8UniversalHook source and EIP-712 parity", () => {
  it("matches the Phase 1 EIP-712 domain, struct, signer and selectors", () => {
    const source = readFileSync(
      fileURLToPath(new URL("./Valid8UniversalHook.sol", import.meta.url)),
      "utf8",
    );
    expect(source).toContain(`keccak256("${CLEARANCE_PASS_TYPE}")`);
    expect(source).toContain(`keccak256("${DOMAIN_TYPE}")`);
    expect(source).toContain('EIP712_NAME = "Valid8KernelHook"');
    expect(source).toContain('EIP712_VERSION = "1"');
    expect(source).toContain("0x322d97c9a57B828808950c74ab8e091812FFb41e");
    expect(source).toContain("EXECUTE_SELECTOR = bytes4(0xe9ae5c53)");
    expect(source).toContain("EXECUTE_FROM_EXECUTOR_SELECTOR = bytes4(0xd691c964)");
    expect(source).toContain("TRANSFER_SELECTOR = bytes4(0xa9059cbb)");
    expect(source).toContain("TRANSFER_FROM_SELECTOR = bytes4(0x23b872dd)");
    expect(source).toContain("APPROVE_SELECTOR = bytes4(0x095ea7b3)");
    expect(source).toContain("registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)");
    expect(source).toContain("function rotateValid8Signer");
    expect(source).toContain("event Valid8SignerRotated");
    expect(source).toContain("CALLTYPE_BATCH");
    expect(source).toContain("MultipleGuardedActions");
    expect(source).toContain("ECDSA_LOW_S_MAX");
    expect(source).toContain("recovered == address(0)");

    expect(EXECUTE_SELECTOR).toBe("0xe9ae5c53");
    expect(EXECUTE_FROM_EXECUTOR_SELECTOR).toBe("0xd691c964");
    expect(REGISTER_SELECTOR).toBe("0xc8083f60");
    expect(TRANSFER_SELECTOR).toBe("0xa9059cbb");
    expect(TRANSFER_FROM_SELECTOR).toBe("0x23b872dd");
    expect(APPROVE_SELECTOR).toBe("0x095ea7b3");
    expect(LIVE_SIGNER).toBe("0x322d97c9a57B828808950c74ab8e091812FFb41e");
  });
});

describe("Valid8UniversalHook multi-asset and batch rules", () => {
  it("accepts transfer for any ERC-20 token and consumes the nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: OTHER_TOKEN, target: PAY_TO });
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(await evaluatePreCheck(state, buildSingle(OTHER_TOKEN, 0n, tokenTransfer(PAY_TO, 50_000n)))).toEqual({
      ok: true,
    });
    expect(state.pending).toBeNull();
    expect(state.usedNonces.size).toBe(1);
  });

  it("accepts approve and transferFrom from the smart account", async () => {
    const { signer, state } = freshState();
    const approvePass = makePass({ token: OTHER_TOKEN, target: OTHER_PAY_TO, nonce: `0x${"21".repeat(32)}` as Hex });
    state.pending = { pass: approvePass, signature: await signPass(signer, approvePass) };
    expect(await evaluatePreCheck(state, buildSingle(OTHER_TOKEN, 0n, tokenApprove(OTHER_PAY_TO, 25_000n)))).toEqual({
      ok: true,
    });

    const transferFromPass = makePass({ token: BASE_USDC, target: PAY_TO, nonce: `0x${"22".repeat(32)}` as Hex });
    state.pending = { pass: transferFromPass, signature: await signPass(signer, transferFromPass) };
    expect(
      await evaluatePreCheck(
        state,
        buildSingle(BASE_USDC, 0n, tokenTransferFrom(SMART_ACCOUNT, PAY_TO, 49_000n)),
      ),
    ).toEqual({ ok: true });
  });

  it("rejects transferFrom from another owner", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluatePreCheck(
        state,
        buildSingle(BASE_USDC, 0n, tokenTransferFrom(OTHER_PAY_TO, PAY_TO, 1_000n)),
      ),
    ).toEqual({ ok: false, reason: "UNSUPPORTED_TRANSFER_FROM" });
  });

  it("accepts a native gas token transfer with asset address(0)", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: ZERO, target: PAY_TO, maxAmount: 1_000_000_000_000_000_000n });
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluatePreCheck(state, buildSingle(PAY_TO, 1_000_000_000_000_000_000n, "0x")),
    ).toEqual({ ok: true });
  });

  it("accepts a batch with one authorized transfer and a benign call", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: OTHER_TOKEN });
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildBatch([
      { target: OTHER_TOKEN, value: 0n, callData: tokenTransfer(PAY_TO, 40_000n) },
      { target: OTHER_PAY_TO, value: 0n, callData: "0x12345678" as Hex },
    ]);
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: true });
    expect(state.usedNonces.size).toBe(1);
  });

  it("reverts a batch bypass with an authorized call and a hidden unauthorized ERC-20 transfer", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: BASE_USDC, target: PAY_TO });
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildBatch([
      { target: BASE_USDC, value: 0n, callData: tokenTransfer(PAY_TO, 10_000n) },
      { target: OTHER_TOKEN, value: 0n, callData: tokenTransfer(OTHER_PAY_TO, 1n) },
    ]);
    expect(await evaluatePreCheck(state, msgData)).toEqual({
      ok: false,
      reason: "MULTIPLE_GUARDED_ACTIONS",
    });
    expect(state.pending).not.toBeNull();
    expect(state.usedNonces.size).toBe(0);
  });

  it("reverts registration inside a multi-call batch", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const registerData = encodeFunctionData({
      abi: REGISTER_ABI,
      functionName: "registerClearancePass",
      args: [pass, signature],
    });
    const msgData = buildBatch([
      { target: HOOK, value: 0n, callData: registerData },
      { target: BASE_USDC, value: 0n, callData: tokenTransfer(PAY_TO, 10_000n) },
    ]);
    expect(await evaluatePreCheck(state, msgData)).toEqual({
      ok: false,
      reason: "REGISTRATION_IN_BATCH",
    });
  });

  it("allows a single registration self-call without consuming a pending pass", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    const registerData = encodeFunctionData({
      abi: REGISTER_ABI,
      functionName: "registerClearancePass",
      args: [pass, state.pending.signature],
    });
    expect(await evaluatePreCheck(state, buildSingle(HOOK, 0n, registerData))).toEqual({ ok: true });
    expect(state.pending).not.toBeNull();
    expect(state.usedNonces.size).toBe(0);
  });

  it("rejects an expired pass", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ validUntil: BLOCK_TIMESTAMP - 1n });
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(await evaluatePreCheck(state, buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n)))).toEqual({
      ok: false,
      reason: "EXPIRED",
    });
  });

  it("rejects replay of an already used nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const msgData = buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n));
    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: true });
    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "REPLAY" });
  });

  it("rejects cross-chain and cross-contract replay", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const msgData = buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n));

    state.pending = { pass, signature: await signPass(signer, pass, domain(HOOK, 1)) };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "SIGNER_MISMATCH" });

    state.pending = { pass, signature: await signPass(signer, pass, domain(OTHER_HOOK, CHAIN_ID)) };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "SIGNER_MISMATCH" });
  });

  it("rejects wrong asset, wrong recipient, and amount above the cap", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: BASE_USDC, target: PAY_TO, maxAmount: 50_000n });
    const signature = await signPass(signer, pass);

    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, buildSingle(OTHER_TOKEN, 0n, tokenTransfer(PAY_TO, 1n)))).toEqual({
      ok: false,
      reason: "ASSET_MISMATCH",
    });

    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, buildSingle(BASE_USDC, 0n, tokenTransfer(OTHER_PAY_TO, 1n)))).toEqual({
      ok: false,
      reason: "RECIPIENT_MISMATCH",
    });

    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_001n)))).toEqual({
      ok: false,
      reason: "AMOUNT_EXCEEDS",
    });

    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, buildSingle(BASE_USDC, 1n, "0x"))).toEqual({
      ok: false,
      reason: "ASSET_MISMATCH",
    });
  });

  it("rejects a high-s malleable signature, invalid v, and zero-address recovery", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const parsed = parseSignature(signature);
    expect(parsed).not.toBeNull();
    if (!parsed) return;
    const msgData = buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n));

    const highS = SECP256K1_N - parsed.s;
    const malleable = `0x${parsed.r.toString(16).padStart(64, "0")}${highS
      .toString(16)
      .padStart(64, "0")}${(parsed.v === 27 ? 28 : 27).toString(16).padStart(2, "0")}` as Hex;
    expect(highS > LOW_S_MAX).toBe(true);
    state.pending = { pass, signature: malleable };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "HIGH_S" });

    const badV = `0x${signature.slice(2, 130)}1d` as Hex;
    state.pending = { pass, signature: badV };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "SIGNATURE_V" });

    const zeroRecovery = `0x${"00".repeat(32)}${"00".repeat(32)}1b` as Hex;
    state.pending = { pass, signature: zeroRecovery };
    expect(await evaluatePreCheck(state, msgData)).toEqual({
      ok: false,
      reason: "SIGNATURE_SIGNER_ZERO",
    });
  });

  it("requires initialization and a pending pass before a guarded call", async () => {
    const { state } = freshState();
    const msgData = buildSingle(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "PASS_REQUIRED" });
    const uninitialized = { ...state, config: { ...state.config, initialized: false } };
    expect(await evaluatePreCheck(uninitialized, msgData)).toEqual({
      ok: false,
      reason: "NOT_INITIALIZED",
    });
  });

  it("rejects unsupported selectors, call types, and mixed native-token calls", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ token: ZERO, target: PAY_TO });
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(await evaluatePreCheck(state, "0xdeadbeef" as Hex)).toEqual({
      ok: false,
      reason: "UNSUPPORTED_EXECUTION_SELECTOR",
    });
    const delegateMode = encodeFunctionData({
      abi: EXECUTE_ABI,
      functionName: "execute",
      args: [`0x${"ff".padEnd(64, "0")}` as Hex, "0x" as Hex],
    });
    expect(await evaluatePreCheck(state, delegateMode)).toEqual({
      ok: false,
      reason: "UNSUPPORTED_CALL_TYPE",
    });
    expect(
      await evaluatePreCheck(state, buildSingle(BASE_USDC, 1n, tokenTransfer(PAY_TO, 1n))),
    ).toEqual({ ok: false, reason: "MIXED_NATIVE_TOKEN_CALL" });
  });
});
