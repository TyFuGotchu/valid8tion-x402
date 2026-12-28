import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  hashTypedData,
  keccak256,
  parseAbiParameters,
  recoverAddress,
  toBytes,
  toFunctionSelector,
  type Address,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";

// ABI and EIP-712 parity test for Valid8KernelHook.sol. The reference evaluator below mirrors the
// Solidity preCheck rules so the test vectors cover the same acceptance/rejection matrix. Foundry
// users can run the same scenarios against the compiled hook with the constants asserted here.

const HOOK = getAddress("0x0000000000000000000000000000000000007579");
const SMART_ACCOUNT = getAddress("0x000000000000000000000000000000000000a11c");
const BASE_USDC = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const PAY_TO = getAddress("0x000000000000000000000000000000000000b0b0");
const OTHER_PAY_TO = getAddress("0x000000000000000000000000000000000000bad0");
const LIVE_SIGNER = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");
const CHAIN_ID = 8453;
const BLOCK_TIMESTAMP = 1_800_000_000n;

const LOW_S_MAX = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const EXECUTE_SELECTOR = toFunctionSelector("execute(bytes32,bytes)");
const EXECUTE_FROM_EXECUTOR_SELECTOR = toFunctionSelector("executeFromExecutor(bytes32,bytes)");
const REGISTER_SELECTOR = toFunctionSelector(
  "registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)",
);
const TRANSFER_SELECTOR = toFunctionSelector("transfer(address,uint256)");
const APPROVE_SELECTOR = toFunctionSelector("approve(address,uint256)");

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

const KERNEL_EXECUTE_ABI = [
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

const VALID8_HOOK_ABI = [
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
] as const;

type ClearancePass = {
  smartAccount: Address;
  target: Address;
  token: Address;
  maxAmount: bigint;
  validUntil: bigint;
  nonce: Hex;
};

type HookState = {
  config: { valid8Signer: Address; guardedToken: Address; initialized: boolean };
  pending: { pass: ClearancePass; signature: Hex } | null;
  usedNonces: Set<string>;
};

type Rejection =
  | "NOT_INITIALIZED"
  | "UNSUPPORTED_EXECUTION_SELECTOR"
  | "UNSUPPORTED_CALL_TYPE"
  | "UNSUPPORTED_TARGET"
  | "NATIVE_VALUE_NOT_ALLOWED"
  | "PASS_REQUIRED"
  | "ACCOUNT_MISMATCH"
  | "TOKEN_MISMATCH"
  | "TARGET_ZERO"
  | "EXPIRED"
  | "REPLAY"
  | "SIGNATURE_LENGTH"
  | "SIGNATURE_V"
  | "HIGH_S"
  | "SIGNATURE_SIGNER_ZERO"
  | "SIGNER_MISMATCH"
  | "BAD_TOKEN_CALLDATA"
  | "UNSUPPORTED_TOKEN_SELECTOR"
  | "TARGET_MISMATCH"
  | "AMOUNT_EXCEEDS";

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

function buildExecuteCalldata(
  target: Address,
  value: bigint,
  callData: Hex,
  callType: "single" | "batch" | "delegatecall" = "single",
): Hex {
  const executionCalldata = encodePacked(["address", "uint256", "bytes"], [target, value, callData]);
  const firstByte = callType === "single" ? "00" : callType === "batch" ? "01" : "ff";
  const mode = `0x${firstByte.padEnd(64, "0")}` as Hex;
  return encodeFunctionData({
    abi: KERNEL_EXECUTE_ABI,
    functionName: "execute",
    args: [mode, executionCalldata],
  });
}

function tokenTransfer(to: Address, amount: bigint): Hex {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [to, amount] });
}

function tokenApprove(spender: Address, amount: bigint): Hex {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: "approve", args: [spender, amount] });
}

function decodeExecute(msgData: Hex): { error: Rejection } | { target: Address; value: bigint; callData: Hex } {
  const selector = msgData.slice(0, 10).toLowerCase();
  if (selector !== EXECUTE_SELECTOR && selector !== EXECUTE_FROM_EXECUTOR_SELECTOR) {
    return { error: "UNSUPPORTED_EXECUTION_SELECTOR" };
  }
  const [mode, executionCalldata] = decodeAbiParameters(
    parseAbiParameters("bytes32, bytes"),
    `0x${msgData.slice(10)}` as Hex,
  );
  const callType = Number((BigInt(mode) >> 248n) & 0xffn);
  if (callType !== 0) return { error: "UNSUPPORTED_CALL_TYPE" };

  const hex = executionCalldata.slice(2);
  const target = getAddress(`0x${hex.slice(0, 40)}` as Address);
  const value = BigInt(`0x${hex.slice(40, 104)}`);
  const callData = `0x${hex.slice(104)}` as Hex;
  return { target, value, callData };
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
  const { target, value, callData } = decoded;

  if (target === hookAddress && value === 0n && callData.slice(0, 10).toLowerCase() === REGISTER_SELECTOR) {
    return { ok: true };
  }

  if (target.toLowerCase() !== state.config.guardedToken.toLowerCase()) return fail("UNSUPPORTED_TARGET");
  if (value !== 0n) return fail("NATIVE_VALUE_NOT_ALLOWED");
  if (!state.pending) return fail("PASS_REQUIRED");

  const { pass, signature } = state.pending;
  if (pass.smartAccount.toLowerCase() !== SMART_ACCOUNT.toLowerCase()) return fail("ACCOUNT_MISMATCH");
  if (pass.token.toLowerCase() !== state.config.guardedToken.toLowerCase()) return fail("TOKEN_MISMATCH");
  if (pass.target === getAddress("0x0000000000000000000000000000000000000000")) return fail("TARGET_ZERO");
  if (blockTimestamp > pass.validUntil) return fail("EXPIRED");

  const nonceKey = `${pass.smartAccount.toLowerCase()}:${pass.nonce.toLowerCase()}`;
  if (state.usedNonces.has(nonceKey)) return fail("REPLAY");

  const parsed = parseSignature(signature);
  if (!parsed) return fail("SIGNATURE_LENGTH");
  if (parsed.v !== 27 && parsed.v !== 28) return fail("SIGNATURE_V");
  if (parsed.s > LOW_S_MAX) return fail("HIGH_S");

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
  if (recovered === getAddress("0x0000000000000000000000000000000000000000")) return fail("SIGNATURE_SIGNER_ZERO");
  if (recovered.toLowerCase() !== state.config.valid8Signer.toLowerCase()) return fail("SIGNER_MISMATCH");

  if (callData.length !== 138) return fail("BAD_TOKEN_CALLDATA"); // 4-byte selector + two 32-byte words
  const selector = callData.slice(0, 10).toLowerCase();
  if (selector !== TRANSFER_SELECTOR && selector !== APPROVE_SELECTOR) return fail("UNSUPPORTED_TOKEN_SELECTOR");
  const [recipient, amount] = decodeAbiParameters(
    parseAbiParameters("address, uint256"),
    `0x${callData.slice(10)}` as Hex,
  );
  if (getAddress(recipient).toLowerCase() !== pass.target.toLowerCase()) return fail("TARGET_MISMATCH");
  if (amount > pass.maxAmount) return fail("AMOUNT_EXCEEDS");

  state.usedNonces.add(nonceKey);
  state.pending = null;
  return { ok: true };
}

function freshState(): { state: HookState; signer: PrivateKeyAccount } {
  const signer = privateKeyToAccount(generatePrivateKey());
  return {
    signer,
    state: {
      config: { valid8Signer: signer.address, guardedToken: BASE_USDC, initialized: true },
      pending: null,
      usedNonces: new Set<string>(),
    },
  };
}

describe("Valid8KernelHook EIP-712 and ABI", () => {
  it("matches the Solidity EIP-712 domain, type hash and function selectors", () => {
    const source = readFileSync(
      fileURLToPath(new URL("./Valid8KernelHook.sol", import.meta.url)),
      "utf8",
    );
    expect(source).toContain(`keccak256("${CLEARANCE_PASS_TYPE}")`);
    expect(source).toContain(`keccak256("${DOMAIN_TYPE}")`);
    expect(source).toContain('EIP712_NAME = "Valid8KernelHook"');
    expect(source).toContain('EIP712_VERSION = "1"');
    expect(source).toContain("EXECUTE_SELECTOR = bytes4(0xe9ae5c53)");
    expect(source).toContain("EXECUTE_FROM_EXECUTOR_SELECTOR = bytes4(0xd691c964)");
    expect(source).toContain("TRANSFER_SELECTOR = bytes4(0xa9059cbb)");
    expect(source).toContain("APPROVE_SELECTOR = bytes4(0x095ea7b3)");
    expect(source).toContain("registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)");

    expect(EXECUTE_SELECTOR).toBe("0xe9ae5c53");
    expect(EXECUTE_FROM_EXECUTOR_SELECTOR).toBe("0xd691c964");
    expect(TRANSFER_SELECTOR).toBe("0xa9059cbb");
    expect(APPROVE_SELECTOR).toBe("0x095ea7b3");
    expect(REGISTER_SELECTOR).toBe("0xc8083f60");

    const pass = makePass();
    const manualDomainSeparator = keccak256(
      encodeAbiParameters(parseAbiParameters("bytes32, bytes32, bytes32, uint256, address"), [
        keccak256(toBytes(DOMAIN_TYPE)),
        keccak256(toBytes("Valid8KernelHook")),
        keccak256(toBytes("1")),
        BigInt(CHAIN_ID),
        HOOK,
      ]),
    );
    const manualStructHash = keccak256(
      encodeAbiParameters(
        parseAbiParameters("bytes32, address, address, address, uint256, uint64, bytes32"),
        [
          keccak256(toBytes(CLEARANCE_PASS_TYPE)),
          pass.smartAccount,
          pass.target,
          pass.token,
          pass.maxAmount,
          pass.validUntil,
          pass.nonce,
        ],
      ),
    );
    const manualDigest = keccak256(concat(["0x1901", manualDomainSeparator, manualStructHash]));
    expect(
      hashTypedData({
        domain: domain(),
        types: CLEARANCE_PASS_TYPES,
        primaryType: "ClearancePass",
        message: pass,
      }),
    ).toBe(manualDigest);
  });

  it("decodes Kernel single-call execution calldata and registerClearancePass calldata", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);

    const executionCalldata = encodePacked(
      ["address", "uint256", "bytes"],
      [BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n)],
    );
    const msgData = encodeFunctionData({
      abi: KERNEL_EXECUTE_ABI,
      functionName: "execute",
      args: [`0x${"00".repeat(32)}` as Hex, executionCalldata],
    });
    // ABI encoding pads executionCalldata (20 + 32 + 68 = 120 bytes) to 32 bytes.
    expect(msgData.length).toBe(2 + (4 + 64 + 32 + 128) * 2);
    const decoded = decodeExecute(msgData);
    expect("error" in decoded).toBe(false);
    if (!("error" in decoded)) {
      expect(decoded.target).toBe(BASE_USDC);
      expect(decoded.value).toBe(0n);
      expect(decoded.callData).toBe(tokenTransfer(PAY_TO, 50_000n));
    }

    const registerData = encodeFunctionData({
      abi: VALID8_HOOK_ABI,
      functionName: "registerClearancePass",
      args: [pass, signature],
    });
    expect(registerData.slice(0, 10)).toBe(REGISTER_SELECTOR);
    const registerDecoded = decodeFunctionData({ abi: VALID8_HOOK_ABI, data: registerData });
    expect(registerDecoded.functionName).toBe("registerClearancePass");
    expect(registerDecoded.args[0]).toEqual(pass);
    expect(registerDecoded.args[1]).toBe(signature);

    // Registration-only self-call is allowed without consuming a pass.
    const registerSelfCall = buildExecuteCalldata(HOOK, 0n, registerData);
    expect(await evaluatePreCheck(state, registerSelfCall)).toEqual({ ok: true });
    expect(state.usedNonces.size).toBe(0);
  });
});

describe("Valid8KernelHook fail-closed preCheck", () => {
  it("accepts a valid pass for a Base USDC transfer and consumes the nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n));

    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: true });
    expect(state.pending).toBeNull();
    expect(state.usedNonces.size).toBe(1);
  });

  it("accepts approve as well as transfer", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenApprove(PAY_TO, 25_000n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: true });
  });

  it("rejects an expired pass", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ validUntil: BLOCK_TIMESTAMP - 1n });
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "EXPIRED" });
  });

  it("rejects replay of an already used nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n));
    state.pending = { pass, signature };

    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: true });
    state.pending = { pass, signature };
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "REPLAY" });
  });

  it("rejects a pass signed by the wrong signer", async () => {
    const { state } = freshState();
    const attacker = privateKeyToAccount(generatePrivateKey());
    const pass = makePass();
    state.pending = { pass, signature: await signPass(attacker, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "SIGNER_MISMATCH" });
  });

  it("rejects an amount above maxAmount", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ maxAmount: 50_000n });
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_001n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "AMOUNT_EXCEEDS" });
  });

  it("rejects a transfer recipient that does not match pass.target", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ target: PAY_TO });
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(OTHER_PAY_TO, 50_000n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "TARGET_MISMATCH" });
  });

  it("rejects batch and delegatecall modes and enforces the chainId and verifyingContract domain", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    state.pending = { pass, signature };

    expect(
      await evaluatePreCheck(state, buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n), "batch")),
    ).toEqual({ ok: false, reason: "UNSUPPORTED_CALL_TYPE" });
    expect(
      await evaluatePreCheck(state, buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n), "delegatecall")),
    ).toEqual({ ok: false, reason: "UNSUPPORTED_CALL_TYPE" });

    // A signature over a different chainId or verifyingContract must not verify on this hook.
    const wrongContractSignature = await signPass(
      signer,
      pass,
      domain(getAddress("0x0000000000000000000000000000000000007570"), CHAIN_ID),
    );
    state.pending = { pass, signature: wrongContractSignature };
    expect(
      await evaluatePreCheck(state, buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n))),
    ).toEqual({ ok: false, reason: "SIGNER_MISMATCH" });

    const wrongChainSignature = await signPass(signer, pass, domain(HOOK, 1));
    state.pending = { pass, signature: wrongChainSignature };
    expect(
      await evaluatePreCheck(state, buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n))),
    ).toEqual({ ok: false, reason: "SIGNER_MISMATCH" });
  });

  it("rejects a high-s malleable signature", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const parsed = parseSignature(signature);
    expect(parsed).not.toBeNull();
    if (!parsed) return;

    const highS = SECP256K1_N - parsed.s;
    const malleable = `0x${parsed.r.toString(16).padStart(64, "0")}${highS
      .toString(16)
      .padStart(64, "0")}${(parsed.v === 27 ? 28 : 27).toString(16).padStart(2, "0")}` as Hex;

    expect(highS > LOW_S_MAX).toBe(true);
    state.pending = { pass, signature: malleable };
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 50_000n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "HIGH_S" });
  });

  it("rejects calls to targets other than the configured guarded token", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    const msgData = buildExecuteCalldata(OTHER_PAY_TO, 0n, tokenTransfer(PAY_TO, 1n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "UNSUPPORTED_TARGET" });
  });

  it("requires an initialized account and a pending pass", async () => {
    const { state } = freshState();
    const msgData = buildExecuteCalldata(BASE_USDC, 0n, tokenTransfer(PAY_TO, 1n));
    expect(await evaluatePreCheck(state, msgData)).toEqual({ ok: false, reason: "PASS_REQUIRED" });
    const uninitialized: HookState = {
      ...state,
      config: { ...state.config, initialized: false },
    };
    expect(await evaluatePreCheck(uninitialized, msgData)).toEqual({ ok: false, reason: "NOT_INITIALIZED" });
  });
});
