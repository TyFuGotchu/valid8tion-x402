import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  encodeFunctionData,
  getAddress,
  hashTypedData,
  parseAbiParameters,
  decodeAbiParameters,
  recoverAddress,
  type Address,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";

// Reference evaluator for Valid8SafeGuard.sol. It mirrors checkTransaction so the unit matrix
// covers the same acceptance and revert conditions as the compiled Solidity guard.

const SAFE = getAddress("0x0000000000000000000000000000000000005afe");
const GUARD = getAddress("0x0000000000000000000000000000000000006aad");
const OTHER_GUARD = getAddress("0x0000000000000000000000000000000000006aae");
const BASE_USDC = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const OTHER_TOKEN = getAddress("0x912ce59144191c1204e64559fe8253a0e49e6548");
const PAY_TO = getAddress("0x000000000000000000000000000000000000b0b0");
const OTHER_PAY_TO = getAddress("0x000000000000000000000000000000000000bad0");
const ALLOWLISTED_TARGET = getAddress("0x000000000000000000000000000000000000cafe");
const ZERO = getAddress("0x0000000000000000000000000000000000000000");
const CHAIN_ID = 8453;
const BLOCK_TIMESTAMP = 1_800_000_000n;

const LOW_S_MAX = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

const REGISTER_SELECTOR = "0xc8083f60";
const CONFIGURE_SELECTOR = "0x75cb2672";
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

type ClearancePass = {
  smartAccount: Address;
  target: Address;
  token: Address;
  maxAmount: bigint;
  validUntil: bigint;
  nonce: Hex;
};

type GuardState = {
  config: { valid8Signer: Address; initialized: boolean };
  allowlist: Set<string>;
  pending: { pass: ClearancePass; signature: Hex } | null;
  usedNonces: Set<string>;
};

type Rejection =
  | "GUARD_NOT_CONFIGURED"
  | "UNAUTHORIZED_DELEGATECALL"
  | "UNSUPPORTED_OPERATION"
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

function domain(verifyingContract: Address = GUARD, chainId: number = CHAIN_ID) {
  return { name: "Valid8KernelHook", version: "1", chainId, verifyingContract } as const;
}

function makePass(overrides: Partial<ClearancePass> = {}): ClearancePass {
  return {
    smartAccount: SAFE,
    target: PAY_TO,
    token: BASE_USDC,
    maxAmount: 50_000n,
    validUntil: BLOCK_TIMESTAMP + 900n,
    nonce: `0x${"31".repeat(32)}` as Hex,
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

function parseSignature(signature: Hex): { r: bigint; s: bigint; v: number } | null {
  const hex = signature.slice(2);
  if (hex.length !== 130) return null;
  return {
    r: BigInt(`0x${hex.slice(0, 64)}`),
    s: BigInt(`0x${hex.slice(64, 128)}`),
    v: parseInt(hex.slice(128, 130), 16),
  };
}

function isTokenSelector(selector: string): boolean {
  return (
    selector === TRANSFER_SELECTOR ||
    selector === TRANSFER_FROM_SELECTOR ||
    selector === APPROVE_SELECTOR
  );
}

async function evaluateCheckTransaction(
  state: GuardState,
  tx: { to: Address; value: bigint; data: Hex; operation?: 0 | 1 },
  options: { guardAddress?: Address; chainId?: number; blockTimestamp?: bigint } = {},
): Promise<{ ok: true } | { ok: false; reason: Rejection }> {
  const guardAddress = options.guardAddress ?? GUARD;
  const chainId = options.chainId ?? CHAIN_ID;
  const blockTimestamp = options.blockTimestamp ?? BLOCK_TIMESTAMP;
  const operation = tx.operation ?? 0;
  const fail = (reason: Rejection) => ({ ok: false as const, reason });

  if (!state.config.initialized) {
    if (
      operation === 0 &&
      tx.to.toLowerCase() === guardAddress.toLowerCase() &&
      tx.value === 0n &&
      tx.data.slice(0, 10).toLowerCase() === CONFIGURE_SELECTOR
    ) {
      return { ok: true };
    }
    return fail("GUARD_NOT_CONFIGURED");
  }

  if (operation === 1) {
    if (state.allowlist.has(tx.to.toLowerCase())) return { ok: true };
    return fail("UNAUTHORIZED_DELEGATECALL");
  }
  if (operation !== 0) return fail("UNSUPPORTED_OPERATION");

  if (
    tx.to.toLowerCase() === guardAddress.toLowerCase() &&
    tx.value === 0n &&
    tx.data.slice(0, 10).toLowerCase() === REGISTER_SELECTOR
  ) {
    return { ok: true };
  }

  let action: { asset: Address; recipient: Address; amount: bigint } | null = null;
  if (tx.value > 0n) {
    if (tx.data.length >= 10 && isTokenSelector(tx.data.slice(0, 10).toLowerCase())) {
      return fail("MIXED_NATIVE_TOKEN_CALL");
    }
    if (tx.to === ZERO) return fail("TARGET_ZERO");
    action = { asset: ZERO, recipient: tx.to, amount: tx.value };
  } else if (tx.data.length >= 10) {
    const selector = tx.data.slice(0, 10).toLowerCase();
    if (!isTokenSelector(selector)) return { ok: true };
    if (tx.to === ZERO) return fail("TARGET_ZERO");
    if (selector === TRANSFER_SELECTOR || selector === APPROVE_SELECTOR) {
      if (tx.data.length !== 138) return fail("INVALID_TOKEN_CALLDATA");
      const [recipient, amount] = decodeAbiParameters(
        parseAbiParameters("address, uint256"),
        `0x${tx.data.slice(10)}` as Hex,
      );
      action = { asset: tx.to, recipient: getAddress(recipient), amount };
    } else {
      if (tx.data.length !== 202) return fail("INVALID_TOKEN_CALLDATA");
      const [from, to, amount] = decodeAbiParameters(
        parseAbiParameters("address, address, uint256"),
        `0x${tx.data.slice(10)}` as Hex,
      );
      if (getAddress(from).toLowerCase() !== SAFE.toLowerCase()) {
        return fail("UNSUPPORTED_TRANSFER_FROM");
      }
      action = { asset: tx.to, recipient: getAddress(to), amount };
    }
  }
  if (!action) return { ok: true };

  if (!state.pending) return fail("PASS_REQUIRED");
  const { pass, signature } = state.pending;
  if (pass.smartAccount.toLowerCase() !== SAFE.toLowerCase()) return fail("ACCOUNT_MISMATCH");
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
    domain: domain(guardAddress, chainId),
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

function freshState(): { state: GuardState; signer: PrivateKeyAccount } {
  const signer = privateKeyToAccount(generatePrivateKey());
  return {
    signer,
    state: {
      config: { valid8Signer: signer.address, initialized: true },
      allowlist: new Set<string>(),
      pending: null,
      usedNonces: new Set<string>(),
    },
  };
}

describe("Valid8SafeGuard source and interface parity", () => {
  it("implements Guard, BaseGuard, ERC-165, and the shared EIP-712 pass", () => {
    const source = readFileSync(
      fileURLToPath(new URL("./Valid8SafeGuard.sol", import.meta.url)),
      "utf8",
    );
    expect(source).toContain("contract Valid8SafeGuard is BaseGuard");
    expect(source).toContain("function checkTransaction(");
    expect(source).toContain("function checkAfterExecution(");
    expect(source).toContain("supportsInterface(bytes4 interfaceId)");
    expect(source).toContain("type(IGuard).interfaceId");
    expect(source).toContain("type(IERC165).interfaceId");
    expect(source).toContain("UnauthorizedDelegateCall");
    expect(source).toContain("setDelegateCallAllowed");
    expect(source).toContain("rotateValid8Signer");
    expect(source).toContain(`keccak256("${CLEARANCE_PASS_TYPE}")`);
    expect(source).toContain(`keccak256("${DOMAIN_TYPE}")`);
    expect(source).toContain('EIP712_NAME = "Valid8KernelHook"');
    expect(source).toContain('EIP712_VERSION = "1"');
    expect(source).toContain("0x322d97c9a57B828808950c74ab8e091812FFb41e");
    expect(source).toContain("OPERATION_DELEGATECALL = 1");
    expect(source).toContain("ECDSA_LOW_S_MAX");
    expect(source).toContain("recovered == address(0)");

    expect(CONFIGURE_SELECTOR).toBe(
      encodeFunctionData({ abi: [{ type: "function", name: "configure", inputs: [{ name: "valid8Signer", type: "address" }], outputs: [] }], functionName: "configure", args: [ZERO] }).slice(0, 10),
    );
    expect(REGISTER_SELECTOR).toBe(
      encodeFunctionData({ abi: REGISTER_ABI, functionName: "registerClearancePass", args: [makePass(), "0x"] }).slice(0, 10),
    );
  });
});

describe("Valid8SafeGuard checks", () => {
  it("executes a valid ERC-20 transfer pass and consumes the nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransfer(PAY_TO, 50_000n),
      }),
    ).toEqual({ ok: true });
    expect(state.pending).toBeNull();
    expect(state.usedNonces.size).toBe(1);
  });

  it("executes native, approve, and transferFrom actions with matching passes", async () => {
    const { signer, state } = freshState();
    const nativePass = makePass({
      token: ZERO,
      maxAmount: 1_000_000_000_000_000_000n,
      nonce: `0x${"41".repeat(32)}` as Hex,
    });
    state.pending = { pass: nativePass, signature: await signPass(signer, nativePass) };
    expect(
      await evaluateCheckTransaction(state, { to: PAY_TO, value: 1_000_000_000_000_000_000n, data: "0x" }),
    ).toEqual({ ok: true });

    const approvePass = makePass({
      token: OTHER_TOKEN,
      target: OTHER_PAY_TO,
      nonce: `0x${"42".repeat(32)}` as Hex,
    });
    state.pending = { pass: approvePass, signature: await signPass(signer, approvePass) };
    expect(
      await evaluateCheckTransaction(state, {
        to: OTHER_TOKEN,
        value: 0n,
        data: tokenApprove(OTHER_PAY_TO, 25_000n),
      }),
    ).toEqual({ ok: true });

    const transferFromPass = makePass({ nonce: `0x${"43".repeat(32)}` as Hex });
    state.pending = { pass: transferFromPass, signature: await signPass(signer, transferFromPass) };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransferFrom(SAFE, PAY_TO, 10_000n),
      }),
    ).toEqual({ ok: true });
  });

  it("reverts an expired pass", async () => {
    const { signer, state } = freshState();
    const pass = makePass({ validUntil: BLOCK_TIMESTAMP - 1n });
    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransfer(PAY_TO, 1_000n),
      }),
    ).toEqual({ ok: false, reason: "EXPIRED" });
  });

  it("reverts wrong-chain, wrong-asset, and wrong-recipient passes", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const transfer = { to: BASE_USDC, value: 0n, data: tokenTransfer(PAY_TO, 1_000n) };

    state.pending = { pass, signature: await signPass(signer, pass, domain(GUARD, 1)) };
    expect(await evaluateCheckTransaction(state, transfer)).toEqual({
      ok: false,
      reason: "SIGNER_MISMATCH",
    });

    state.pending = { pass, signature: await signPass(signer, pass, domain(OTHER_GUARD, CHAIN_ID)) };
    expect(await evaluateCheckTransaction(state, transfer)).toEqual({
      ok: false,
      reason: "SIGNER_MISMATCH",
    });

    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluateCheckTransaction(state, { to: OTHER_TOKEN, value: 0n, data: tokenTransfer(PAY_TO, 1_000n) }),
    ).toEqual({ ok: false, reason: "ASSET_MISMATCH" });

    state.pending = { pass, signature: await signPass(signer, pass) };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransfer(OTHER_PAY_TO, 1_000n),
      }),
    ).toEqual({ ok: false, reason: "RECIPIENT_MISMATCH" });
  });

  it("reverts replay of an already consumed nonce", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const transfer = { to: BASE_USDC, value: 0n, data: tokenTransfer(PAY_TO, 1_000n) };
    state.pending = { pass, signature };
    expect(await evaluateCheckTransaction(state, transfer)).toEqual({ ok: true });
    state.pending = { pass, signature };
    expect(await evaluateCheckTransaction(state, transfer)).toEqual({ ok: false, reason: "REPLAY" });
  });

  it("reverts an unauthorized DELEGATECALL and allows an explicitly allowlisted target", async () => {
    const { state } = freshState();
    const delegatecall = { to: OTHER_PAY_TO, value: 0n, data: "0x12345678" as Hex, operation: 1 as const };

    expect(await evaluateCheckTransaction(state, delegatecall)).toEqual({
      ok: false,
      reason: "UNAUTHORIZED_DELEGATECALL",
    });

    state.allowlist.add(ALLOWLISTED_TARGET.toLowerCase());
    expect(
      await evaluateCheckTransaction(state, { ...delegatecall, to: ALLOWLISTED_TARGET }),
    ).toEqual({ ok: true });
  });

  it("allows registration and configure self-calls, and requires configuration for guarded calls", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const registerData = encodeFunctionData({
      abi: REGISTER_ABI,
      functionName: "registerClearancePass",
      args: [pass, signature],
    });
    state.pending = { pass, signature };
    expect(
      await evaluateCheckTransaction(state, { to: GUARD, value: 0n, data: registerData }),
    ).toEqual({ ok: true });
    expect(state.pending).not.toBeNull();

    const unconfigured: GuardState = {
      ...state,
      config: { ...state.config, initialized: false },
    };
    expect(
      await evaluateCheckTransaction(unconfigured, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransfer(PAY_TO, 1_000n),
      }),
    ).toEqual({ ok: false, reason: "GUARD_NOT_CONFIGURED" });
    const configureData = encodeFunctionData({
      abi: [{ type: "function", name: "configure", inputs: [{ name: "valid8Signer", type: "address" }], outputs: [] }],
      functionName: "configure",
      args: [state.config.valid8Signer],
    });
    expect(
      await evaluateCheckTransaction(unconfigured, { to: GUARD, value: 0n, data: configureData }),
    ).toEqual({ ok: true });
  });

  it("reverts a high-s signature and transferFrom from another owner", async () => {
    const { signer, state } = freshState();
    const pass = makePass();
    const signature = await signPass(signer, pass);
    const parsed = parseSignature(signature);
    expect(parsed).not.toBeNull();
    if (!parsed) return;
    const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const highS = SECP256K1_N - parsed.s;
    const malleable = `0x${parsed.r.toString(16).padStart(64, "0")}${highS
      .toString(16)
      .padStart(64, "0")}${(parsed.v === 27 ? 28 : 27).toString(16).padStart(2, "0")}` as Hex;
    state.pending = { pass, signature: malleable };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransfer(PAY_TO, 1_000n),
      }),
    ).toEqual({ ok: false, reason: "HIGH_S" });

    state.pending = { pass, signature };
    expect(
      await evaluateCheckTransaction(state, {
        to: BASE_USDC,
        value: 0n,
        data: tokenTransferFrom(OTHER_PAY_TO, PAY_TO, 1_000n),
      }),
    ).toEqual({ ok: false, reason: "UNSUPPORTED_TRANSFER_FROM" });
  });
});
