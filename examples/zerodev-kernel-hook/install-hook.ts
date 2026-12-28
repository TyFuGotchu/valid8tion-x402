/**
 * ZeroDev Kernel (ERC-7579) smart-wallet + Valid8 hook reference for Base Mainnet.
 *
 *   npm install @zerodev/sdk @zerodev/ecdsa-validator valid8tion-x402 viem
 *
 * Required env:
 *   ZERODEV_RPC           ZeroDev bundler/paymaster RPC for Base
 *   OWNER_PRIVATE_KEY     sudo (recovery) validator private key
 *   AGENT_PRIVATE_KEY     regular agent session-key/validator private key
 *   VALID8_HOOK_ADDRESS   deployed Valid8KernelHook address
 *   PAY_TO                Base USDC recipient
 *   RESOURCE_URL          paid resource URL the agent intends to call
 * Optional env:
 *   VALID8_API_KEY        v8_live_ key for zero-per-call-fee authorize-intent
 *   BASE_RPC_URL          Base JSON-RPC (defaults to https://mainnet.base.org)
 *   SELLER_HOST           expectedHost (defaults to RESOURCE_URL hostname)
 *   USDC_AMOUNT           integer USDC atomic units to transfer (defaults to 50000 = $0.05)
 *
 * Kernel security model: the hook is attached to the non-root regular agent validator only.
 * The sudo owner validator is not hooked and keeps the recovery path. In Kernel, root/sudo
 * validations bypass hooks.
 */

import {
  createKernelAccount,
  createKernelAccountClient,
  createZeroDevPaymasterClient,
} from "@zerodev/sdk";
import { getEntryPoint, KERNEL_V3_3 } from "@zerodev/sdk/constants";
import { signerToEcdsaValidator } from "@zerodev/ecdsa-validator";
import {
  concatHex,
  createPublicClient,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  http,
  recoverTypedDataAddress,
  type Address,
  type Hex,
} from "viem";
import { base } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { getBuilderCodeCapabilities } from "./lib/builderCode";

const VALID8_API = "https://quicksilveralgo.com";
const VALID8_SIGNERS_URL = `${VALID8_API}/.well-known/valid8-signers.json`;
const BASE_CHAIN_ID = 8453;
const BASE_USDC = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const EXPECTED_LIVE_SIGNER = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");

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
] as const;

type ClearancePass = {
  smartAccount: Address;
  target: Address;
  token: Address;
  maxAmount: bigint;
  validUntil: bigint;
  nonce: Hex;
};

type SignerRegistry = {
  protocol?: string;
  chainId?: number;
  activeSignerEpoch?: number;
  signerSets?: Array<{
    epoch?: number;
    version?: string;
    status?: string;
    role?: string;
    signers?: string[];
  }>;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required env var: ${name}`);
  return value;
}

function clearancePassDomain(hookAddress: Address) {
  return {
    name: "Valid8KernelHook",
    version: "1",
    chainId: BASE_CHAIN_ID,
    verifyingContract: hookAddress,
  } as const;
}

/**
 * Discover the live Base EVM ECDSA signer from Valid8's public registry.
 * The active epoch is validated and pinned to the documented live signer.
 */
async function fetchLiveValid8Signer(fetchImpl: typeof fetch = fetch): Promise<Address> {
  const response = await fetchImpl(VALID8_SIGNERS_URL, {
    headers: { accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`Valid8 signer registry returned HTTP ${response.status}`);
  }
  const registry = (await response.json()) as SignerRegistry;
  if (registry.protocol !== "valid8tion" || registry.chainId !== BASE_CHAIN_ID) {
    throw new Error("Unexpected Valid8 signer registry protocol or chainId.");
  }
  const active = (registry.signerSets ?? []).find(
    (set) =>
      set.epoch === registry.activeSignerEpoch &&
      set.status === "active" &&
      (set.version === "v8p1" || set.version === "v8p2"),
  );
  const signer = active?.signers?.[0];
  if (!signer || (active?.signers?.length ?? 0) !== 1) {
    throw new Error("Valid8 signer registry has no single active Base EVM ECDSA signer.");
  }
  const normalized = getAddress(signer as Address);
  if (normalized !== EXPECTED_LIVE_SIGNER) {
    throw new Error(
      `Valid8 active signer changed to ${normalized}. Review the rotation before updating EXPECTED_LIVE_SIGNER.`,
    );
  }
  return normalized;
}

/**
 * Request a payment-intent authorization from Valid8, then read the additive EIP-712
 * ClearancePass for this Kernel hook.
 *
 * Current response: Ed25519 x402 clearance receipt (key id v8clr_070800ab3b1ac135,
 * https://quicksilveralgo.com/.well-known/jwks.json) plus receiptHash and binding fields.
 * For ZeroDev Kernel hooks, Valid8 can additively return:
 *   { clearancePass: { smartAccount, target, token, maxAmount, validUntil, nonce },
 *     clearancePassSignature: "0x..." } // EIP-712 signature from 0x322d...41e
 * The request must also bind the smart account and hook address; the current schema
 * rejects unknown fields, so those are shown as comments until the additive fields are live.
 */
async function requestClearancePass(input: {
  smartAccount: Address;
  hookAddress: Address;
  expectedHost: string;
  resource: string;
  payTo: Address;
  maxAmount: bigint;
  liveSigner: Address;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}): Promise<{ pass: ClearancePass; signature: Hex; receiptHash: string | null }> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const response = await fetchImpl(`${VALID8_API}/api/x402/authorize-intent`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      ...(input.apiKey ? { "x-valid8-key": input.apiKey } : {}),
    },
    body: JSON.stringify({
      expectedHost: input.expectedHost,
      resource: input.resource,
      payTo: input.payTo,
      asset: BASE_USDC,
      maxAmount: input.maxAmount.toString(),
      chainId: BASE_CHAIN_ID,
      // Once the additive EIP-712 pass fields are enabled, request the pass for this hook:
      // smartAccount: input.smartAccount,
      // hookAddress: input.hookAddress,
    }),
  });

  if (response.status === 402) {
    const challenge = response.headers.get("payment-required");
    throw new Error(
      `Valid8 authorize-intent requires x402 v2 Base USDC payment ($0.005) or a valid VALID8_API_KEY (v8_live_). PAYMENT-REQUIRED=${
        challenge ? "present" : "missing"
      }`,
    );
  }

  const data: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(data)) {
    const message = isRecord(data) && typeof data.message === "string" ? data.message : "request failed";
    throw new Error(`Valid8 authorize-intent returned HTTP ${response.status}: ${message}`);
  }

  const receipt = isRecord(data.receipt) ? data.receipt : null;
  const rawPass = isRecord(data.clearancePass)
    ? data.clearancePass
    : receipt && isRecord(receipt.clearancePass)
      ? receipt.clearancePass
      : null;
  const rawSignature =
    typeof data.clearancePassSignature === "string"
      ? data.clearancePassSignature
      : receipt && typeof receipt.clearancePassSignature === "string"
        ? receipt.clearancePassSignature
        : null;

  if (!rawPass || !rawSignature) {
    throw new Error(
      "Valid8 authorize-intent did not include the additive EIP-712 clearancePass/clearancePassSignature fields. " +
        "The current endpoint returns an Ed25519 clearance receipt; enable the ZeroDev Kernel EIP-712 pass response and bind smartAccount + hookAddress before running this flow.",
    );
  }
  if (!/^0x[0-9a-fA-F]{130}$/.test(rawSignature)) {
    throw new Error("Valid8 clearancePassSignature is not a 65-byte ECDSA signature.");
  }
  if (
    typeof rawPass.smartAccount !== "string" ||
    typeof rawPass.target !== "string" ||
    typeof rawPass.token !== "string" ||
    (typeof rawPass.maxAmount !== "string" && typeof rawPass.maxAmount !== "number") ||
    (typeof rawPass.validUntil !== "string" && typeof rawPass.validUntil !== "number") ||
    typeof rawPass.nonce !== "string" ||
    !/^0x[0-9a-fA-F]{64}$/.test(rawPass.nonce)
  ) {
    throw new Error("Valid8 clearancePass has an invalid shape.");
  }

  const pass: ClearancePass = {
    smartAccount: getAddress(rawPass.smartAccount as Address),
    target: getAddress(rawPass.target as Address),
    token: getAddress(rawPass.token as Address),
    maxAmount: BigInt(String(rawPass.maxAmount)),
    validUntil: BigInt(String(rawPass.validUntil)),
    nonce: rawPass.nonce as Hex,
  };

  // Fail closed if the server returns a pass for a different intent.
  if (pass.smartAccount !== getAddress(input.smartAccount)) throw new Error("ClearancePass smartAccount mismatch.");
  if (pass.target !== getAddress(input.payTo)) throw new Error("ClearancePass target mismatch.");
  if (pass.token !== BASE_USDC) throw new Error("ClearancePass token must be Base USDC.");
  if (pass.maxAmount !== input.maxAmount) throw new Error("ClearancePass maxAmount mismatch.");
  if (pass.validUntil <= BigInt(Math.floor(Date.now() / 1000))) throw new Error("ClearancePass is already expired.");

  // Verify the EIP-712 signature locally against the live Valid8 signer and the deployed hook.
  const recovered = await recoverTypedDataAddress({
    domain: clearancePassDomain(input.hookAddress),
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
    signature: rawSignature as Hex,
  });
  if (getAddress(recovered) !== getAddress(input.liveSigner)) {
    throw new Error(`ClearancePass signer mismatch: recovered ${recovered}, expected ${input.liveSigner}.`);
  }

  const receiptHash =
    typeof data.receiptHash === "string"
      ? data.receiptHash
      : receipt && typeof receipt.receiptHash === "string"
        ? receipt.receiptHash
        : null;
  return { pass, signature: rawSignature as Hex, receiptHash };
}

async function main(): Promise<void> {
  const zerodevRpc = requiredEnv("ZERODEV_RPC");
  const hookAddress = getAddress(requiredEnv("VALID8_HOOK_ADDRESS") as Address);
  const payTo = getAddress(requiredEnv("PAY_TO") as Address);
  const resource = requiredEnv("RESOURCE_URL");
  const expectedHost = process.env.SELLER_HOST?.trim() || new URL(resource).hostname;
  const amount = BigInt(process.env.USDC_AMOUNT?.trim() || "50000"); // $0.05 Base USDC
  const apiKey = process.env.VALID8_API_KEY?.trim() || undefined;

  const ownerAccount = privateKeyToAccount(requiredEnv("OWNER_PRIVATE_KEY") as Hex);
  const agentAccount = privateKeyToAccount(requiredEnv("AGENT_PRIVATE_KEY") as Hex);

  const publicClient = createPublicClient({
    chain: base,
    transport: http(process.env.BASE_RPC_URL?.trim() || "https://mainnet.base.org"),
  });
  const entryPoint = getEntryPoint("0.7");
  const kernelVersion = KERNEL_V3_3;

  // Discover Valid8's live Base EVM ECDSA signer before installing or signing anything.
  const valid8Signer = await fetchLiveValid8Signer();

  const ownerValidator = await signerToEcdsaValidator(publicClient, {
    signer: ownerAccount,
    entryPoint,
    kernelVersion,
  });
  // Regular agent validator (an ECDSA session key in this reference; swap in a ZeroDev
  // session-key/permission validator here for richer offchain policies).
  const agentValidator = await signerToEcdsaValidator(publicClient, {
    signer: agentAccount,
    entryPoint,
    kernelVersion,
  });

  // KernelValidatorHook: getIdentifier() is the hook address; getEnableData() is the hook init
  // data passed to onInstall. Kernel strips the leading 0xff flag before calling onInstall, so
  // the hook receives abi.encode(address valid8Signer, address guardedToken).
  const valid8HookPlugin = {
    address: hookAddress,
    getIdentifier: (): Hex => hookAddress,
    getEnableData: async (): Promise<Hex> =>
      concatHex([
        "0xff",
        encodeAbiParameters(
          [
            { name: "valid8Signer", type: "address" },
            { name: "guardedToken", type: "address" },
          ],
          [valid8Signer, BASE_USDC],
        ),
      ]),
  };

  // sudo owner validator is NOT hooked. The hook is installed with the regular agent validator,
  // so root/sudo recovery remains available while agent executions pass through preCheck.
  const account = await createKernelAccount(publicClient, {
    plugins: {
      sudo: ownerValidator,
      regular: agentValidator,
      hook: valid8HookPlugin,
    },
    entryPoint,
    kernelVersion,
  });

  const zerodevPaymaster = createZeroDevPaymasterClient({
    chain: base,
    transport: http(zerodevRpc),
  });
  const kernelClient = createKernelAccountClient({
    account,
    chain: base,
    bundlerTransport: http(zerodevRpc),
    client: publicClient,
    paymaster: {
      getPaymasterData: (userOperation) => zerodevPaymaster.sponsorUserOperation({ userOperation }),
    },
  });

  // Call Valid8 BEFORE submitting any UserOp. The returned EIP-712 ClearancePass binds the
  // smart account, recipient, Base USDC token, max amount, expiry and single-use nonce.
  const clearance = await requestClearancePass({
    smartAccount: account.address,
    hookAddress,
    expectedHost,
    resource,
    payTo,
    maxAmount: amount,
    liveSigner: valid8Signer,
    apiKey,
  });

  // Step 1: register the signed pass on the hook as a registration-only self-call. preCheck
  // permits this selector for target == hook without consuming a pass.
  const registerData = encodeFunctionData({
    abi: VALID8_HOOK_ABI,
    functionName: "registerClearancePass",
    args: [clearance.pass, clearance.signature],
  });
  const registerCallData = await account.encodeCalls([{ to: hookAddress, value: 0n, data: registerData }]);
  const registerOpHash = await kernelClient.sendUserOperation({
    callData: registerCallData,
    capabilities: getBuilderCodeCapabilities(),
  });
  const registerReceipt = await kernelClient.waitForUserOperationReceipt({ hash: registerOpHash });
  if (!registerReceipt.success) throw new Error("ClearancePass registration UserOp failed.");

  // Step 2: execute the guarded Base USDC transfer. preCheck verifies and consumes the pass,
  // then Kernel performs the transfer atomically.
  const transferData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "transfer",
    args: [payTo, amount],
  });
  const transferCallData = await account.encodeCalls([{ to: BASE_USDC, value: 0n, data: transferData }]);
  const transferOpHash = await kernelClient.sendUserOperation({
    callData: transferCallData,
    capabilities: getBuilderCodeCapabilities(),
  });
  const transferReceipt = await kernelClient.waitForUserOperationReceipt({ hash: transferOpHash });
  if (!transferReceipt.success) throw new Error("Guarded USDC transfer UserOp failed.");

  console.log(
    JSON.stringify(
      {
        smartAccount: account.address,
        hook: hookAddress,
        valid8Signer,
        payTo,
        amount: amount.toString(),
        receiptHash: clearance.receiptHash,
        registerUserOpHash: registerOpHash,
        transferUserOpHash: transferOpHash,
        transferTransactionHash: transferReceipt.receipt?.transactionHash ?? null,
      },
      null,
      2,
    ),
  );
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
