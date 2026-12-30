/**
 * Opt-in Base Sepolia (chain 84532) live walkthrough for the receipt-first precheck
 * flow with a ZeroDev Kernel ERC-7579 hook. Do not run this in CI. It is off by
 * default and refuses every chain other than Base Sepolia.
 *
 *   npm install @zerodev/sdk @zerodev/ecdsa-validator valid8tion-x402 viem
 *
 * Required env:
 *   ZERODEV_RPC           ZeroDev bundler/paymaster RPC for Base Sepolia
 *   OWNER_PRIVATE_KEY     sudo (recovery) validator private key
 *   AGENT_PRIVATE_KEY     regular agent session-key/validator private key
 *   VALID8_HOOK_ADDRESS   deployed hook address on Base Sepolia
 *   PAY_TO                Base Sepolia USDC recipient
 *   RESOURCE_URL          paid resource URL the agent intends to call
 * Optional env:
 *   VALID8_API_KEY        v8_live_ key for zero-per-call-fee authorize-intent
 *   BASE_RPC_URL          Base Sepolia JSON-RPC (defaults https://sepolia.base.org)
 *   SELLER_HOST           expectedHost (defaults RESOURCE_URL hostname)
 *   USDC_AMOUNT           integer USDC atomic units (defaults 50000 = $0.05)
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
import { baseSepolia } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { getBuilderCodeCapabilities } from "../zerodev-kernel-hook/lib/builderCode.js";

const VALID8_API = "https://quicksilveralgo.com";
const SEPOLIA_CHAIN_ID = 84532;
const SEPOLIA_USDC = getAddress("0x036CbD53842c5426634e7929541eC2318f3dCF7e");
const BUILDER_CODE = "bc_32m3uifx";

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required env var: ${name}`);
  return value;
}

/** Refuse any chain other than Base Sepolia (84532). */
export function assertSepoliaChain(chainId: number): void {
  if (chainId !== SEPOLIA_CHAIN_ID) {
    throw new Error(`Refusing chain ${chainId}: this example only runs on Base Sepolia (84532).`);
  }
}

function clearancePassDomain(hookAddress: Address) {
  return {
    name: "Valid8KernelHook",
    version: "1",
    chainId: SEPOLIA_CHAIN_ID,
    verifyingContract: hookAddress,
  } as const;
}

/**
 * Request the additive EIP-712 ClearancePass with an `onchainPass` request in the
 * same shape as examples/universal-erc7579-hook/install-universal-hook.ts.
 */
async function requestSepoliaClearancePass(input: {
  smartAccount: Address;
  hookAddress: Address;
  expectedHost: string;
  resource: string;
  payTo: Address;
  maxAmount: bigint;
  nonce: Hex;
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
      asset: SEPOLIA_USDC,
      maxAmount: input.maxAmount.toString(),
      chainId: SEPOLIA_CHAIN_ID,
      onchainPass: {
        enabled: true,
        verifyingContract: input.hookAddress,
        account: input.smartAccount,
        nonce: input.nonce,
      },
    }),
  });

  if (response.status === 402) {
    const challenge = response.headers.get("payment-required");
    throw new Error(
      `Valid8 authorize-intent requires x402 v2 payment (\$0.005) or a valid VALID8_API_KEY (v8_live_). PAYMENT-REQUIRED=${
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
      "Valid8 authorize-intent did not include clearancePass/clearancePassSignature for onchainPass.",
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
  if (pass.smartAccount.toLowerCase() !== input.smartAccount.toLowerCase()) {
    throw new Error("ClearancePass smartAccount mismatch.");
  }
  if (pass.target.toLowerCase() !== input.payTo.toLowerCase()) {
    throw new Error("ClearancePass target mismatch.");
  }
  if (pass.token.toLowerCase() !== SEPOLIA_USDC.toLowerCase()) {
    throw new Error("ClearancePass token must be Base Sepolia USDC.");
  }
  if (pass.maxAmount !== input.maxAmount) throw new Error("ClearancePass maxAmount mismatch.");
  if (pass.nonce.toLowerCase() !== input.nonce.toLowerCase()) {
    throw new Error("ClearancePass nonce mismatch.");
  }
  if (pass.validUntil <= BigInt(Math.floor(Date.now() / 1000))) {
    throw new Error("ClearancePass is already expired.");
  }
  const recovered = await recoverTypedDataAddress({
    domain: clearancePassDomain(input.hookAddress),
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
    signature: rawSignature as Hex,
  });
  if (getAddress(recovered) !== getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e")) {
    throw new Error(`ClearancePass signer mismatch: recovered ${recovered}.`);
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
  assertSepoliaChain(baseSepolia.id);
  const zerodevRpc = requiredEnv("ZERODEV_RPC");
  const hookAddress = getAddress(requiredEnv("VALID8_HOOK_ADDRESS") as Address);
  const payTo = getAddress(requiredEnv("PAY_TO") as Address);
  const resource = requiredEnv("RESOURCE_URL");
  const expectedHost = process.env.SELLER_HOST?.trim() || new URL(resource).hostname;
  const amount = BigInt(process.env.USDC_AMOUNT?.trim() || "50000");
  const apiKey = process.env.VALID8_API_KEY?.trim() || undefined;

  const ownerAccount = privateKeyToAccount(requiredEnv("OWNER_PRIVATE_KEY") as Hex);
  const agentAccount = privateKeyToAccount(requiredEnv("AGENT_PRIVATE_KEY") as Hex);

  const publicClient = createPublicClient({
    chain: baseSepolia,
    transport: http(process.env.BASE_RPC_URL?.trim() || "https://sepolia.base.org"),
  });
  const liveChainId = await publicClient.getChainId();
  assertSepoliaChain(liveChainId);

  const entryPoint = getEntryPoint("0.7");
  const kernelVersion = KERNEL_V3_3;
  const valid8Signer = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");

  const ownerValidator = await signerToEcdsaValidator(publicClient, {
    signer: ownerAccount,
    entryPoint,
    kernelVersion,
  });
  const agentValidator = await signerToEcdsaValidator(publicClient, {
    signer: agentAccount,
    entryPoint,
    kernelVersion,
  });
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
          [valid8Signer, SEPOLIA_USDC],
        ),
      ]),
  };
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
    chain: baseSepolia,
    transport: http(zerodevRpc),
  });
  const kernelClient = createKernelAccountClient({
    account,
    chain: baseSepolia,
    bundlerTransport: http(zerodevRpc),
    client: publicClient,
    paymaster: {
      getPaymasterData: (userOperation) => zerodevPaymaster.sponsorUserOperation({ userOperation }),
    },
  });

  const nonce = `0x${"11".repeat(32)}` as Hex;
  const clearance = await requestSepoliaClearancePass({
    smartAccount: account.address,
    hookAddress,
    expectedHost,
    resource,
    payTo,
    maxAmount: amount,
    nonce,
    apiKey,
  });

  // Builder Code bc_32m3uifx is attached through dataSuffix capabilities on every
  // user operation, as in the other ZeroDev examples in this repository.
  const builderCapabilities = getBuilderCodeCapabilities();

  const registerData = encodeFunctionData({
    abi: VALID8_HOOK_ABI,
    functionName: "registerClearancePass",
    args: [clearance.pass, clearance.signature],
  });
  const registerCallData = await account.encodeCalls([
    { to: hookAddress, value: 0n, data: registerData },
  ]);
  const registerOpHash = await kernelClient.sendUserOperation({
    callData: registerCallData,
    capabilities: builderCapabilities,
  });
  const registerReceipt = await kernelClient.waitForUserOperationReceipt({ hash: registerOpHash });
  if (!registerReceipt.success) throw new Error("ClearancePass registration UserOp failed.");

  const transferData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "transfer",
    args: [payTo, amount],
  });
  const transferCallData = await account.encodeCalls([
    { to: SEPOLIA_USDC, value: 0n, data: transferData },
  ]);
  const transferOpHash = await kernelClient.sendUserOperation({
    callData: transferCallData,
    capabilities: builderCapabilities,
  });
  const transferReceipt = await kernelClient.waitForUserOperationReceipt({ hash: transferOpHash });
  if (!transferReceipt.success) throw new Error("Guarded USDC transfer UserOp failed.");

  console.log(
    JSON.stringify(
      {
        chainId: SEPOLIA_CHAIN_ID,
        builderCode: BUILDER_CODE,
        smartAccount: account.address,
        hook: hookAddress,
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
