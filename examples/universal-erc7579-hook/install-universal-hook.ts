/**
 * ZeroDev Kernel (ERC-7579) + Valid8UniversalHook reference flow for Base Mainnet.
 * The same hook installs on Rhinestone and Safe7579 with MODULE_TYPE_HOOK = 4.
 *
 *   npm install @zerodev/sdk @zerodev/ecdsa-validator valid8tion-x402 viem
 *
 * Required env:
 *   ZERODEV_RPC           ZeroDev bundler/paymaster RPC for Base
 *   OWNER_PRIVATE_KEY     sudo (recovery) validator private key
 *   AGENT_PRIVATE_KEY     regular agent validator private key
 *   VALID8_HOOK_ADDRESS   deployed Valid8UniversalHook address
 *   PAY_TO                recipient address
 *   RESOURCE_URL          paid resource URL the agent intends to call
 * Optional env:
 *   VALID8_API_KEY        v8_live_ key for zero-per-call-fee authorize-intent
 *   BASE_RPC_URL          Base JSON-RPC (defaults to https://mainnet.base.org)
 *   SELLER_HOST           expectedHost (defaults to RESOURCE_URL hostname)
 *   ASSET                 ERC-20 address (defaults to Base USDC)
 *   AMOUNT                integer token base units (defaults to 50000 = $0.05 USDC)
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
import { getBuilderCodeCapabilities } from "../zerodev-kernel-hook/lib/builderCode";

const VALID8_API = "https://quicksilveralgo.com";
const BASE_CHAIN_ID = 8453;
const BASE_USDC = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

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

type OnchainPass = {
  signer: Address;
  chainId: number;
  verifyingContract: Address;
  domain: { name: string; version: string; chainId: number; verifyingContract: Address };
  types: typeof CLEARANCE_PASS_TYPES;
  message: {
    smartAccount: Address;
    target: Address;
    token: Address;
    maxAmount: string;
    validUntil: string;
    nonce: Hex;
  };
  signature: Hex;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required env var: ${name}`);
  return value;
}

function randomNonce(): bigint {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

async function requestOnchainPass(input: {
  smartAccount: Address;
  hookAddress: Address;
  asset: Address;
  expectedHost: string;
  resource: string;
  payTo: Address;
  maxAmount: bigint;
  nonce: bigint;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}): Promise<OnchainPass> {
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
      asset: input.asset,
      maxAmount: input.maxAmount.toString(),
      network: `eip155:${BASE_CHAIN_ID}`,
      onchainPass: {
        enabled: true,
        verifyingContract: input.hookAddress,
        account: input.smartAccount,
        nonce: input.nonce.toString(),
      },
    }),
  });

  if (response.status === 402) {
    throw new Error(
      "Valid8 authorize-intent requires x402 v2 Base USDC payment ($0.005) or a valid VALID8_API_KEY (v8_live_).",
    );
  }
  const data: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(data)) {
    const message = isRecord(data) && typeof data.message === "string" ? data.message : "request failed";
    throw new Error(`Valid8 authorize-intent returned HTTP ${response.status}: ${message}`);
  }
  if (!isRecord(data.onchainPass)) {
    throw new Error("Valid8 authorize-intent did not return an onchainPass for this ALLOW decision.");
  }
  const raw = data.onchainPass;
  if (!isRecord(raw.domain) || !isRecord(raw.message)) {
    throw new Error("Valid8 onchainPass has an invalid shape.");
  }
  const rawMessage = raw.message;
  if (
    typeof raw.signature !== "string" ||
    !/^0x[0-9a-fA-F]{130}$/.test(raw.signature) ||
    typeof raw.signer !== "string" ||
    typeof raw.chainId !== "number"
  ) {
    throw new Error("Valid8 onchainPass has an invalid shape.");
  }

  const pass: ClearancePass = {
    smartAccount: getAddress(String(rawMessage.smartAccount) as Address),
    target: getAddress(String(rawMessage.target) as Address),
    token: getAddress(String(rawMessage.token) as Address),
    maxAmount: BigInt(String(rawMessage.maxAmount)),
    validUntil: BigInt(String(rawMessage.validUntil)),
    nonce: String(rawMessage.nonce) as Hex,
  };
  const signer = getAddress(raw.signer as Address);
  const verifyingContract = getAddress(String(raw.verifyingContract ?? raw.domain.verifyingContract) as Address);
  const chainId = raw.chainId;

  if (chainId !== BASE_CHAIN_ID) throw new Error("ClearancePass chainId mismatch.");
  if (verifyingContract !== getAddress(input.hookAddress)) throw new Error("ClearancePass verifyingContract mismatch.");
  if (pass.smartAccount !== getAddress(input.smartAccount)) throw new Error("ClearancePass smartAccount mismatch.");
  if (pass.target !== getAddress(input.payTo)) throw new Error("ClearancePass target mismatch.");
  if (pass.token !== getAddress(input.asset)) throw new Error("ClearancePass token mismatch.");
  if (pass.maxAmount !== input.maxAmount) throw new Error("ClearancePass maxAmount mismatch.");
  if (pass.validUntil <= BigInt(Math.floor(Date.now() / 1000))) throw new Error("ClearancePass is already expired.");

  const recovered = await recoverTypedDataAddress({
    domain: {
      name: "Valid8KernelHook",
      version: "1",
      chainId,
      verifyingContract,
    },
    types: CLEARANCE_PASS_TYPES,
    primaryType: "ClearancePass",
    message: pass,
    signature: raw.signature as Hex,
  });
  if (getAddress(recovered) !== signer) {
    throw new Error(`ClearancePass signer mismatch: recovered ${recovered}, expected ${signer}.`);
  }

  return {
    signer,
    chainId,
    verifyingContract,
    domain: { name: "Valid8KernelHook", version: "1", chainId, verifyingContract },
    types: CLEARANCE_PASS_TYPES,
    message: {
      smartAccount: pass.smartAccount,
      target: pass.target,
      token: pass.token,
      maxAmount: pass.maxAmount.toString(),
      validUntil: pass.validUntil.toString(),
      nonce: pass.nonce,
    },
    signature: raw.signature as Hex,
  };
}

async function main(): Promise<void> {
  const zerodevRpc = requiredEnv("ZERODEV_RPC");
  const hookAddress = getAddress(requiredEnv("VALID8_HOOK_ADDRESS") as Address);
  const payTo = getAddress(requiredEnv("PAY_TO") as Address);
  const asset = getAddress((process.env.ASSET?.trim() || BASE_USDC) as Address);
  const resource = requiredEnv("RESOURCE_URL");
  const expectedHost = process.env.SELLER_HOST?.trim() || new URL(resource).hostname;
  const amount = BigInt(process.env.AMOUNT?.trim() || "50000");
  const apiKey = process.env.VALID8_API_KEY?.trim() || undefined;

  const ownerAccount = privateKeyToAccount(requiredEnv("OWNER_PRIVATE_KEY") as Hex);
  const agentAccount = privateKeyToAccount(requiredEnv("AGENT_PRIVATE_KEY") as Hex);

  const publicClient = createPublicClient({
    chain: base,
    transport: http(process.env.BASE_RPC_URL?.trim() || "https://mainnet.base.org"),
  });
  const entryPoint = getEntryPoint("0.7");
  const kernelVersion = KERNEL_V3_3;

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

  // Read the active signer from the first successful authorize-intent response. The hook default
  // is 0x322d97c9a57B828808950c74ab8e091812FFb41e; pass it here to install with that signer.
  const initialSigner = getAddress("0x322d97c9a57B828808950c74ab8e091812FFb41e");

  // Universal hook init data is abi.encode(address valid8Signer). Kernel strips the leading 0xff.
  const valid8HookPlugin = {
    address: hookAddress,
    getIdentifier: (): Hex => hookAddress,
    getEnableData: async (): Promise<Hex> =>
      concatHex([
        "0xff",
        encodeAbiParameters([{ type: "address", name: "valid8Signer" }], [initialSigner]),
      ]),
  };

  const account = await createKernelAccount(publicClient, {
    plugins: { sudo: ownerValidator, regular: agentValidator, hook: valid8HookPlugin },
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

  const onchainPass = await requestOnchainPass({
    smartAccount: account.address,
    hookAddress,
    asset,
    expectedHost,
    resource,
    payTo,
    maxAmount: amount,
    nonce: randomNonce(),
    apiKey,
  });

  if (getAddress(onchainPass.signer) !== initialSigner) {
    throw new Error(
      `Active Valid8 signer ${onchainPass.signer} differs from the installed hook signer ${initialSigner}. Rotate the hook signer first.`,
    );
  }

  const registerData = encodeFunctionData({
    abi: VALID8_HOOK_ABI,
    functionName: "registerClearancePass",
    args: [onchainPass.message, onchainPass.signature],
  });
  const registerCallData = await account.encodeCalls([{ to: hookAddress, value: 0n, data: registerData }]);
  const registerOpHash = await kernelClient.sendUserOperation({
    callData: registerCallData,
    capabilities: getBuilderCodeCapabilities(),
  });
  const registerReceipt = await kernelClient.waitForUserOperationReceipt({ hash: registerOpHash });
  if (!registerReceipt.success) throw new Error("ClearancePass registration UserOp failed.");

  const transferData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "transfer",
    args: [payTo, amount],
  });
  const transferCallData = await account.encodeCalls([{ to: asset, value: 0n, data: transferData }]);
  const transferOpHash = await kernelClient.sendUserOperation({
    callData: transferCallData,
    capabilities: getBuilderCodeCapabilities(),
  });
  const transferReceipt = await kernelClient.waitForUserOperationReceipt({ hash: transferOpHash });
  if (!transferReceipt.success) throw new Error("Guarded transfer UserOp failed.");

  console.log(
    JSON.stringify(
      {
        smartAccount: account.address,
        hook: hookAddress,
        signer: onchainPass.signer,
        asset,
        payTo,
        amount: amount.toString(),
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
