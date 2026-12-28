import { describe, expect, it } from "vitest";
import {
  DEFAULT_CAIP2_ASSET,
  DEFAULT_CAIP2_NETWORK,
  evmTokenAddress,
  parseCaip2Network,
  validateIntentTarget,
} from "./index.js";

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ARB_USDC = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
const SOLANA_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SOLANA_PAYTO = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const EVM_PAYTO = "0xB303c98412fDE07780D574BFcbB8Be650745D8c7";
const SOLANA_MAINNET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

describe("parseCaip2Network", () => {
  it("parses EVM, Solana, and generic CAIP-2 identifiers", () => {
    expect(parseCaip2Network("eip155:8453")).toEqual({
      network: "eip155:8453",
      namespace: "eip155",
      reference: "8453",
      family: "evm",
      chainId: 8453,
    });
    expect(parseCaip2Network("eip155:42161")?.chainId).toBe(42161);
    expect(parseCaip2Network(SOLANA_MAINNET)).toMatchObject({
      family: "solana",
      chainId: null,
    });
    expect(parseCaip2Network("cosmos:cosmoshub-4")).toMatchObject({
      family: "generic",
      chainId: null,
    });
  });

  it("rejects malformed CAIP-2 identifiers", () => {
    for (const bad of [
      "",
      "eip155",
      "eip155:",
      "eip155:0",
      "eip155:-1",
      "eip155:8453 ",
      " eip155:8453",
      "eip155:8453:extra",
      "EIP155:8453",
      "solana:not-a-cluster",
      "x:1",
      null,
      8453,
    ]) {
      expect(parseCaip2Network(bad)).toBeNull();
    }
  });
});

describe("validateIntentTarget", () => {
  it("defaults to Base and Base USDC when network and asset are omitted", () => {
    const result = validateIntentTarget({ payTo: EVM_PAYTO });
    expect(result).toMatchObject({
      ok: true,
      network: { network: DEFAULT_CAIP2_NETWORK },
      payTo: EVM_PAYTO,
      asset: DEFAULT_CAIP2_ASSET,
      errors: [],
    });
  });

  it("accepts Arbitrum USDC, Solana USDC, and native assets", () => {
    expect(
      validateIntentTarget({
        network: "eip155:42161",
        payTo: EVM_PAYTO,
        asset: ARB_USDC,
      }).ok,
    ).toBe(true);
    expect(
      validateIntentTarget({
        network: SOLANA_MAINNET,
        payTo: SOLANA_PAYTO,
        asset: SOLANA_USDC,
      }).ok,
    ).toBe(true);
    expect(
      validateIntentTarget({
        network: "eip155:10",
        payTo: EVM_PAYTO,
        asset: "native",
      }).ok,
    ).toBe(true);
    expect(
      validateIntentTarget({
        network: "eip155:1",
        payTo: EVM_PAYTO,
        asset: "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      }).ok,
    ).toBe(true);
  });

  it("rejects malformed or cross-network targets", () => {
    expect(validateIntentTarget({ network: "bad", payTo: EVM_PAYTO }).ok).toBe(false);
    expect(
      validateIntentTarget({ network: "eip155:42161", payTo: EVM_PAYTO }).errors,
    ).toContain("asset is required for networks other than eip155:8453");
    expect(
      validateIntentTarget({
        network: "eip155:42161",
        payTo: EVM_PAYTO,
        asset: BASE_USDC,
        chainId: 8453,
      }).errors,
    ).toEqual(
      expect.arrayContaining(["chainId must match the eip155 network"]),
    );
    expect(
      validateIntentTarget({
        network: "eip155:8453",
        payTo: "not-an-address",
        asset: "eip155:42161/erc20:" + ARB_USDC,
      }).ok,
    ).toBe(false);
    expect(
      validateIntentTarget({
        network: SOLANA_MAINNET,
        payTo: EVM_PAYTO,
        asset: SOLANA_USDC,
      }).ok,
    ).toBe(false);
    expect(
      validateIntentTarget({
        network: SOLANA_MAINNET,
        payTo: SOLANA_PAYTO,
        asset: "eip155:8453/erc20:" + BASE_USDC,
      }).ok,
    ).toBe(false);
  });

  it("extracts ERC-20 addresses and returns null for native assets", () => {
    expect(evmTokenAddress(BASE_USDC)).toBe(BASE_USDC);
    expect(evmTokenAddress("eip155:8453/erc20:" + BASE_USDC)).toBe(BASE_USDC);
    expect(evmTokenAddress("native")).toBeNull();
    expect(evmTokenAddress("0x0000000000000000000000000000000000000000")).toBeNull();
    expect(evmTokenAddress("eip155:8453/slip44:60")).toBeNull();
  });
});
