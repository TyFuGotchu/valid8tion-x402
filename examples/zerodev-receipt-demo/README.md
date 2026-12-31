# Valid8 receipt-first precheck + ZeroDev Kernel demo (unaudited example)

This folder is an **unaudited example**. Do not use it for production funds without
your own review and audit.

## Files

- `demo.ts` runs offline with deterministic test-only keys. It checks one Mode 1
  receipt with `verifyReceiptFirstV2PreSettlement`, checks that the EIP-712
  `ClearancePass` matches payer, `payTo`, asset and amount, consumes the receipt
  digest once, and prints one accepted and several blocked Base Sepolia USDC transfers.
  Every transaction and user operation carries Builder Code `bc_32m3uifx` through
  `../zerodev-kernel-hook/lib/builderCode.ts` (`bc_32m3uifx` ERC-8021 suffix).
- `live-sepolia.ts` is an opt-in Base Sepolia script (chain `84532`, USDC
  `0x036CbD53842c5426634e7929541eC2318f3dCF7e`). It refuses any chain other than
  `84532`, reads keys from environment variables, requests
  `onchainPass: { enabled, verifyingContract, account, nonce }`, and sends each user
  operation with the Builder Code suffix appended once to `userOp.callData`. ERC-4337
  has no `dataSuffix` capability; `capabilities` is EIP-5792 `wallet_sendCalls` only.
  Do not run it without your own key and endpoint review.
- `demo.test.ts` runs offline. It imports no network client and no `@zerodev/sdk`.

## Security notes

- The onchain hook (`Valid8KernelHook`) checks the ECDSA `ClearancePass` signed by
  `0x322d97c9a57B828808950c74ab8e091812FFb41e`.
- In ZeroDev Kernel, **root validation bypasses hooks**. Attach the hook to the
  non-root agent validator or executor. The sudo owner keeps an un-hooked recovery
  path.
- Standard x402 `exact` payments are signed offchain (EIP-3009 authorizations) and
  **do not pass through an ERC-7579 hook**. The hook guards calls made by the smart
  account. Mode 1 receipt-first receipts are verified offchain, before signing; they
  are separate from the onchain EIP-712 pass.
- These examples are not audited and do not take custody of funds.

## Run

```bash
npx vitest run examples/zerodev-receipt-demo
```

`demo.ts` prints JSON with the accepted transfer, the blocked transfer reasons, and
the Builder Code on every transaction record.
