# Valid8 × ZeroDev Kernel (ERC-7579) Smart-Wallet Hook

Open-source reference for a **pre-settlement circuit breaker on autonomous Base USDC execution** through ZeroDev Kernel smart accounts.

## Architecture

- `Valid8KernelHook` implements the ERC-7579 `IHook` interface (`MODULE_TYPE_HOOK = 4`) used by ZeroDev Kernel v3/v4: `onInstall`, `onUninstall`, `isModuleType`, `isInitialized`, `preCheck`, `postCheck`.
- It guards Base USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) `transfer` and `approve` calls from an autonomous agent. Before Kernel executes a call, `preCheck` verifies a Valid8-signed EIP-712 `ClearancePass`; invalid, expired, replayed, over-limit or mis-targeted calls revert before settlement.
- No external Solidity dependencies. Single contract: `Valid8KernelHook.sol`.

## Live Signer Discovery

- Registry: `https://quicksilveralgo.com/.well-known/valid8-signers.json`
- Network: Base Mainnet (`chainId: 8453`), `activeSignerEpoch: 1`
- EVM ECDSA signer: `0x322d97c9a57B828808950c74ab8e091812FFb41e` (`v8p1` / `v8p2` passes)
- Onchain EIP-712 domain: `name: "Valid8KernelHook"`, `version: "1"`, `chainId: block.chainid`, `verifyingContract: <hook address>`
- Current `POST https://quicksilveralgo.com/api/x402/authorize-intent` issues **Ed25519 x402 clearance receipts** (`v8clr_070800ab3b1ac135`, verified via `https://quicksilveralgo.com/.well-known/jwks.json`). Valid8 can also emit the matching EIP-712 `ClearancePass` signature from `0x322d97c9a57B828808950c74ab8e091812FFb41e` directly in the response for ZeroDev Kernel hooks (`clearancePass` + `clearancePassSignature`). `install-hook.ts` shows the fields and verifies the signature locally before submission.

## Kernel Security Model

- In Kernel, **root/sudo validations bypass hooks**. Attach this hook to the **non-root (regular) agent session-key validator or executor**; the sudo owner keeps an un-hooked recovery path without lock-out.
- `install-hook.ts` wires `createKernelAccount` with `sudo` owner validator, `regular` agent validator and `hook`. The SDK prefixes hooked calls with `executeUserOp`, so `preCheck` receives the full `execute(bytes32,bytes)` calldata.
- Kernel gives `preCheck` no per-call payload. The smart account first calls `registerClearancePass(pass, signature)` (allowed as a registration-only self-call, or through the sudo/root path), then the guarded USDC call consumes that pending pass atomically.

## Fail-Closed Checks in `preCheck`

- EIP-712 domain binding (`chainId` + `verifyingContract`) and typed struct hash.
- Strict ECDSA recovery: 65-byte signature, `v` 27/28, EIP-2 low-`s`, nonzero signer, recovered signer == `config.valid8Signer`.
- `block.timestamp <= pass.validUntil` expiry and single-use `usedNonces[smartAccount][nonce]` replay protection.
- Call type must be single-call (`CALLTYPE_SINGLE = 0x00`); batch, delegatecall and unknown modes or selectors revert.
- Target must equal `config.guardedToken`; ERC-20 `transfer`/`approve` recipient must equal `pass.target`; amount must be `<= pass.maxAmount`; zero native value.
- A signature for another chain or another hook address cannot pass.

## Composable Path

- Works as a standalone ERC-7579 `IHook` and composes with Kernel permission policies / session keys, spend limits, allowlists and gas policies. The same signed `ClearancePass` model can be evaluated at the permission-policy layer when a permission validator requires pre-settlement clearance.
- Files: `Valid8KernelHook.sol`, `install-hook.ts`, `Valid8KernelHook.test.ts`.
- Builder Code `bc_32m3uifx` is appended once to each ERC-4337 `userOp.callData` with `lib/builderCode.ts`. `getBuilderCodeCapabilities()` is for EIP-5792 `wallet_sendCalls` only.
- Requires `viem >= 2.45.0`. For viem signers, pass raw `data` and `dataSuffix`; viem appends the suffix once.
- Tests: `npx vitest run examples/zerodev-kernel-hook/Valid8KernelHook.test.ts`

> Reference code only. Audit and test before production use. Valid8 never takes custody of funds.
