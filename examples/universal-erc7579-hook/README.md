# Valid8 Universal ERC-7579 Hook

Standalone ERC-7579 `IHook` (`MODULE_TYPE_HOOK = 4`) that adds Valid8 pre-settlement clearance to any EVM smart account. It works with ZeroDev Kernel, Rhinestone, Safe7579, and Biconomy Nexus on any `eip155:*` chain, including Base, Arbitrum, Optimism, and Ethereum Mainnet.

## What it guards

- **Any ERC-20 token**: `transfer(address,uint256)`, `transferFrom(address,address,uint256)` (from the executing smart account), and `approve(address,uint256)`.
- **Native gas token transfers**: `call value > 0`. The pass uses `token = address(0)`.
- **Single and batch executions**: ERC-7579 `execute(bytes32,bytes)` and `executeFromExecutor(bytes32,bytes)`, with `CALLTYPE_SINGLE = 0x00` and `CALLTYPE_BATCH = 0x01`.
- **Batch fail-closed rule**: a batch may contain at most one guarded value transfer. A batch with an authorized transfer plus a hidden unauthorized ERC-20 transfer reverts with `MultipleGuardedActions`. A registration self-call inside a multi-call batch reverts with `RegistrationInBatch`.
- **Other call types**: delegatecall, static call, and unknown modes revert with `UnsupportedCallType`.

## EIP-712 ClearancePass

The hook verifies the Phase 1 `POST /api/x402/authorize-intent` pass without changing the signed fields:

- Domain: `name: "Valid8KernelHook"`, `version: "1"`, `chainId: block.chainid`, `verifyingContract: address(this)`.
- Struct: `ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)`.
- `verifyingContract` binds the pass to this hook contract. `chainId` binds it to the current chain. A pass for another hook or chain fails with `SignerMismatch`.
- `target` is the recipient for `transfer` and native transfers, the spender for `approve`, and the recipient for `transferFrom`.
- `maxAmount` caps the amount. `validUntil` is checked as `block.timestamp <= validUntil`.
- Nonces are consumed per smart account in `usedNonces[smartAccount][nonce]`, so a same-chain replay reverts with `PassAlreadyUsed`.
- Signature checks are strict: 65 bytes, `v` in `{27, 28}`, EIP-2 low-`s` (`s <= secp256k1n / 2`), nonzero `ecrecover` result, and exact signer match.

The default signer is Valid8's live EVM ECDSA signer `0x322d97c9a57B828808950c74ab8e091812FFb41e`. The account owner can rotate it with `rotateValid8Signer(smartAccount, newSigner)`, which emits `Valid8SignerRotated(smartAccount, previousSigner, newSigner)`.

## Install

No external Solidity imports are needed. Deploy `Valid8UniversalHook.sol` on the target chain, then install the module for the smart account. The init data forms are:

- empty: default signer, owner = smart account
- `abi.encode(address valid8Signer)`: custom signer, owner = smart account
- `abi.encode(address valid8Signer, address owner)`: custom signer and owner

### ZeroDev Kernel

Kernel passes hook init data after a leading `0xff` flag. Attach the hook to the non-root agent validator so the sudo/root validation keeps an unhooked recovery path.

```ts
import { concatHex, encodeAbiParameters } from "viem";

const valid8HookPlugin = {
  address: hookAddress,
  getIdentifier: () => hookAddress,
  getEnableData: async () =>
    concatHex([
      "0xff",
      encodeAbiParameters([{ type: "address", name: "valid8Signer" }], [valid8Signer]),
    ]),
};

const account = await createKernelAccount(publicClient, {
  plugins: { sudo: ownerValidator, regular: agentValidator, hook: valid8HookPlugin },
  entryPoint,
  kernelVersion,
});
```

`install-universal-hook.ts` shows the full register-then-execute flow, including the Builder Code `bc_32m3uifx` suffix appended once to each ERC-4337 `userOp.callData`.

### Rhinestone

Install the hook module with the standard ERC-7579 module type `4` and the signer init data. The Rhinestone smart account calls `onInstall` as the account address.

```ts
// Smart account owner flow; adapter names depend on the Rhinestone SDK version.
const initData = encodeAbiParameters([{ type: "address", name: "valid8Signer" }], [valid8Signer]);
await account.installModule(4n, hookAddress, initData);
```

### Safe7579

Install the hook module on the Safe7579 account and attach it to the execution path used by the agent. Use the Safe as the module owner.

```ts
const initData = encodeAbiParameters([{ type: "address", name: "valid8Signer" }], [valid8Signer]);
await safe7579Account.installModule(4n, hookAddress, initData);
```

For Safe multisig treasuries that need a guard instead of an ERC-7579 module, use `../safe-guard/Valid8SafeGuard.sol`.

## Register a pass, then execute

1. Call `POST /api/x402/authorize-intent` with `network`, `asset`, `payTo`, `maxAmount`, and:

   ```json
   {
     "onchainPass": {
       "enabled": true,
       "verifyingContract": "<hook address>",
       "account": "<smart account address>",
       "nonce": "<decimal uint256>"
     }
   }
   ```

2. Read the additive `onchainPass` object. It contains `domain`, `types`, `message`, and `signature`.
3. From the smart account, call `registerClearancePass(pass, signature)` on the hook. A single self-call to `registerClearancePass` is allowed without consuming a pass.
4. From the smart account, execute the guarded transfer. `preCheck` verifies and consumes the pass before the transfer settles.

Example assets by chain:

| Chain | CAIP-2 network | Common asset |
| --- | --- | --- |
| Base | `eip155:8453` | USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| Arbitrum One | `eip155:42161` | USDC `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` |
| Optimism | `eip155:10` | USDC `0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85` |
| Ethereum Mainnet | `eip155:1` | USDC `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` |
| Any EVM chain | Any `eip155:<id>` | Any ERC-20 address or `native` with `token = address(0)` |

The hook does not restrict the token list. A pass for one token cannot authorize another token: `AssetMismatch` reverts.

## Files and tests

- `Valid8UniversalHook.sol`: standalone hook contract, Solidity `^0.8.23`.
- `install-universal-hook.ts`: ZeroDev Kernel register-and-execute reference.
- `Valid8UniversalHook.test.ts`: EIP-712 parity, single and batch rules, multi-asset and native passes, replay, expiry, malleability, zero-address recovery, cross-chain and cross-contract replay.
- `../guard-contracts-compile.test.ts`: compiles this contract with `solc` and checks for zero warnings.

```bash
npx vitest run packages/valid8tion-x402/examples/universal-erc7579-hook
npx vitest run packages/valid8tion-x402/examples/guard-contracts-compile.test.ts
```

> Reference code only. Audit and test before production use. Valid8 never takes custody of funds.
