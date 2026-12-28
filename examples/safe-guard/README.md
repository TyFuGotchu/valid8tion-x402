# Valid8 Safe Treasury Guard

Standalone Gnosis Safe `BaseGuard` for enterprise agent treasuries. Attach it to a Safe multisig on any EVM chain, including Base, Arbitrum, Optimism, and Ethereum Mainnet.

## What it guards

`Valid8SafeGuard.sol` implements Safe's `checkTransaction(...)` and `checkAfterExecution(...)` plus ERC-165 `supportsInterface(bytes4)`.

- **Native transfers**: `value > 0`. The pass uses `token = address(0)`.
- **ERC-20 actions**: `transfer(address,uint256)`, `transferFrom(address,address,uint256)` (from the Safe), and `approve(address,uint256)`.
- **Delegatecall**: rejected with `UnauthorizedDelegateCall` unless the Safe explicitly allowlists the target with `setDelegateCallAllowed(target, true)`.
- **Other calls**: non-value calls without a token selector are allowed and do not consume a pass.
- **Registration self-call**: the Safe may call `registerClearancePass(pass, signature)` on the guard. This call is allowed without consuming a pass.
- **Unconfigured guard**: before `configure` runs, only the `configure` self-call is allowed. Every other call reverts with `GuardNotConfigured`.

## EIP-712 ClearancePass

The guard verifies the same Phase 1 pass issued by `POST /api/x402/authorize-intent`:

- Domain: `name: "Valid8KernelHook"`, `version: "1"`, `chainId: block.chainid`, `verifyingContract: address(this)`.
- Struct: `ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)`.
- `smartAccount` is the Safe address.
- `target` is the recipient for native transfers and `transfer`, the spender for `approve`, and the recipient for `transferFrom`.
- `token` is the ERC-20 contract or `address(0)` for native gas tokens.
- The guard checks `block.timestamp <= validUntil`, a per-Safe consumed nonce registry, exact target, token, and amount cap, and a strict ECDSA signature (65 bytes, `v` in `{27, 28}`, low-`s`, nonzero signer, exact active signer match).
- Any mismatch reverts before Safe execution.

The default signer is `0x322d97c9a57B828808950c74ab8e091812FFb41e`. The Safe can rotate it with `rotateValid8Signer(newSigner)`, which emits `Valid8SignerRotated`.

## Install on a Safe

1. Deploy `Valid8SafeGuard.sol` on the target chain.
2. From the Safe, call `setGuard(guardAddress)`.
3. From the Safe, call `configure(valid8Signer)`. Pass `address(0)` to use the default signer.
4. Request a pass from `POST /api/x402/authorize-intent` with:

   ```json
   {
     "network": "eip155:8453",
     "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
     "payTo": "<recipient>",
     "maxAmount": "50000",
     "onchainPass": {
       "enabled": true,
       "verifyingContract": "<guard address>",
       "account": "<Safe address>",
       "nonce": "<decimal uint256>"
     }
   }
   ```

5. From the Safe, call `registerClearancePass(pass, signature)` on the guard.
6. From the Safe, execute the treasury transfer. `checkTransaction` verifies and consumes the pass before the transfer runs.

The Safe requires signatures from its owners for steps 3, 5, and 6, so the pass registration and the guarded transfer each go through the multisig threshold. `checkAfterExecution` is a no-op because the pass is consumed in `checkTransaction`; if the Safe transaction reverts, the consumption also reverts.

### Delegatecall allowlist

```solidity
// Call from the Safe.
guard.setDelegateCallAllowed(knownModule, true);
```

Only call this for contracts the Safe owners have reviewed. Any delegatecall to a target not on this list reverts.

## Files and tests

- `Valid8SafeGuard.sol`: standalone guard contract, Solidity `^0.8.23`.
- `Valid8SafeGuard.test.ts`: valid pass execution, native and ERC-20 actions, expired pass, wrong chain, wrong asset, wrong recipient, replay, unauthorized delegatecall, allowlisted delegatecall, registration and configuration self-calls.
- `../guard-contracts-compile.test.ts`: compiles this contract with `solc` and checks for zero warnings.

```bash
npx vitest run packages/valid8tion-x402/examples/safe-guard
npx vitest run packages/valid8tion-x402/examples/guard-contracts-compile.test.ts
```

> Reference code only. Audit and test before production use. Valid8 never takes custody of funds.
