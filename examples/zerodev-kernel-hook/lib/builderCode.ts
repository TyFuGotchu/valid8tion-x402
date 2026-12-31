/** Base Builder Code ERC-8021 attribution helpers for the standalone ZeroDev examples. */

export const BASE_BUILDER_CODE = "bc_32m3uifx" as const;

/** Exact ERC-8021 suffix bytes for Base Builder Code bc_32m3uifx. */
export const BASE_BUILDER_CODE_DATA_SUFFIX =
  "0x62635f33326d33756966780b0080218021802180218021802180218021" as const;

/**
 * EIP-5792 wallet_sendCalls capability only. Do not pass this to an ERC-4337
 * sendUserOperation call: capabilities is not an ERC-4337 field, so the suffix
 * would be dropped. For ERC-4337, append the suffix to userOp.callData with
 * appendBuilderCodeIdempotent instead.
 */
export function getBuilderCodeCapabilities() {
  return {
    dataSuffix: {
      value: BASE_BUILDER_CODE_DATA_SUFFIX,
      optional: true,
    },
  };
}

/** Append the ERC-8021 suffix once to raw calldata or an ERC-4337 userOp.callData. */
export function appendBuilderCodeIdempotent(calldata: string): string {
  if (typeof calldata !== "string" || !/^0x[0-9a-fA-F]*$/.test(calldata)) {
    throw new TypeError("calldata must be hex.");
  }
  const suffix = BASE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
  const lower = calldata.toLowerCase();
  if (lower.endsWith(suffix)) return calldata;
  return `${calldata}${suffix}`;
}

/** Count occurrences of the Base Builder Code suffix in hex calldata. */
export function countBuilderCodeSuffix(calldata: string): number {
  if (typeof calldata !== "string" || !/^0x[0-9a-fA-F]*$/.test(calldata)) return 0;
  const lower = calldata.toLowerCase().replace(/^0x/, "");
  const suffix = BASE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
  let count = 0;
  let from = 0;
  for (;;) {
    const at = lower.indexOf(suffix, from);
    if (at < 0) break;
    count += 1;
    from = at + suffix.length;
  }
  return count;
}
