/** Base Builder Code ERC-8021 attribution helper for the standalone ZeroDev example. */

export const BASE_BUILDER_CODE = "bc_32m3uifx" as const;

/** Exact ERC-8021 suffix bytes for Base Builder Code bc_32m3uifx. */
export const BASE_BUILDER_CODE_DATA_SUFFIX =
  "0x62635f33326d33756966780b0080218021802180218021802180218021" as const;

export function getBuilderCodeCapabilities() {
  return {
    dataSuffix: {
      value: BASE_BUILDER_CODE_DATA_SUFFIX,
      optional: true,
    },
  };
}
