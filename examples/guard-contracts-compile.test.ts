import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const require = createRequire(import.meta.url);
const solc = require("solc") as { compile(input: string): string };

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = [
  "universal-erc7579-hook/Valid8UniversalHook.sol",
  "safe-guard/Valid8SafeGuard.sol",
] as const;

interface SolcError {
  severity: string;
  formattedMessage: string;
}

interface SolcOutput {
  errors?: SolcError[];
  contracts?: Record<string, Record<string, { abi: unknown[] }>>;
}

describe("Solidity guard examples compile", () => {
  for (const relative of CONTRACTS) {
    it(`compiles ${relative} with zero warnings`, () => {
      const file = path.join(HERE, relative);
      const input = {
        language: "Solidity",
        sources: { [relative]: { content: readFileSync(file, "utf8") } },
        settings: { outputSelection: { "*": { "*": ["abi"] } } },
      };
      const output = JSON.parse(solc.compile(JSON.stringify(input))) as SolcOutput;
      const messages = (output.errors ?? []).map((error) => `${error.severity}: ${error.formattedMessage}`);
      expect(messages).toEqual([]);
      const name = path.basename(relative, ".sol");
      expect(output.contracts?.[relative]?.[name]?.abi.length).toBeGreaterThan(0);
    });
  }
});
