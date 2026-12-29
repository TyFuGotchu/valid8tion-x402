import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  canonicalizeJcs,
  computeReceiptFirstDigest,
  verifyReceiptFirstV2,
  type ReceiptFirstV2VerificationInput,
} from "./index.js";

const { cases } = JSON.parse(
  readFileSync(new URL("../test-fixtures/receipt-first/vectors.json", import.meta.url), "utf8")
) as { cases: (ReceiptFirstV2VerificationInput & { name: string; expect: string })[] };

const base = cases.find((testCase) => testCase.name === "bound");
if (!base) throw new Error("bound vector missing");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const jwks = { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "key-1" }] };

/** Independent RFC 8785 subset for probes: sorted keys plus JSON.stringify, keeping own "__proto__". */
function independentCanonical(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return `[${value.map(independentCanonical).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${independentCanonical(record[key])}`)
      .join(",")}}`;
  }
  const json = JSON.stringify(value);
  if (json === undefined) throw new Error("Unsupported probe value");
  return json;
}

function independentDigest(receipt: Record<string, unknown>): string {
  const copy: Record<string, unknown> = {};
  for (const key of Object.keys(receipt)) {
    if (key === "signature") continue;
    Object.defineProperty(copy, key, {
      value: receipt[key],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return `0x${createHash("sha256").update(independentCanonical(copy), "utf8").digest("hex")}`;
}

function independentTermsHash(accepted: Record<string, unknown>): string {
  return `0x${createHash("sha256").update(independentCanonical(accepted), "utf8").digest("hex")}`;
}

function freshCase(): any {
  return {
    receipt: { ...(base.receipt as Record<string, unknown>) },
    accepted: { ...(base.accepted as Record<string, unknown>) },
    authorization: { ...(base.authorization as Record<string, unknown>) },
    requestedUrl: base.requestedUrl,
    settledAt: base.settledAt,
    jwks,
    policyObject: base.policyObject,
    publicSuffixes: base.publicSuffixes,
  };
}

function resign(input: any): ReceiptFirstV2VerificationInput {
  input.requestedUrl = input.receipt.resource;
  const digest = independentDigest(input.receipt);
  input.receipt.signature = `0x${sign(
    null,
    Buffer.from(digest.slice(2), "hex"),
    privateKey
  ).toString("hex")}`;
  input.authorization.nonce = digest;
  return input as ReceiptFirstV2VerificationInput;
}

function injectTopLevel(
  receipt: Record<string, unknown>,
  fieldsJson: string
): Record<string, unknown> {
  const json = JSON.stringify(receipt);
  return JSON.parse(`${json.slice(0, -1)},${fieldsJson}}`) as Record<string, unknown>;
}

function run(input: unknown) {
  let result: ReturnType<typeof verifyReceiptFirstV2> | undefined;
  expect(() => {
    result = verifyReceiptFirstV2(input as ReceiptFirstV2VerificationInput);
  }).not.toThrow();
  return result!;
}

function expectBound(input: unknown, label?: string) {
  const result = run(input);
  expect(result.result, label).toBe("BOUND");
  expect(result.ok, label).toBe(true);
  expect(result.bound, label).toBe(true);
  return result;
}

function expectCode(input: unknown, code: string, label?: string) {
  const result = run(input);
  expect(result.result, label).toBe(code);
  expect(result.ok, label).toBe(false);
  expect(result.bound, label).toBe(false);
  return result;
}

const acceptedIssuers = [
  "https://checker.example",
  "https://checker.example:0",
  "https://checker.example:80",
  "https://checker.example:444",
  "https://checker.example:8443",
  "https://checker.example:65535",
  "https://check_er.example",
  "https://checker.example.",
  "https://xn--bcher-kva.example",
  "https://192.0.2.10",
  "https://[::]",
  "https://[::1]",
  "https://[::1]:8443",
  "https://[2001:db8::1]",
  "https://[1:2:3:4:5:6:7:8]",
  "https://[1:0:2:3:4:5:6:7]",
  "https://[1::2:0:0:3:4]",
  "https://[1:0:0:2::3]",
  "https://[::ffff:c000:280]",
  "https://[::ffff:0:0]",
];

const rejectedIssuers: unknown[] = [
  "https://checker.example:443",
  "https://checker.example:0443",
  "https://checker.example:08443",
  "https://checker.example:65536",
  "https://checker.example:99999",
  "https://checker.example:",
  "HTTPS://checker.example",
  "https://CHECKER.EXAMPLE",
  "http://checker.example",
  "https://checker.example/",
  "https://checker.example?",
  "https://checker.example#",
  "https://checker.example\\",
  "https://user@checker.example",
  "https://user:pass@checker.example",
  " https://checker.example",
  "https://checker.example ",
  "\nhttps://checker.example",
  "https://checker.example\n",
  "https:\\\\checker.example",
  "https://%63hecker.example",
  "https://bücher.example",
  "https://3221225994",
  "https://127.1",
  "https://0x7f.0.0.1",
  "https://0177.0.0.1",
  "https://192.0.2.10.",
  "https://1.2.3.256",
  "https://foo.123",
  "https://[2001:DB8::1]",
  "https://[2001:0db8::1]",
  "https://[2001:db8:0:0:0:0:0:1]",
  "https://[1:0:0:2::3:4]",
  "https://[1::2:3:4:5:6:7]",
  "https://[::ffff:192.0.2.128]",
  "https://[fe80::1%25eth0]",
  "https://[::1",
  5,
  true,
  {},
  ["https://checker.example"],
];

const sellerSpellings: [string, string][] = [
  ["https://seller.example", "https://SELLER.EXAMPLE/x"],
  ["https://seller.example", "https://%73eller.example/x"],
  ["https://seller.example", "https://seller.example./x"],
  ["https://seller.example", "https://seller.example:8443/x"],
  ["https://seller.example", "https://a.b.seller.example/x"],
  ["https://seller.example", "https://ｓｅｌｌｅｒ。ｅｘａｍｐｌｅ/x"],
  ["https://192.0.2.10", "https://3221225994/x"],
  ["https://192.0.2.10", "https://0xc000020a/x"],
  ["https://192.0.2.10", "https://0300.0.2.012/x"],
  ["https://192.0.2.10", "https://192.522/x"],
  ["https://192.0.2.10", "https://192.0.2.10./x"],
  ["https://[2001:db8::1]", "https://[2001:0DB8:0:0:0:0:0:1]:8443/x"],
  ["https://[::ffff:c000:280]", "https://[::ffff:192.0.2.128]/x"],
  ["https://xn--bcher-kva.example", "https://bücher.example/x"],
];

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function zeroRun(groups: number[]): { start: number; length: number } {
  let bestStart = -1;
  let bestLength = 0;
  let start = -1;
  for (let index = 0; index <= groups.length; index += 1) {
    if (index < groups.length && groups[index] === 0) {
      if (start === -1) start = index;
    } else if (start !== -1) {
      const length = index - start;
      if (length >= 2 && length > bestLength) {
        bestStart = start;
        bestLength = length;
      }
      start = -1;
    }
  }
  return { start: bestStart, length: bestLength };
}

/** WHATWG IPv6 serialization: lowercase hex, no leading zeros, compress the longest run of 2+ zero groups. */
function serializeIpv6(groups: number[], pad = false, upper = false): string {
  if (groups.length !== 8) throw new Error("IPv6 needs 8 groups");
  const text = (group: number) => {
    const hex = pad ? group.toString(16).padStart(4, "0") : group.toString(16);
    return upper ? hex.toUpperCase() : hex;
  };
  const run = zeroRun(groups);
  if (run.start === -1) return groups.map(text).join(":");
  const before = groups
    .slice(0, run.start)
    .map(text)
    .join(":");
  const after = groups
    .slice(run.start + run.length)
    .map(text)
    .join(":");
  return `${before}::${after}`;
}

function parseIpv6Spelling(spelling: string): number[] {
  const parseSide = (side: string): number[] => {
    if (side === "") return [];
    const groups: number[] = [];
    for (const part of side.split(":")) {
      if (part.includes(".")) {
        const octets = part.split(".").map((value) => Number(value));
        if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
          throw new Error(`bad embedded IPv4 in ${spelling}`);
        }
        const value =
          ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
        groups.push((value >>> 16) & 0xffff, value & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) throw new Error(`bad group ${part} in ${spelling}`);
        groups.push(parseInt(part, 16));
      }
    }
    return groups;
  };
  const doubleIndex = spelling.indexOf("::");
  if (doubleIndex !== -1 && spelling.indexOf("::", doubleIndex + 2) !== -1) {
    throw new Error(`two :: in ${spelling}`);
  }
  if (doubleIndex === -1) {
    const groups = parseSide(spelling);
    if (groups.length !== 8) throw new Error(`need 8 groups in ${spelling}`);
    return groups;
  }
  const left = parseSide(spelling.slice(0, doubleIndex));
  const right = parseSide(spelling.slice(doubleIndex + 2));
  const missing = 8 - left.length - right.length;
  if (missing < 1) throw new Error(`no room for :: in ${spelling}`);
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function oracleIpv6Origin(spelling: string): string {
  return `https://[${serializeIpv6(parseIpv6Spelling(spelling))}]`;
}

function buildIpv6Spellings(): { spelling: string; origin: string }[] {
  const rng = mulberry32(0x2935add);
  const entries = new Map<string, { spelling: string; origin: string }>();
  const add = (spelling: string) => {
    if (entries.has(spelling)) return;
    entries.set(spelling, { spelling, origin: oracleIpv6Origin(spelling) });
  };
  for (let index = 0; index < 800; index += 1) {
    let groups: number[];
    if (rng() < 0.15) {
      const v4 = Math.floor(rng() * 0x100000000) >>> 0;
      groups = [0, 0, 0, 0, 0, 0xffff, (v4 >>> 16) & 0xffff, v4 & 0xffff];
    } else {
      groups = [];
      for (let groupIndex = 0; groupIndex < 8; groupIndex += 1) {
        const roll = rng();
        if (roll < 0.45) groups.push(0);
        else if (roll < 0.55) groups.push(Math.floor(rng() * 16));
        else if (roll < 0.6) groups.push(1);
        else groups.push(Math.floor(rng() * 0x10000));
      }
      if (rng() < 0.4) {
        const start = Math.floor(rng() * 7);
        const maxLength = 8 - start;
        const length = Math.min(maxLength, 2 + Math.floor(rng() * 3));
        for (let offset = 0; offset < length; offset += 1) groups[start + offset] = 0;
      }
    }
    add(serializeIpv6(groups));
    add(serializeIpv6(groups, false, true));
    add(serializeIpv6(groups, true, false));
    add(serializeIpv6(groups, true, true));
    const expandedLower = groups.map((group) => group.toString(16)).join(":");
    add(expandedLower);
    add(expandedLower.toUpperCase());
    const expandedPadLower = groups
      .map((group) => group.toString(16).padStart(4, "0"))
      .join(":");
    add(expandedPadLower);
    add(expandedPadLower.toUpperCase());
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      const hi = groups[6].toString(16);
      const lo = groups[7].toString(16);
      const dotted = `${(groups[6] >> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >> 8) & 0xff}.${
        groups[7] & 0xff
      }`;
      add(`::ffff:${hi}:${lo}`);
      add(`::FFFF:${hi}:${lo}`);
      add(`::ffff:${dotted}`);
      add(`::FFFF:${dotted}`);
      add(`0:0:0:0:0:ffff:${hi}:${lo}`);
    }
  }
  return [...entries.values()];
}

function oraclePortOrigin(spelling: string): string | null {
  if (!/^[0-9]*$/.test(spelling)) return null;
  if (spelling === "") return "https://checker.example";
  const trimmed = spelling.replace(/^0+(?=\d)/, "");
  if (trimmed.length > 5) return null;
  const port = Number(trimmed);
  if (!Number.isSafeInteger(port) || port > 65535) return null;
  if (port === 443) return "https://checker.example";
  return `https://checker.example:${port}`;
}

function buildPortSpellings(): string[] {
  const rng = mulberry32(0x2935add ^ 0x5eed);
  const set = new Set<string>();
  for (let index = 0; index < 600; index += 1) {
    const port = Math.floor(rng() * 70001);
    const plain = String(port);
    set.add(plain);
    set.add(`0${plain}`);
    set.add(plain.padStart(5, "0"));
    set.add(plain.padStart(6, "0"));
  }
  for (const special of [
    "0",
    "00",
    "00000",
    "1",
    "01",
    "80",
    "080",
    "443",
    "0443",
    "65535",
    "065535",
    "65536",
    "065536",
    "70000",
    "070000",
  ]) {
    set.add(special);
  }
  return [...set];
}

describe("receipt-first v2 origin, algorithm, digest, authorization and order probes", () => {
  it("accepts every canonical WHATWG https origin", () => {
    for (const issuer of acceptedIssuers) {
      const input = freshCase();
      input.receipt.issuer = issuer;
      expectBound(resign(input), String(issuer));
    }
  });

  it("rejects every non-canonical or invalid issuer origin", () => {
    for (const issuer of rejectedIssuers) {
      const input = freshCase();
      input.receipt.issuer = issuer;
      expectCode(resign(input), "ISSUER_NOT_ORIGIN", JSON.stringify(issuer));
    }
  });

  it("treats alternate seller host spellings as the same owner", () => {
    for (const [issuer, sellerUrl] of sellerSpellings) {
      const input = freshCase();
      input.receipt.issuer = issuer;
      input.receipt.resource = sellerUrl;
      expectCode(resign(input), "ISSUER_IS_SELLER", `${issuer} vs ${sellerUrl}`);
    }
    const different = freshCase();
    different.receipt.issuer = "https://seller.example";
    different.receipt.resource = "https://buyer.example/x";
    expectBound(resign(different));
  });

  it("checks alg with the required result codes and order", () => {
    for (const alg of [undefined, null, ""]) {
      const input = freshCase();
      if (alg === undefined) delete input.receipt.alg;
      else input.receipt.alg = alg;
      expectCode(resign(input), "MISSING_ALGORITHM", String(alg));
    }
    for (const alg of [false, 0, true, [], {}, "ed25519", "Ed25519 ", ["Ed25519"]]) {
      const input = freshCase();
      input.receipt.alg = alg;
      expectCode(resign(input), "WRONG_ALGORITHM", JSON.stringify(alg));
    }

    const missingExpiry = freshCase();
    delete missingExpiry.receipt.alg;
    delete missingExpiry.receipt.expiry;
    expectCode(resign(missingExpiry), "MISSING_FIELD");

    const badNonce = freshCase();
    delete badNonce.receipt.alg;
    resign(badNonce);
    badNonce.authorization.nonce = `0x${"0".repeat(64)}`;
    expectCode(badNonce, "NONCE_NOT_RECEIPT_DIGEST");

    const badIssuer = freshCase();
    delete badIssuer.receipt.alg;
    badIssuer.receipt.issuer = "https://checker.example:443";
    expectCode(resign(badIssuer), "ISSUER_NOT_ORIGIN");
  });

  it("keeps own __proto__, constructor and nested __proto__ keys in the digest", () => {
    const signed = freshCase();
    resign(signed);
    signed.receipt = injectTopLevel(signed.receipt, '"__proto__":{"x":1}');
    expect(Object.prototype.hasOwnProperty.call(signed.receipt, "__proto__")).toBe(true);
    expectCode(signed, "NONCE_NOT_RECEIPT_DIGEST");

    const unsafe = freshCase();
    resign(unsafe);
    unsafe.receipt = injectTopLevel(unsafe.receipt, '"__proto__":9007199254740992');
    expectCode(unsafe, "NOT_CANONICAL");

    const good = freshCase();
    good.receipt = injectTopLevel(good.receipt, '"__proto__":{"signed":true}');
    expect(Object.prototype.hasOwnProperty.call(good.receipt, "__proto__")).toBe(true);
    const digest = independentDigest(good.receipt);
    expect(computeReceiptFirstDigest(good.receipt)).toBe(digest);
    resign(good);
    expectBound(good);

    const ctor = freshCase();
    ctor.receipt = injectTopLevel(ctor.receipt, '"constructor":{"x":1}');
    expect(Object.prototype.hasOwnProperty.call(ctor.receipt, "constructor")).toBe(true);
    expect(computeReceiptFirstDigest(ctor.receipt)).toBe(independentDigest(ctor.receipt));
    expectBound(resign(ctor));

    const nested = freshCase();
    nested.receipt.standing = JSON.parse('{"outcome":"pass","__proto__":{"nested":true}}');
    expect(Object.prototype.hasOwnProperty.call(nested.receipt.standing, "__proto__")).toBe(true);
    expect(computeReceiptFirstDigest(nested.receipt)).toBe(independentDigest(nested.receipt));
    expectBound(resign(nested));

    const nestedInjected = freshCase();
    resign(nestedInjected);
    nestedInjected.receipt.standing = JSON.parse(
      '{"outcome":"pass","__proto__":{"nested":true}}'
    );
    expectCode(nestedInjected, "NONCE_NOT_RECEIPT_DIGEST");
  });

  it("fails closed on absent, null and empty authorization or accepted fields", () => {
    for (const [field, authField] of [
      ["payTo", "to"],
      ["amount", "value"],
    ] as const) {
      for (const absent of [true, false]) {
        const values: unknown[] = absent ? [undefined] : [null, ""];
        for (const value of values) {
          const authSide = freshCase();
          if (absent) delete authSide.authorization[authField];
          else authSide.authorization[authField] = value;
          expectCode(resign(authSide), "PAYMENT_NOT_TERMS", `authorization.${authField}`);

          const acceptedSide = freshCase();
          if (absent) delete acceptedSide.accepted[field];
          else acceptedSide.accepted[field] = value;
          acceptedSide.receipt.termsHash = independentTermsHash(acceptedSide.accepted);
          expectCode(resign(acceptedSide), "PAYMENT_NOT_TERMS", `accepted.${field}`);
        }
      }
    }

    const missingPayer = freshCase();
    delete missingPayer.authorization.from;
    expectCode(resign(missingPayer), "PAYER_MISMATCH");

    const numericValue = freshCase();
    numericValue.authorization.value = 10000;
    expectBound(resign(numericValue));

    const numericAmount = freshCase();
    numericAmount.accepted.amount = 10000;
    numericAmount.receipt.termsHash = independentTermsHash(numericAmount.accepted);
    expectBound(resign(numericAmount));
  });

  it("checks authorization lifetime before the receipt window and rejects string timestamps", () => {
    const outlives = freshCase();
    outlives.authorization.validBefore = "1798300301";
    expectCode(resign(outlives), "AUTHORIZATION_OUTLIVES_RECEIPT");

    const stringCheckedAt = freshCase();
    stringCheckedAt.receipt.checkedAt = "abc";
    expectCode(resign(stringCheckedAt), "MISSING_FIELD");

    const stringExpiry = freshCase();
    stringExpiry.receipt.expiry = "abc";
    expectCode(resign(stringExpiry), "MISSING_FIELD");

    const badSettled = freshCase();
    badSettled.settledAt = "abc";
    expectCode(resign(badSettled), "OUTSIDE_RECEIPT_WINDOW");
  });

  it("keeps JCS rules for -0, decimals, control characters, key order and shared references", () => {
    expect(canonicalizeJcs(-0)).toBe("0");
    expect(canonicalizeJcs({ n: -0 })).toBe('{"n":0}');
    for (const number of [
      1e-6,
      1e-7,
      5e-324,
      0.30000000000000004,
      2 ** 53 - 1,
      -(2 ** 53 - 1),
    ]) {
      expect(canonicalizeJcs(number), String(number)).toBe(JSON.stringify(number));
    }
    const controls = "\u0000\b\t\n\r\u001f";
    expect(canonicalizeJcs(controls)).toBe(JSON.stringify(controls));
    expect(canonicalizeJcs(controls)).toBe('"\\u0000\\b\\t\\n\\r\\u001f"');
    expect(canonicalizeJcs("\u007f")).toBe(JSON.stringify("\u007f"));
    expect(canonicalizeJcs({ 9: "nine", 10: "ten" })).toBe('{"10":"ten","9":"nine"}');
    const shared = { x: 1 };
    expect(canonicalizeJcs({ a: shared, b: shared })).toBe('{"a":{"x":1},"b":{"x":1}}');
  });

  it("agrees with the WHATWG IPv6 oracle on at least 5000 spellings", () => {
    const spellings = buildIpv6Spellings();
    expect(spellings.length).toBeGreaterThanOrEqual(5000);
    for (const { spelling, origin } of spellings) {
      const issuerUrl = `https://[${spelling}]`;
      expect(new URL(issuerUrl).origin, issuerUrl).toBe(origin);

      const input = freshCase();
      input.receipt.issuer = issuerUrl;
      if (issuerUrl === origin) expectBound(resign(input), issuerUrl);
      else expectCode(resign(input), "ISSUER_NOT_ORIGIN", issuerUrl);

      const sellerInput = freshCase();
      sellerInput.receipt.issuer = origin;
      sellerInput.receipt.resource = `${issuerUrl}/x`;
      expectCode(resign(sellerInput), "ISSUER_IS_SELLER", `${origin} vs ${issuerUrl}`);
    }
  }, 180000);

  it("agrees with the WHATWG port oracle on at least 1000 spellings", () => {
    const spellings = buildPortSpellings();
    expect(spellings.length).toBeGreaterThanOrEqual(1000);
    for (const spelling of spellings) {
      const issuerUrl = `https://checker.example:${spelling}`;
      const origin = oraclePortOrigin(spelling);
      const input = freshCase();
      input.receipt.issuer = issuerUrl;
      if (origin === null) {
        expect(() => new URL(issuerUrl), issuerUrl).toThrow();
        expectCode(resign(input), "ISSUER_NOT_ORIGIN", issuerUrl);
        continue;
      }
      expect(new URL(issuerUrl).origin, issuerUrl).toBe(origin);
      if (issuerUrl === origin) expectBound(resign(input), issuerUrl);
      else expectCode(resign(input), "ISSUER_NOT_ORIGIN", issuerUrl);

      const sellerInput = freshCase();
      sellerInput.receipt.issuer = origin;
      sellerInput.receipt.resource = `${issuerUrl}/x`;
      expectCode(resign(sellerInput), "ISSUER_IS_SELLER", `${origin} vs ${issuerUrl}`);
    }
  }, 180000);
});
