// Seeded parity check: generate mutations, run TypeScript and Python, fail on any difference.
//   node scripts/parity/parity.mjs          (set PYTHON to the interpreter with cryptography)
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  createPrecheckGate,
  verifyDeliveryEvidence,
  verifyReceiptFirstV2,
  verifyReceiptFirstV2PreSettlement,
} from "../../dist/index.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const fixtures = `${root}test-fixtures`;

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

const values = [
  undefined,
  null,
  true,
  false,
  0,
  1,
  -1,
  1.5,
  2 ** 53,
  2 ** 53 - 1,
  "",
  "x",
  "0x",
  "1e400",
  "1798300060",
  [],
  [1798300060],
  {},
  { outcome: "pass" },
];

function clean(value) {
  if (value === undefined) return null;
  if (typeof value === "number" && !Number.isFinite(value)) return null;
  return value;
}

function mutate(target, keys, rng, pick, min = 1, max = 3) {
  const copy = structuredClone(target);
  const count = min + Math.floor(rng() * (max - min + 1));
  for (let index = 0; index < count; index += 1) {
    const key = pick(keys);
    if (rng() < 0.3) delete copy[key];
    else copy[key] = clean(pick(values));
  }
  return copy;
}

const pickFrom = (rng) => (items) => items[Math.floor(rng() * items.length) % items.length];

const rng = makeRng(0x1234abcd);
const pick = pickFrom(rng);

const receiptVectors = JSON.parse(
  readFileSync(`${fixtures}/receipt-first/vectors.json`, "utf8")
).cases;
const boundReceipt = receiptVectors.find((entry) => entry.expect === "BOUND");
if (!boundReceipt) throw new Error("bound receipt vector not found");
const receiptKeys = [
  "receipt",
  "accepted",
  "authorization",
  "requestedUrl",
  "jwks",
  "policyObject",
  "publicSuffixes",
  "settledAt",
  "acceptedKeys",
];
const receiptFieldKeys = [
  "version",
  "mode",
  "issuer",
  "payer",
  "resource",
  "termsHash",
  "verdict",
  "standing",
  "intentBinding",
  "payToProof",
  "checkedAt",
  "expiry",
  "keyId",
  "alg",
  "signature",
  "nonce",
];

const receiptBatch = [];
for (let index = 0; index < 400; index += 1) {
  const kind = Math.floor(rng() * 5);
  let item = structuredClone(boundReceipt);
  if (kind === 0) item = mutate(item, receiptKeys, rng, pick);
  else if (kind === 1) item.receipt = mutate(item.receipt, receiptFieldKeys, rng, pick);
  else if (kind === 2) item.authorization = mutate(item.authorization, ["from", "to", "value", "validBefore", "nonce"], rng, pick);
  else if (kind === 3) item.accepted = mutate(item.accepted, ["payTo", "amount", "asset", "network"], rng, pick);
  else item.receipt = mutate(item.receipt, receiptFieldKeys, rng, pick, 2, 4);
  receiptBatch.push(item);
}

const receiptPreBatch = receiptBatch.slice(0, 200).map((item) => {
  const copy = structuredClone(item);
  delete copy.settledAt;
  copy.now = 1798300060 + Math.floor(rng() * 3) - 1;
  return copy;
});

const gateFixture = JSON.parse(
  readFileSync(`${fixtures}/precheck-gate/vectors.json`, "utf8")
);
const baseGateCase = gateFixture.cases[0];
const gateBatch = [];
for (let index = 0; index < 300; index += 1) {
  const context = structuredClone(baseGateCase.context);
  const kind = Math.floor(rng() * 4);
  if (kind === 0) {
    context.paymentPayload.extensions.precheck = pick([null, {}, { info: {} }, { receipt: null }, { info: { receipt: mutate(context.paymentPayload.extensions.precheck.info.receipt, receiptFieldKeys, rng, pick) } }]);
  } else if (kind === 1) {
    context.paymentPayload.payload.authorization = mutate(context.paymentPayload.payload.authorization, ["from", "to", "value", "validBefore", "nonce"], rng, pick);
  } else if (kind === 2) {
    context.paymentPayload.accepted = mutate(context.paymentPayload.accepted, ["payTo", "amount", "asset", "network", "extra"], rng, pick);
  } else {
    const key = pick(["paymentPayload", "requirements", "phase", "requestedUrl", "url"]);
    if (rng() < 0.3) delete context[key];
    else context[key] = clean(pick(values));
  }
  gateBatch.push({
    context,
    jwks: gateFixture.jwks,
    policyObject: gateFixture.policyObject,
    publicSuffixes: gateFixture.publicSuffixes,
    now: baseGateCase.gate.now,
    requestedUrl: baseGateCase.gate.requestedUrl,
  });
}

const deliveryFixture = JSON.parse(
  readFileSync(`${fixtures}/delivery-evidence/vectors.json`, "utf8")
);
const deliveryBatch = [];
const evidenceKeys = [
  "schema",
  "issuer",
  "receiptDigest",
  "termsHash",
  "outcome",
  "deliveredAt",
  "checkedAt",
  "expiry",
  "keyId",
  "alg",
  "signature",
  "evidenceDigest",
  "extra",
];
for (let index = 0; index < 200; index += 1) {
  const item = {
    evidence: mutate(
      structuredClone(deliveryFixture.evidence),
      evidenceKeys,
      rng,
      pick,
      1,
      2
    ),
    receipt: structuredClone(deliveryFixture.receipt),
    accepted: structuredClone(deliveryFixture.accepted),
    jwks: structuredClone(deliveryFixture.jwks),
  };
  const kind = Math.floor(rng() * 4);
  if (kind === 1) item.receipt = mutate(item.receipt, ["resource", "payer", "issuer", "termsHash"], rng, pick);
  if (kind === 2) item.accepted = mutate(item.accepted, ["amount", "payTo", "asset"], rng, pick);
  if (kind === 3) item.jwks = clean(pick([null, {}, { keys: [] }, item.jwks]));
  deliveryBatch.push(item);
}

const batch = {
  receipt: receiptBatch,
  receipt_pre: receiptPreBatch,
  gate: gateBatch,
  delivery: deliveryBatch,
};

const ts = {
  receipt: receiptBatch.map((item) => verifyReceiptFirstV2(item).result),
  receipt_pre: receiptPreBatch.map((item) => verifyReceiptFirstV2PreSettlement(item).result),
  gate: await Promise.all(
    gateBatch.map(
      async (item) =>
        (
          await createPrecheckGate({
            mode: "enforce",
            jwks: item.jwks,
            policyObject: item.policyObject,
            publicSuffixes: item.publicSuffixes,
            now: () => item.now,
            requestedUrl: item.requestedUrl,
          }).check(item.context)
        ).code
    )
  ),
  delivery: deliveryBatch.map((item) => verifyDeliveryEvidence(item).result),
};

const python = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const result = spawnSync(python, [`${root}scripts/parity/parity_py.py`], {
  input: JSON.stringify(batch),
  encoding: "utf8",
  env: { ...process.env, PYTHONPATH: `${root}python` },
});
if (result.error) throw result.error;
if (result.status !== 0) {
  console.error(result.stderr || result.stdout);
  process.exit(result.status ?? 1);
}
const py = JSON.parse(result.stdout);

let differences = 0;
for (const suite of ["receipt", "receipt_pre", "gate", "delivery"]) {
  if (ts[suite].length !== py[suite].length) {
    console.error(`${suite}: length mismatch TS=${ts[suite].length} PY=${py[suite].length}`);
    differences += 1;
    continue;
  }
  for (let index = 0; index < ts[suite].length; index += 1) {
    if (ts[suite][index] !== py[suite][index]) {
      differences += 1;
      if (differences <= 10) {
        console.error(`${suite}[${index}]: TS=${ts[suite][index]} PY=${py[suite][index]}`);
        console.error(JSON.stringify(batch[suite === "receipt_pre" ? "receipt_pre" : suite][index]));
      }
    }
  }
  console.log(`${suite}: ${ts[suite].length} mutations, ${differences === 0 ? "match" : "checked"}`);
}
if (differences > 0) {
  console.error(`${differences} difference(s) between TypeScript and Python`);
  process.exit(1);
}
console.log(
  `parity PASS: ${ts.receipt.length + ts.receipt_pre.length + ts.gate.length + ts.delivery.length} seeded mutations, zero differences`
);
