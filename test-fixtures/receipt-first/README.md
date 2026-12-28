# x402 receipt-first conformance fixtures

Suite commit: `71082efc59223b80c6652c10093f2ba1468fb88d`

- 76/76 Mode 1 vectors: 64 `vectors.json` cases + 12 `buyer_list.json` cases.

Fixture files copied byte-identical from:

- Repository: `babyblueviper1/invinoveritas`
- Commit: `71082efc59223b80c6652c10093f2ba1468fb88d`
- Path: `examples/payment-receipt/receipt-first`

Files:

- `vectors.json` — 64 cases, SHA-256 `d5b72b222f387ea03f270f66f3941e4fa66c97e6bf97a5508ea54714dc713f63`. The first 57 cases are unchanged from the frozen `f020dda` set; 7 cases cover a payment authorization with a missing, null, or empty field.
- `buyer_list.json` — 12 buyer `acceptedKeys` allowlist cases, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792`.

The files are byte-identical to the raw reference files at that commit. They are used only by tests.
