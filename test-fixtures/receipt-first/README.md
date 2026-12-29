# x402 receipt-first conformance fixtures

Suite commit: `2935add86600de31d8b7d6bf069557557cdff085`

- 93/93 Mode 1 vectors: 81 `vectors.json` cases + 12 `buyer_list.json` cases.

Fixture files copied byte-identical from:

- Repository: `babyblueviper1/invinoveritas`
- Commit: `2935add86600de31d8b7d6bf069557557cdff085`
- Path: `examples/payment-receipt/receipt-first`

Files:

- `vectors.json` — 81 cases, SHA-256 `aa951402cd3a0a462e3997e01aa180ad1e24c5ce031d8f8c4288733d1f3fd431`. The first 69 cases are unchanged from the previous set; the 12 new cases cover issuer origin serialization (ports, IPv4, IPv6), alternate seller host spellings, `alg` false, and `alg` missing together with expiry.
- `buyer_list.json` — 12 buyer `acceptedKeys` allowlist cases, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792` (unchanged).

The files are byte-identical to the raw reference files at that commit. The `.gitattributes` rule keeps line endings unchanged. They are used only by tests.
