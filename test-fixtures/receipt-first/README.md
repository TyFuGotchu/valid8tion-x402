# x402 receipt-first conformance fixtures

Suite commit: `0e150b912b7bdfe7c47b142d7235dd9ddd62bed9`

- 81/81 Mode 1 vectors: 69 `vectors.json` cases + 12 `buyer_list.json` cases.

Fixture files copied byte-identical from:

- Repository: `babyblueviper1/invinoveritas`
- Commit: `0e150b912b7bdfe7c47b142d7235dd9ddd62bed9`
- Path: `examples/payment-receipt/receipt-first`

Files:

- `vectors.json` — 69 cases, SHA-256 `47d59a04af66994c1e67450006f8c880b895c9770ad5e83c84fd885483346a41`. The first 57 cases are unchanged from the frozen `f020dda` set; 7 cases cover a payment authorization with a missing, null, or empty field; 5 cases cover unsafe whole numbers, non-finite numbers, unpaired UTF-16 surrogates, and UTF-16 key ordering.
- `buyer_list.json` — 12 buyer `acceptedKeys` allowlist cases, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792`.

The files are byte-identical to the raw reference files at that commit. They are used only by tests.
