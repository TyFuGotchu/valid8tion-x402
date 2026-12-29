# x402 receipt-first conformance fixtures

Suite commit: `04362439795421d05427385d180f68133335126b`

- 99/99 Mode 1 suite cases: 87 `vectors.json` cases + 12 `buyer_list.json` cases.
- 6/6 proposed cases: 6 `proposed.json` cases for non-integral receipt timestamps (proposal only, not yet in the frozen text).

Fixture files copied byte-identical from:

- Repository: `babyblueviper1/invinoveritas`
- Commit: `04362439795421d05427385d180f68133335126b`
- Path: `examples/payment-receipt/receipt-first`

Files:

- `vectors.json` — 87 cases, SHA-256 `b42656c4be6fbd89873c3eacee9a32411614e33f1931a41f826961cb05606016`. The first 81 cases are unchanged from the previous set; the 6 new cases cover uppercase `termsHash`, terms without `payTo` or `amount`, a list `validBefore`, and settlement before the check.
- `buyer_list.json` — 12 buyer `acceptedKeys` allowlist cases, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792` (unchanged).
- `proposed.json` — 6 proposed cases for `checkedAt` or `expiry` given as a word, digits in quotes, a fraction, or `true`, SHA-256 `e67e6ae526a300b7c66cda7b9091eb89b229a5457fb01e475a46f5fef954f3c3`.

The files are byte-identical to the raw reference files at that commit. The `.gitattributes` rule keeps line endings unchanged. They are used only by tests.
