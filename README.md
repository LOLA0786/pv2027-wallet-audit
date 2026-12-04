# PV2027 Wallet Audit (v0.1)

A read-only Bitcoin wallet audit tool that checks unspent outputs and historical spends for public-key exposure. No private keys, signing, network calls, or fund movement.

## Run the demo

```bash
pv2027-audit \
  --snapshot tests/fixtures/utxo_snapshot.json \
  --history tests/fixtures/spend_history.json \
  --out-csv output/exposure_report.csv \
  --out-summary output/exposure_summary.json
```
