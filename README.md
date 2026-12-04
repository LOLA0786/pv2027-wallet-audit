# PV2027 Wallet Audit (v0.1)

A local, read-only Bitcoin wallet audit CLI that classifies unspent outputs (UTXOs) by on-chain public-key exposure using a UTXO snapshot and historical spend evidence.

## Scope and non-goals

- **Read-only:** Never accepts seed phrases, private keys, or extended private keys.
- **Offline and deterministic:** No network calls, no LLM runtime, no transaction signing, and no broadcasting.
- **Exposure, not compromise:** A visible public key means the key is exposed on-chain; it is not evidence that a private key has been recovered.

## Exposure labels

| Label | Meaning |
|---|---|
| `visible_in_output` | The output script itself exposes a public key (for example, a Taproot output key). |
| `revealed_in_prior_spend` | A matching public key was verified via `HASH160` from an earlier spend transaction (`evidence_txid` recorded). |
| `not_observed_in_scanned_history` | No matching key disclosure was found in a complete, in-scope spend history. This is not a guarantee of safety outside the scanned scope. |
| `unknown` | Spend history is missing/incomplete, or the script type is unsupported in v0.1. |

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip pytest
pip install -e .
python -m pytest -q
```

## Run the demo

```bash
pv2027-audit \
  --snapshot tests/fixtures/utxo_snapshot.json \
  --history tests/fixtures/spend_history.json \
  --out-csv output/exposure_report.csv \
  --out-summary output/exposure_summary.json
```

## What v0.1 does not cover yet

- Live Bitcoin Core `scantxoutset` or wallet RPC ingestion (synthetic JSON fixtures only).
- `p2pk`, `p2pkh`, `p2sh`, `p2wsh`, and bare multisig classification.
- Full-chain spend-history indexing.
