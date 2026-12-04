import csv
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

CSV_FIELDS = [
    "txid",
    "vout",
    "script_type",
    "amount_sats",
    "exposure_status",
    "evidence_txid",
    "note",
]


def _fmt_btc(sats: int) -> str:
    return f"{Decimal(sats) / Decimal('100000000'):.8f}"


def _fmt_pct(part: int, total: int) -> str:
    if total == 0:
        return "0.00%"
    return f"{(part / total) * 100:.2f}%"


def write_markdown_report(result: dict[str, Any], out_md: Path) -> None:
    out_md.parent.mkdir(parents=True, exist_ok=True)
    s = result["summary"]
    total = s["total_sats"]
    flagged = [
        r for r in result["rows"]
        if r["exposure_status"] in ("visible_in_output", "revealed_in_prior_spend")
    ]

    lines = [
        "# PV2027 Wallet Public-Key Exposure Report",
        "",
        "## Audit metadata",
        "",
        f"- **Block height:** {s['block_height']}",
        f"- **Block hash:** `{s['block_hash']}`",
        f"- **History scope:** `{s['history_scope']}`",
        f"- **History complete:** `{s['history_complete']}`",
        f"- **UTXOs audited:** {s['utxo_count']}",
        f"- **Total balance:** {_fmt_btc(total)} BTC ({total:,} sats)",
        "",
        "## Exposure breakdown",
        "",
        "| Status | Amount (BTC) | Amount (sats) | Share |",
        "|---|---:|---:|---:|",
    ]
    for status, sats in s["by_status_sats"].items():
        lines.append(f"| `{status}` | {_fmt_btc(sats)} | {sats:,} | {_fmt_pct(sats, total)} |")

    lines.extend(["", "## Flagged outputs", ""])
    if flagged:
        lines.extend([
            "| Outpoint | Script | Amount (BTC) | Status | Evidence TXID |",
            "|---|---|---:|---|---|",
        ])
        for r in flagged:
            ev = f"`{r['evidence_txid']}`" if r["evidence_txid"] else "—"
            lines.append(
                f"| `{r['txid']}:{r['vout']}` | `{r['script_type']}` | "
                f"{_fmt_btc(r['amount_sats'])} | `{r['exposure_status']}` | {ev} |"
            )
    else:
        lines.append("No outputs were flagged as exposed in the scanned scope.")

    lines.extend([
        "",
        "## Interpretation",
        "",
        "This report measures on-chain public-key exposure, not private-key compromise. "
        "Outputs labeled `not_observed_in_scanned_history` reflect only the supplied history scope.",
        "",
    ])
    out_md.write_text("\n".join(lines), encoding="utf-8")


def write_reports(
    result: dict[str, Any],
    out_csv: Path,
    out_summary: Path,
    out_md: Path | None = None,
) -> None:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    out_summary.parent.mkdir(parents=True, exist_ok=True)

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(result["rows"])

    out_summary.write_text(
        json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8"
    )

    if out_md is not None:
        write_markdown_report(result, out_md)
