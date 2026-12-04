import csv
import json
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


def write_reports(result: dict[str, Any], out_csv: Path, out_summary: Path) -> None:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    out_summary.parent.mkdir(parents=True, exist_ok=True)

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(result["rows"])

    out_summary.write_text(
        json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8"
    )
