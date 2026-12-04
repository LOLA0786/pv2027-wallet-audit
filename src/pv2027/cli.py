import argparse
import json
from pathlib import Path

from pv2027.classify import audit_snapshot
from pv2027.report import write_reports


def main() -> None:
    parser = argparse.ArgumentParser(description="PV2027 read-only Bitcoin exposure audit")
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--history", type=Path, default=None)
    parser.add_argument("--out-csv", required=True, type=Path)
    parser.add_argument("--out-summary", required=True, type=Path)
    parser.add_argument("--out-md", type=Path, default=None)
    args = parser.parse_args()

    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    history = (
        json.loads(args.history.read_text(encoding="utf-8"))
        if args.history is not None
        else None
    )

    result = audit_snapshot(snapshot, history)
    write_reports(result, args.out_csv, args.out_summary, args.out_md)
    print(f"Audit complete: {result['summary']['utxo_count']} UTXOs, {result['summary']['total_sats']} sats")


if __name__ == "__main__":
    main()
