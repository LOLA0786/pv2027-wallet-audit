import json
from pathlib import Path
import pytest

from pv2027.classify import audit_snapshot

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixtures():
    snapshot = json.loads((FIXTURES / "utxo_snapshot.json").read_text())
    history = json.loads((FIXTURES / "spend_history.json").read_text())
    return snapshot, history


def test_four_exposure_cases_and_reconciliation():
    snapshot, history = load_fixtures()
    result = audit_snapshot(snapshot, history)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}

    taproot = by_key["aaaa000000000000000000000000000000000000000000000000000000000001:0"]
    assert taproot["exposure_status"] == "visible_in_output"
    assert "output key" in taproot["note"].lower()

    fresh = by_key["bbbb000000000000000000000000000000000000000000000000000000000002:1"]
    assert fresh["exposure_status"] == "not_observed_in_scanned_history"

    reused = by_key["cccc000000000000000000000000000000000000000000000000000000000003:0"]
    assert reused["exposure_status"] == "revealed_in_prior_spend"
    assert reused["evidence_txid"] == "eeee000000000000000000000000000000000000000000000000000000000099"

    unsupported = by_key["dddd000000000000000000000000000000000000000000000000000000000004:2"]
    assert unsupported["exposure_status"] == "unknown"

    summary = result["summary"]
    assert summary["total_sats"] == 300000000
    assert sum(summary["by_status_sats"].values()) == summary["total_sats"]


def test_missing_history_marks_p2wpkh_unknown_but_keeps_taproot_visible():
    snapshot, _ = load_fixtures()
    result = audit_snapshot(snapshot, history=None)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}

    assert by_key["aaaa000000000000000000000000000000000000000000000000000000000001:0"]["exposure_status"] == "visible_in_output"
    assert by_key["bbbb000000000000000000000000000000000000000000000000000000000002:1"]["exposure_status"] == "unknown"


def test_duplicate_outpoint_raises():
    snapshot, history = load_fixtures()
    snapshot["utxos"].append(snapshot["utxos"][0])
    with pytest.raises(ValueError, match="Duplicate outpoint"):
        audit_snapshot(snapshot, history)
