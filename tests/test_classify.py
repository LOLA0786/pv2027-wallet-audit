import csv
import json
import subprocess
import sys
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


def test_partial_history_keeps_positive_evidence_and_marks_unfound_unknown():
    snapshot, history = load_fixtures()
    history["history_complete"] = False
    result = audit_snapshot(snapshot, history)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}

    assert by_key["cccc000000000000000000000000000000000000000000000000000000000003:0"]["exposure_status"] == "revealed_in_prior_spend"
    assert by_key["bbbb000000000000000000000000000000000000000000000000000000000002:1"]["exposure_status"] == "unknown"


def test_duplicate_outpoint_raises():
    snapshot, history = load_fixtures()
    snapshot["utxos"].append(snapshot["utxos"][0])
    with pytest.raises(ValueError, match="Duplicate outpoint"):
        audit_snapshot(snapshot, history)


@pytest.mark.parametrize("bad_amount", [-1, 1.5, True, "100"])
def test_invalid_satoshi_amount_raises(bad_amount):
    snapshot, history = load_fixtures()
    snapshot["utxos"][0]["amount_sats"] = bad_amount
    with pytest.raises(ValueError, match="Invalid satoshi amount"):
        audit_snapshot(snapshot, history)


def test_malformed_hex_raises():
    snapshot, history = load_fixtures()
    snapshot["utxos"][1]["pubkey_hash"] = "zzzz"
    with pytest.raises(ValueError, match="Invalid pubkey_hash hex"):
        audit_snapshot(snapshot, history)


def test_uppercase_pubkey_hash_matches():
    snapshot, history = load_fixtures()
    snapshot["utxos"][2]["pubkey_hash"] = snapshot["utxos"][2]["pubkey_hash"].upper()
    result = audit_snapshot(snapshot, history)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}
    assert by_key["cccc000000000000000000000000000000000000000000000000000000000003:0"]["exposure_status"] == "revealed_in_prior_spend"


def test_empty_utxo_snapshot():
    snapshot, history = load_fixtures()
    snapshot["utxos"] = []
    result = audit_snapshot(snapshot, history)
    assert result["summary"]["utxo_count"] == 0
    assert result["summary"]["total_sats"] == 0
    assert result["rows"] == []


def test_cli_end_to_end(tmp_path):
    out_csv = tmp_path / "report.csv"
    out_summary = tmp_path / "summary.json"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pv2027.cli",
            "--snapshot",
            str(FIXTURES / "utxo_snapshot.json"),
            "--history",
            str(FIXTURES / "spend_history.json"),
            "--out-csv",
            str(out_csv),
            "--out-summary",
            str(out_summary),
        ],
        check=True,
    )
    summary = json.loads(out_summary.read_text(encoding="utf-8"))
    with out_csv.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert summary["total_sats"] == 300000000
    assert len(rows) == 4


def test_p2pk_is_visible_even_without_history():
    snapshot, _ = load_fixtures()
    snapshot["utxos"] = [
        {
            "txid": "1111000000000000000000000000000000000000000000000000000000000001",
            "vout": 0,
            "script_type": "p2pk",
            "amount_sats": 5000000000,
        }
    ]
    result = audit_snapshot(snapshot, history=None)
    assert result["rows"][0]["exposure_status"] == "visible_in_output"


def test_p2pkh_fresh_and_reused():
    snapshot, history = load_fixtures()
    snapshot["utxos"] = [
        {
            "txid": "2222000000000000000000000000000000000000000000000000000000000001",
            "vout": 0,
            "script_type": "p2pkh",
            "amount_sats": 10000000,
            "pubkey_hash": "06afd46bcdfd22ef94ac122aa11f241244a37ecc",
        },
        {
            "txid": "2222000000000000000000000000000000000000000000000000000000000002",
            "vout": 0,
            "script_type": "p2pkh",
            "amount_sats": 20000000,
            "pubkey_hash": "751e76e8199196d454941c45d1b3a323f1433bd6",
        },
    ]
    result = audit_snapshot(snapshot, history)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}
    assert by_key["2222000000000000000000000000000000000000000000000000000000000001:0"]["exposure_status"] == "not_observed_in_scanned_history"
    assert by_key["2222000000000000000000000000000000000000000000000000000000000002:0"]["exposure_status"] == "revealed_in_prior_spend"


def test_p2sh_and_p2wsh_multisig_fresh_and_reused():
    import hashlib

    # Synthetic 2-of-2 multisig redeem/witness script bytes
    script_hex = (
        "52"
        "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        "2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        "52ae"
    )
    raw = bytes.fromhex(script_hex)
    p2sh_hash = hashlib.new("ripemd160", hashlib.sha256(raw).digest()).hexdigest()
    p2wsh_hash = hashlib.sha256(raw).hexdigest()

    snapshot, history = load_fixtures()
    history["revealed_scripts"] = [
        {"txid": "ffff000000000000000000000000000000000000000000000000000000000088", "script_hex": script_hex}
    ]
    snapshot["utxos"] = [
        {
            "txid": "3333000000000000000000000000000000000000000000000000000000000001",
            "vout": 0,
            "script_type": "p2sh",
            "amount_sats": 10000000,
            "script_hash": p2sh_hash,
        },
        {
            "txid": "3333000000000000000000000000000000000000000000000000000000000002",
            "vout": 0,
            "script_type": "p2sh",
            "amount_sats": 15000000,
            "script_hash": "00" * 20,
        },
        {
            "txid": "3333000000000000000000000000000000000000000000000000000000000003",
            "vout": 0,
            "script_type": "p2wsh",
            "amount_sats": 20000000,
            "script_hash": p2wsh_hash,
        },
        {
            "txid": "3333000000000000000000000000000000000000000000000000000000000004",
            "vout": 0,
            "script_type": "p2wsh",
            "amount_sats": 25000000,
            "script_hash": "11" * 32,
        },
    ]

    result = audit_snapshot(snapshot, history)
    by_key = {f"{r['txid']}:{r['vout']}": r for r in result["rows"]}

    assert by_key["3333000000000000000000000000000000000000000000000000000000000001:0"]["exposure_status"] == "revealed_in_prior_spend"
    assert by_key["3333000000000000000000000000000000000000000000000000000000000002:0"]["exposure_status"] == "not_observed_in_scanned_history"
    assert by_key["3333000000000000000000000000000000000000000000000000000000000003:0"]["exposure_status"] == "revealed_in_prior_spend"
    assert by_key["3333000000000000000000000000000000000000000000000000000000000004:0"]["exposure_status"] == "not_observed_in_scanned_history"
