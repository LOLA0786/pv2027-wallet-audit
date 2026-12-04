import hashlib
from typing import Any

STATUSES = (
    "visible_in_output",
    "revealed_in_prior_spend",
    "not_observed_in_scanned_history",
    "unknown",
)


def _hash160_bytes(raw: bytes) -> str:
    sha = hashlib.sha256(raw).digest()
    return hashlib.new("ripemd160", sha).hexdigest()


def hash160(pubkey_hex: str) -> str:
    try:
        raw = bytes.fromhex(pubkey_hex)
    except ValueError as exc:
        raise ValueError(f"Invalid public key hex: {pubkey_hex}") from exc
    if len(raw) not in (33, 65):
        raise ValueError(f"Unexpected public key byte length: {len(raw)}")
    return _hash160_bytes(raw)


def _validate_hex_bytes(value: str, expected_len: int, field_name: str, outpoint: str) -> str:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name} hex for {outpoint}") from exc
    if len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len}-byte {field_name} for {outpoint}, got {len(raw)}")
    return value.lower()


def _index_revealed_keys(history: dict[str, Any] | None) -> dict[str, str]:
    if not history:
        return {}
    revealed: dict[str, str] = {}
    for item in history.get("revealed_spends", []):
        pk_hash = hash160(item["pubkey"])
        revealed.setdefault(pk_hash, item["txid"])
    return revealed


def _index_revealed_scripts(history: dict[str, Any] | None) -> tuple[dict[str, str], dict[str, str]]:
    if not history:
        return {}, {}
    p2sh_map: dict[str, str] = {}
    p2wsh_map: dict[str, str] = {}
    for item in history.get("revealed_scripts", []):
        try:
            raw_script = bytes.fromhex(item["script_hex"])
        except ValueError as exc:
            raise ValueError(f"Invalid script_hex in revealed_scripts: {item['txid']}") from exc
        if not raw_script:
            raise ValueError(f"Empty script_hex in revealed_scripts: {item['txid']}")
        p2sh_map.setdefault(_hash160_bytes(raw_script), item["txid"])
        p2wsh_map.setdefault(hashlib.sha256(raw_script).hexdigest(), item["txid"])
    return p2sh_map, p2wsh_map


def audit_snapshot(
    snapshot: dict[str, Any],
    history: dict[str, Any] | None = None,
) -> dict[str, Any]:
    utxos = snapshot.get("utxos", [])
    seen: set[str] = set()
    revealed_map = _index_revealed_keys(history)
    p2sh_map, p2wsh_map = _index_revealed_scripts(history)
    history_complete = bool(history and history.get("history_complete") is True)
    history_scope = (
        history.get("history_scope", "unspecified") if history else "none_provided"
    )

    rows: list[dict[str, Any]] = []
    totals = {status: 0 for status in STATUSES}
    snapshot_total = 0

    for utxo in utxos:
        txid = utxo["txid"]
        vout = int(utxo["vout"])
        outpoint = f"{txid}:{vout}"
        if outpoint in seen:
            raise ValueError(f"Duplicate outpoint detected: {outpoint}")
        seen.add(outpoint)

        amount_sats = utxo["amount_sats"]
        if isinstance(amount_sats, bool) or not isinstance(amount_sats, int) or amount_sats < 0:
            raise ValueError(f"Invalid satoshi amount for {outpoint}")
        snapshot_total += amount_sats

        script_type = utxo.get("script_type", "")
        evidence_txid = ""
        if script_type == "p2tr":
            status = "visible_in_output"
            note = "Taproot output key is visible on-chain; hidden internal or script-path keys are not evaluated."
        elif script_type == "p2pk":
            status = "visible_in_output"
            note = "P2PK output script exposes the public key directly on-chain."
        elif script_type in ("p2wpkh", "p2pkh"):
            raw_hash = utxo.get("pubkey_hash", "")
            if not raw_hash:
                raise ValueError(f"Missing pubkey_hash for {outpoint}")
            pk_hash = _validate_hex_bytes(raw_hash, 20, "pubkey_hash", outpoint)
            if pk_hash in revealed_map:
                status = "revealed_in_prior_spend"
                evidence_txid = revealed_map[pk_hash]
                note = "Matching public key verified via HASH160 from prior spend."
            elif history_complete:
                status = "not_observed_in_scanned_history"
                note = "No matching key disclosure observed in scanned history."
            else:
                status = "unknown"
                note = "Spend history missing or incomplete."
        elif script_type == "p2sh":
            raw_hash = utxo.get("script_hash", "")
            if not raw_hash:
                raise ValueError(f"Missing script_hash for {outpoint}")
            s_hash = _validate_hex_bytes(raw_hash, 20, "script_hash", outpoint)
            if s_hash in p2sh_map:
                status = "revealed_in_prior_spend"
                evidence_txid = p2sh_map[s_hash]
                note = "Matching P2SH redeem script verified via HASH160 from prior spend."
            elif history_complete:
                status = "not_observed_in_scanned_history"
                note = "No matching P2SH redeem script disclosure observed in scanned history."
            else:
                status = "unknown"
                note = "Spend history missing or incomplete."
        elif script_type == "p2wsh":
            raw_hash = utxo.get("script_hash", "")
            if not raw_hash:
                raise ValueError(f"Missing script_hash for {outpoint}")
            s_hash = _validate_hex_bytes(raw_hash, 32, "script_hash", outpoint)
            if s_hash in p2wsh_map:
                status = "revealed_in_prior_spend"
                evidence_txid = p2wsh_map[s_hash]
                note = "Matching P2WSH witness script verified via SHA256 from prior spend."
            elif history_complete:
                status = "not_observed_in_scanned_history"
                note = "No matching P2WSH witness script disclosure observed in scanned history."
            else:
                status = "unknown"
                note = "Spend history missing or incomplete."
        else:
            status = "unknown"
            note = f"Unsupported script type: {script_type}"

        totals[status] += amount_sats
        rows.append(
            {
                "txid": txid,
                "vout": vout,
                "script_type": script_type,
                "amount_sats": amount_sats,
                "exposure_status": status,
                "evidence_txid": evidence_txid,
                "note": note,
            }
        )

    if sum(totals.values()) != snapshot_total:
        raise ValueError("Category totals failed to reconcile with snapshot total")

    summary = {
        "block_height": snapshot["block_height"],
        "block_hash": snapshot["block_hash"],
        "history_scope": history_scope,
        "history_complete": history_complete,
        "utxo_count": len(rows),
        "total_sats": snapshot_total,
        "by_status_sats": totals,
    }
    return {"summary": summary, "rows": rows}
