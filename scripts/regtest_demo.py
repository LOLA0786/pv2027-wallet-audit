import json
import shutil
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

RPC_PORT = "18449"
RPC_USER = "pv2027"
RPC_PASS = "pv2027pass"


def cli(datadir: str, *args: str, wallet: str | None = None) -> str:
    cmd = [
        "bitcoin-cli",
        "-regtest",
        f"-datadir={datadir}",
        f"-rpcport={RPC_PORT}",
        f"-rpcuser={RPC_USER}",
        f"-rpcpassword={RPC_PASS}",
    ]
    if wallet:
        cmd.append(f"-rpcwallet={wallet}")
    cmd.extend(args)
    out = subprocess.check_output(cmd, text=True)
    return out.strip()


def wait_for_rpc(datadir: str) -> None:
    for _ in range(30):
        try:
            cli(datadir, "getblockchaininfo")
            return
        except subprocess.CalledProcessError:
            time.sleep(0.5)
    raise RuntimeError("bitcoind regtest failed to start")


def btc_to_sats(amount: float | str) -> int:
    return int((Decimal(str(amount)) * Decimal("100000000")).to_integral_exact())


def spend_single_utxo(datadir: str, audited: str, addr: str, sink_addr: str, send_btc: float) -> str:
    unspent = json.loads(
        cli(datadir, "listunspent", "1", "9999999", json.dumps([addr]), wallet=audited)
    )
    utxo = unspent[0]
    raw_tx = cli(
        datadir,
        "createrawtransaction",
        json.dumps([{"txid": utxo["txid"], "vout": utxo["vout"]}]),
        json.dumps([{sink_addr: send_btc}]),
        wallet=audited,
    )
    signed = json.loads(cli(datadir, "signrawtransactionwithwallet", raw_tx, wallet=audited))
    return cli(datadir, "sendrawtransaction", signed["hex"], wallet=audited)


def main() -> None:
    datadir = tempfile.mkdtemp(prefix="pv2027_regtest_")
    out_dir = Path("output/regtest")
    out_dir.mkdir(parents=True, exist_ok=True)

    bitcoind_cmd = [
        "bitcoind",
        "-regtest",
        "-daemon",
        f"-datadir={datadir}",
        f"-rpcport={RPC_PORT}",
        f"-rpcuser={RPC_USER}",
        f"-rpcpassword={RPC_PASS}",
        "-fallbackfee=0.0002",
        "-txindex=1",
        "-listen=0",
    ]

    try:
        subprocess.run(bitcoind_cmd, check=True)
        wait_for_rpc(datadir)

        funder = "pv2027_funder"
        audited = "pv2027_audited"
        cli(datadir, "createwallet", funder)
        cli(datadir, "createwallet", audited)

        miner_addr = cli(datadir, "getnewaddress", "", "bech32", wallet=funder)
        cli(datadir, "generatetoaddress", "101", miner_addr, wallet=funder)

        taproot_addr = cli(datadir, "getnewaddress", "", "bech32m", wallet=audited)
        fresh_p2wpkh = cli(datadir, "getnewaddress", "", "bech32", wallet=audited)
        reused_p2wpkh = cli(datadir, "getnewaddress", "", "bech32", wallet=audited)
        reused_p2pkh = cli(datadir, "getnewaddress", "", "legacy", wallet=audited)
        sink_addr = cli(datadir, "getnewaddress", "", "bech32", wallet=funder)

        # Fund all four audited addresses
        cli(datadir, "sendtoaddress", taproot_addr, "1.5", wallet=funder)
        cli(datadir, "sendtoaddress", fresh_p2wpkh, "0.5", wallet=funder)
        cli(datadir, "sendtoaddress", reused_p2wpkh, "1.0", wallet=funder)
        cli(datadir, "sendtoaddress", reused_p2pkh, "0.4", wallet=funder)
        cli(datadir, "generatetoaddress", "1", miner_addr, wallet=funder)

        # Spend from both reused addresses to reveal their public keys
        p2wpkh_spend_txid = spend_single_utxo(datadir, audited, reused_p2wpkh, sink_addr, 0.9999)
        p2pkh_spend_txid = spend_single_utxo(datadir, audited, reused_p2pkh, sink_addr, 0.3999)
        cli(datadir, "generatetoaddress", "1", miner_addr, wallet=funder)

        # Re-fund both reused addresses
        cli(datadir, "sendtoaddress", reused_p2wpkh, "0.75", wallet=funder)
        cli(datadir, "sendtoaddress", reused_p2pkh, "0.25", wallet=funder)
        cli(datadir, "generatetoaddress", "1", miner_addr, wallet=funder)

        scan_objects = [
            f"addr({taproot_addr})",
            f"addr({fresh_p2wpkh})",
            f"addr({reused_p2wpkh})",
            f"addr({reused_p2pkh})",
        ]
        scan = json.loads(cli(datadir, "scantxoutset", "start", json.dumps(scan_objects)))
        block_height = int(cli(datadir, "getblockcount"))
        block_hash = cli(datadir, "getbestblockhash")

        utxos = []
        for item in scan["unspents"]:
            spk = item["scriptPubKey"]
            entry = {
                "txid": item["txid"],
                "vout": item["vout"],
                "amount_sats": btc_to_sats(item["amount"]),
            }
            if spk.startswith("5120") and len(spk) == 68:
                entry["script_type"] = "p2tr"
                entry["output_key"] = spk[4:]
            elif spk.startswith("0014") and len(spk) == 44:
                entry["script_type"] = "p2wpkh"
                entry["pubkey_hash"] = spk[4:]
            elif spk.startswith("76a914") and spk.endswith("88ac") and len(spk) == 50:
                entry["script_type"] = "p2pkh"
                entry["pubkey_hash"] = spk[6:-4]
            else:
                entry["script_type"] = "unknown_script"
            utxos.append(entry)

        snapshot = {
            "block_height": block_height,
            "block_hash": block_hash,
            "utxos": utxos,
        }

        p2wpkh_tx = json.loads(cli(datadir, "getrawtransaction", p2wpkh_spend_txid, "true"))
        p2wpkh_pubkey = p2wpkh_tx["vin"][0]["txinwitness"][1]

        p2pkh_tx = json.loads(cli(datadir, "getrawtransaction", p2pkh_spend_txid, "true"))
        p2pkh_pubkey = p2pkh_tx["vin"][0]["scriptSig"]["asm"].split()[-1]

        history = {
            "history_scope": f"regtest_tx_history_heights_0_to_{block_height}",
            "history_complete": True,
            "revealed_spends": [
                {"txid": p2wpkh_spend_txid, "pubkey": p2wpkh_pubkey},
                {"txid": p2pkh_spend_txid, "pubkey": p2pkh_pubkey},
            ],
        }

        snapshot_path = out_dir / "regtest_snapshot.json"
        history_path = out_dir / "regtest_history.json"
        csv_path = out_dir / "regtest_exposure_report.csv"
        summary_path = out_dir / "regtest_exposure_summary.json"

        snapshot_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        history_path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")

        subprocess.run(
            [
                sys.executable,
                "-m",
                "pv2027.cli",
                "--snapshot",
                str(snapshot_path),
                "--history",
                str(history_path),
                "--out-csv",
                str(csv_path),
                "--out-summary",
                str(summary_path),
            ],
            check=True,
        )

        print("\n=== REGTEST SUMMARY ===")
        print(summary_path.read_text(encoding="utf-8"))
        print("=== REGTEST CSV ===")
        print(csv_path.read_text(encoding="utf-8"))
    finally:
        try:
            cli(datadir, "stop")
            time.sleep(1)
        except Exception:
            pass
        shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    main()
