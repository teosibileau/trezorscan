"""Find Bitcoin UTXOs on a Trezor whose public key is already exposed.

A UTXO is flagged when it holds a balance and either sits on a Taproot output
(the tweaked public key is in the output script) or on an address that has
already spent once (the spend revealed the public key on chain).

Two steps: `scan` reads the account xpubs from the device into a file, with no
network; `check` derives the addresses from that file and looks them up on an
Esplora server, with no device. Only individual addresses reach the server.
"""

import json
import os
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import click
import requests
from embit import bip32, script
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# purpose -> (label, trezorlib script type name, output script builder)
TYPES = {
    44: ("legacy", "SPENDADDRESS", lambda k: script.p2pkh(k)),
    49: ("nested-segwit", "SPENDP2SHWITNESS", lambda k: script.p2sh(script.p2wpkh(k))),
    84: ("native-segwit", "SPENDWITNESS", lambda k: script.p2wpkh(k)),
    86: ("taproot", "SPENDTAPROOT", lambda k: script.p2tr(k)),
}

# (tx_count, confirmed balance in sats, spent output count, funded output count)
Stats = tuple[int, int, int, int]
Lookup = Callable[[str], Stats]


def private_open(path: Path, mode: str):
    """Open a file that only the owner can read, creating it with mode 600."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode == "a" else os.O_TRUNC)
    return os.fdopen(os.open(path, flags, 0o600), mode)


def derive_address(xpub: str, purpose: int, change: int, index: int) -> str:
    key = bip32.HDKey.from_string(xpub).derive([change, index]).key
    return TYPES[purpose][2](key).address()


def pubkey_public(purpose: int, spent: int) -> str | None:
    """Why this address's public key is already public, or None if only its hash is."""
    if purpose == 86:
        return "taproot output key"
    if spent > 0:
        return "pubkey revealed by an earlier spend"
    return None


def exposure(purpose: int, balance: int, spent: int) -> str | None:
    """Why this address's balance is exposed, or None if it is not."""
    return pubkey_public(purpose, spent) if balance > 0 else None


def classify(purpose: int, txs: int, balance: int, spent: int) -> tuple[str, str]:
    """Return (verdict, reason) for one address."""
    if not txs:
        return "unused", "no history"
    why = pubkey_public(purpose, spent)
    if balance > 0:
        return ("EXPOSED", why) if why else ("safe", "balance behind a hash, pubkey never revealed")
    if why:
        return "revealed", f"{why}, empty: never receive here again"
    return "empty", "used, empty, pubkey never revealed"


@dataclass
class AddressResult:
    path: str
    address: str
    txs: int
    balance: int
    spent: int
    verdict: str
    reason: str
    purpose: int = 84
    utxos: int = 0


def check_account(
    xpub: str,
    purpose: int,
    path: str,
    lookup: Lookup,
    gap: int,
    on_result: Callable[[AddressResult], None] = lambda r: None,
) -> list[AddressResult]:
    """Walk both chains of one account until `gap` unused addresses in a row."""
    results = []
    for change in (0, 1):
        index, misses = 0, 0
        while misses < gap:
            addr = derive_address(xpub, purpose, change, index)
            txs, balance, spent, funded = lookup(addr)
            verdict, reason = classify(purpose, txs, balance, spent)
            result = AddressResult(
                f"{path}/{change}/{index}", addr, txs, balance, spent, verdict, reason, purpose, funded - spent
            )
            results.append(result)
            on_result(result)
            misses = misses + 1 if verdict == "unused" else 0
            index += 1
    return results


def http_client() -> requests.Session:
    """A session that backs off and retries when the server rate-limits or hiccups."""
    retry = Retry(
        total=10,
        backoff_factor=2,
        backoff_max=120,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET",),
        respect_retry_after_header=True,
    )
    http = requests.Session()
    http.mount("http://", HTTPAdapter(max_retries=retry))
    http.mount("https://", HTTPAdapter(max_retries=retry))
    return http


def esplora_lookup(esplora: str, delay: float) -> Lookup:
    http = http_client()

    def lookup(addr: str) -> Stats:
        """Return (tx_count, confirmed balance in sats, spent output count, funded output count)."""
        r = http.get(f"{esplora}/address/{addr}", timeout=30)
        r.raise_for_status()
        s = r.json()["chain_stats"]
        time.sleep(delay)
        return (
            s["tx_count"],
            s["funded_txo_sum"] - s["spent_txo_sum"],
            s["spent_txo_count"],
            s["funded_txo_count"],
        )

    return lookup


def load_cache(path: Path) -> dict[str, Stats]:
    """Read the append-only cache, skipping a line cut short by an interrupted run.

    Rows from before the funded count was recorded are kept when the address is
    empty: with no address reuse it holds no UTXO and never will again. Rows of
    funded addresses without it are dropped, so they are looked up once more.
    """
    cache: dict[str, Stats] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                row = json.loads(line)
                funded = row.get("funded")
                if funded is None:
                    if row["balance"] > 0:
                        continue
                    funded = row["spent"]
                cache[row["address"]] = (row["txs"], row["balance"], row["spent"], funded)
            except (ValueError, KeyError, TypeError):
                continue
    return cache


def cached_lookup(inner: Lookup, path: Path) -> tuple[Lookup, int]:
    """Wrap a lookup so every answer is appended to the cache and reused on the next run."""
    cache = load_cache(path)

    def lookup(addr: str) -> Stats:
        if addr not in cache:
            txs, balance, spent, funded = cache[addr] = inner(addr)
            row = {"address": addr, "txs": txs, "balance": balance, "spent": spent, "funded": funded}
            with private_open(path, "a") as f:
                f.write(json.dumps(row) + "\n")
        return cache[addr]

    return lookup, len(cache)


@click.group(help=__doc__)
def main() -> None:
    pass


@main.command()
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path), default="xpubs.json", show_default=True)
@click.option(
    "--accounts",
    type=click.IntRange(min=1),
    default=3,
    show_default=True,
    help="Accounts to export per address type (m/<purpose>'/0'/0' upward).",
)
def scan(output: Path, accounts: int) -> None:
    """Read the account xpubs from the Trezor into a file. No network."""
    from trezorlib import btc, messages
    from trezorlib.client import get_default_client, get_default_session
    from trezorlib.tools import parse_path

    def pin_matrix(_request) -> str:
        click.echo("PIN matrix: type the positions shown on the device (7 8 9 / 4 5 6 / 1 2 3).", err=True)
        return click.prompt("PIN", hide_input=True, err=True)

    client = get_default_client("trezorscan", pin_callback=pin_matrix)
    session = get_default_session(
        client, passphrase_callback=lambda: click.prompt("Passphrase", hide_input=True, err=True)
    )

    exported = []
    for purpose, (label, script_type, _) in TYPES.items():
        for account in range(accounts):
            path = f"m/{purpose}h/0h/{account}h"
            xpub = btc.get_public_node(
                session,
                parse_path(path),
                coin_name="Bitcoin",
                script_type=getattr(messages.InputScriptType, script_type),
                ignore_xpub_magic=True,
            ).xpub
            exported.append({"path": path, "purpose": purpose, "account": account, "type": label, "xpub": xpub})
            click.echo(f"read  {path} ({label})", err=True)

    with private_open(output, "w") as f:
        json.dump({"accounts": exported}, f, indent=2)
    click.secho(f"wrote {len(exported)} xpubs to {output}. Keep it private: it reveals every address.", fg="yellow", err=True)


@main.command()
@click.option(
    "-i",
    "--input",
    "input_",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default="xpubs.json",
    show_default=True,
)
@click.option(
    "--esplora",
    envvar="ESPLORA_URL",
    default="https://mempool.space/api",
    show_default=True,
    help="Esplora API base URL. Use your own instance: the default leaks your addresses.",
)
@click.option("--gap", type=click.IntRange(min=1), default=20, show_default=True, help="Address gap limit.")
@click.option(
    "--delay",
    type=click.FloatRange(min=0),
    default=None,
    help="Seconds to wait between address lookups. Defaults to 1 on public mempool.space, 0 elsewhere.",
)
@click.option(
    "--cache",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Lookup cache that makes the check resumable.  [default: <input>.cache.jsonl]",
)
@click.option("--fresh", is_flag=True, help="Discard the cache and look every address up again.")
@click.option("-q", "--quiet", is_flag=True, help="Print only exposed addresses and the summary.")
@click.option(
    "--report",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Where to write the results for `plan`.  [default: <input>.report.json]",
)
def check(
    input_: Path,
    esplora: str,
    gap: int,
    delay: float | None,
    cache: Path | None,
    fresh: bool,
    quiet: bool,
    report: Path | None,
) -> None:
    """Look up the addresses of the exported xpubs on Esplora. No device. Resumable."""
    public = "mempool.space" in esplora
    if public:
        click.secho("warning: using public mempool.space, your addresses will be sent to it", fg="yellow", err=True)
    if delay is None:
        delay = 1.0 if public else 0.0

    cache = cache or input_.with_suffix(".cache.jsonl")
    if fresh:
        cache.unlink(missing_ok=True)
    lookup, cached = cached_lookup(esplora_lookup(esplora.rstrip("/"), delay), cache)
    if cached:
        click.echo(f"resuming: {cached} address(es) already looked up in {cache}", err=True)

    def show(r: AddressResult) -> None:
        if quiet and r.verdict != "EXPOSED":
            return
        style = STYLES[r.verdict]
        line = f"  {r.verdict:<8}  {r.path:<20}  {r.address:<62}  {r.balance:>12} sats  {r.txs:>4} tx  {r.reason}"
        click.secho(line, **style)

    entries = json.loads(input_.read_text())["accounts"]
    summary = []
    all_results: list[AddressResult] = []
    unused_accounts: list[str] = []
    for purpose, (label, _, _) in TYPES.items():
        accounts = sorted((e for e in entries if e["purpose"] == purpose), key=lambda e: e["account"])
        for n, entry in enumerate(accounts):
            if not quiet:
                click.secho(f"\n{entry['path']}  {label}", bold=True)
            results = check_account(entry["xpub"], purpose, entry["path"], lookup, gap, show)
            all_results.extend(r for r in results if r.verdict != "unused")
            if all(r.verdict == "unused" for r in results):
                unused_accounts.append(entry["path"])
            counts = {v: sum(r.verdict == v for r in results) for v in STYLES}
            summary.append(
                (
                    entry["path"],
                    label,
                    len(results),
                    len(results) - counts["unused"],
                    sum(r.balance for r in results),
                    counts["EXPOSED"],
                    sum(r.balance for r in results if r.verdict == "EXPOSED"),
                    counts["revealed"],
                )
            )
            if not len(results) - counts["unused"]:
                break
            if n == len(accounts) - 1:
                click.secho(
                    f"warning: every exported {label} account is used; re-run scan with a higher --accounts",
                    fg="yellow",
                    err=True,
                )

    click.secho("\nSummary", bold=True)
    click.echo(f"  {'account':<14} {'type':<14} {'checked':>7} {'used':>5} {'balance':>14} {'exposed':>7} {'exposed sats':>14} {'revealed':>8}")
    for path, label, checked, used, balance, exposed, exposed_sats, revealed in summary:
        click.secho(
            f"  {path:<14} {label:<14} {checked:>7} {used:>5} {balance:>14} {exposed:>7} {exposed_sats:>14} {revealed:>8}",
            fg="red" if exposed else None,
        )
    total = sum(s[2] for s in summary)
    at_risk = sum(s[6] for s in summary)
    found = sum(s[5] for s in summary)
    held = sum(s[4] for s in summary)
    click.secho(
        f"\n{found} exposed address(es) holding {at_risk} of {held} sats ({at_risk / 1e8:.8f} BTC), {total} addresses checked",
        fg="red" if found else "green",
        bold=True,
    )

    report = report or input_.with_suffix(".report.json")
    with private_open(report, "w") as f:
        json.dump(
            {
                "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "esplora": esplora,
                "unused_accounts": unused_accounts,
                "addresses": [asdict(r) for r in all_results],
            },
            f,
            indent=2,
        )
    click.echo(f"report written to {report}; run `trezorscan plan` next", err=True)
    sys.exit(1 if found else 0)


STYLES: dict[str, dict] = {
    "EXPOSED": {"fg": "red", "bold": True},
    "revealed": {"fg": "yellow"},
    "safe": {"fg": "green"},
    "empty": {},
    "unused": {"dim": True},
}


# Virtual size of one input spending each output type, and of the P2WPKH output that receives the sweep.
INPUT_VBYTES = {44: 148.0, 49: 91.0, 84: 68.0, 86: 57.5}
OUTPUT_VBYTES = 31.0
TX_OVERHEAD_VBYTES = 10.5
CHEAP_SHARE = 0.02  # a fee up to 2% of the value moved counts as cheap


@dataclass
class Step:
    result: AddressResult
    action: str
    why: str


def plan_address(r: AddressResult, feerate: float) -> Step:
    """Decide what to do with one address at the given fee rate (sat/vB)."""
    if r.verdict == "revealed":
        return Step(r, "retire", "pubkey is public and the address is empty: remove it anywhere someone could pay to it")
    if r.verdict == "safe":
        return Step(r, "keep", "only the hash is on chain; it gets exposed the day you spend it, so spend it all at once")
    if r.verdict == "empty":
        return Step(r, "none", "used and emptied without exposing anything")
    utxos = max(r.utxos, 1)
    vbytes = utxos * INPUT_VBYTES[r.purpose]
    cost = vbytes * feerate
    share = cost / r.balance
    cheap_at = r.balance * CHEAP_SHARE / vbytes
    if share <= CHEAP_SHARE:
        return Step(r, "move now", f"its input costs ~{cost:.0f} sats ({share:.1%}) at {feerate:g} sat/vB")
    if share < 1:
        return Step(
            r,
            "move when fees drop",
            f"its input costs ~{cost:.0f} sats ({share:.0%}) at {feerate:g} sat/vB; under {cheap_at:.1f} sat/vB it is below 2%",
        )
    return Step(
        r,
        "not worth moving",
        f"its input costs ~{cost:.0f} sats, more than the {r.balance} it holds; the risk is capped at that amount",
    )


def account_of(path: str) -> str:
    return "/".join(path.split("/")[:4])


def sweep_transactions(steps: list[Step], feerate: float) -> list[dict]:
    """Group the addresses to move now into one sweep per source account."""
    groups: dict[str, list[Step]] = {}
    for s in steps:
        if s.action == "move now":
            groups.setdefault(account_of(s.result.path), []).append(s)
    txs = []
    for account, members in groups.items():
        vbytes = TX_OVERHEAD_VBYTES + OUTPUT_VBYTES + sum(
            max(m.result.utxos, 1) * INPUT_VBYTES[m.result.purpose] for m in members
        )
        value = sum(m.result.balance for m in members)
        fee = round(vbytes * feerate)
        txs.append({"account": account, "steps": members, "vbytes": vbytes, "value": value, "fee": fee})
    return txs


def destination(report: dict) -> str:
    fresh = [p for p in report.get("unused_accounts", []) if p.startswith("m/84h/")]
    if fresh:
        return f"a fresh receive address of the unused Native SegWit account {fresh[0]}"
    used = {int(a["path"].split("/")[3].rstrip("h")) for a in report["addresses"] if a["path"].startswith("m/84h/")}
    return f"a fresh receive address of a new Native SegWit account (m/84h/0h/{max(used, default=-1) + 1}h)"


ACTION_STYLES: dict[str, dict] = {
    "move now": {"fg": "red", "bold": True},
    "move when fees drop": {"fg": "red"},
    "not worth moving": {"fg": "yellow"},
    "retire": {"fg": "yellow"},
    "keep": {"fg": "green"},
    "none": {"dim": True},
}


@main.command()
@click.option(
    "-r",
    "--report",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default="xpubs.report.json",
    show_default=True,
    help="Report written by `check`.",
)
@click.option(
    "--feerate",
    type=click.FloatRange(min=0, min_open=True),
    default=5.0,
    show_default=True,
    help="Fee rate in sat/vB to price the moves at. Look up the current one before trusting the plan.",
)
@click.option(
    "--retire",
    is_flag=True,
    help="Also list the empty addresses whose pubkey is public, to retire them.",
)
def plan(report: Path, feerate: float, retire: bool) -> None:
    """Suggest what to do with each exposed address in a `check` report. Offline."""
    data = json.loads(report.read_text())
    results = [AddressResult(**a) for a in data["addresses"]]
    steps = [plan_address(r, feerate) for r in results]

    checked = datetime.fromisoformat(data["checked_at"])
    age = datetime.now(timezone.utc) - checked
    click.secho(f"Plan at {feerate:g} sat/vB, from a check run at {data['checked_at']}", bold=True)
    if age.days >= 1:
        click.secho(f"warning: the check is {age.days} day(s) old; run `check --fresh` if coins moved since", fg="yellow")

    shown = {"EXPOSED", "revealed"} if retire else {"EXPOSED"}
    click.secho("\nPer address", bold=True)
    listed = [s for s in steps if s.result.verdict in shown]
    if not listed:
        click.echo("  no exposed addresses")
    for s in listed:
        r = s.result
        click.secho(
            f"  {s.action:<19}  {r.path:<20}  {r.address:<62}  {r.balance:>12} sats  {s.why}",
            **ACTION_STYLES[s.action],
        )

    txs = sweep_transactions(steps, feerate)
    dest = destination(data)
    click.secho("\nTransactions", bold=True)
    if not txs:
        click.echo("  nothing to move now")
    for n, tx in enumerate(txs, 1):
        click.secho(f"  {n}. sweep {tx['account']}", bold=True)
        for s in tx["steps"]:
            click.echo(f"       from {s.result.path}  {s.result.address}  {s.result.balance} sats")
        click.echo(f"       to   {dest}, a different address per transaction")
        click.echo(
            f"       ~{tx['vbytes']:.0f} vB, fee ~{tx['fee']} sats ({tx['fee'] / tx['value']:.2%}), "
            f"arrives ~{tx['value'] - tx['fee']} sats"
        )

    later = [s for s in steps if s.action == "move when fees drop"]
    if later:
        click.secho("\nLater", bold=True)
        click.echo(f"  {len(later)} address(es) to sweep the same way once fees drop (see each threshold above).")

    click.secho("\nHow", bold=True)
    for line in (
        "Use coin control (Trezor Suite: Send > Coin control; Sparrow: UTXOs tab) and select only the listed inputs.",
        "Send max, so there is no change output going back to the old account.",
        "One transaction per source account keeps the accounts from being linked on chain.",
        "Never use Taproot (bc1p) as the destination: it would be exposed again on arrival.",
        "Afterwards: `scan` again (to include the destination account), then `check --fresh` and `plan`.",
    ):
        click.echo(f"  - {line}")
