"""Address derivation against the BIP 44/49/84/86 test vectors (mnemonic "abandon ... about")."""

import pytest
from embit import bip32, bip39

from trezorscan import derive_address, exposure

MNEMONIC = "abandon " * 11 + "about"

VECTORS = {
    44: "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    49: "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
    84: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    86: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
}


@pytest.mark.parametrize("purpose,expected", VECTORS.items())
def test_first_receive_address(purpose, expected):
    root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC))
    xpub = root.derive(f"m/{purpose}h/0h/0h").to_public().to_string()
    assert derive_address(xpub, purpose, 0, 0) == expected


def test_exposure_rules():
    assert exposure(86, 1000, 0) == "taproot output key"
    assert exposure(84, 1000, 1) == "pubkey revealed by an earlier spend"
    assert exposure(84, 1000, 0) is None
    assert exposure(86, 0, 0) is None


def test_check_account_flags_and_stops_at_gap():
    root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC))
    xpub = root.derive("m/84h/0h/0h").to_public().to_string()
    from trezorscan import check_account

    history = {VECTORS[84]: (2, 5000, 1, 2)}  # receive/0: has a balance and spent once
    calls = []

    def lookup(addr):
        calls.append(addr)
        return history.get(addr, (0, 0, 0, 0))

    results = check_account(xpub, 84, "m/84h/0h/0h", lookup, gap=3)
    exposed = [r for r in results if r.verdict == "EXPOSED"]
    assert len(exposed) == 1 and exposed[0].address == VECTORS[84]
    assert exposed[0].path == "m/84h/0h/0h/0/0"
    assert len(calls) == (1 + 3) + 3  # receive: hit + 3 misses; change: 3 misses


def test_cache_resumes_and_survives_a_truncated_line(tmp_path):
    from trezorscan import cached_lookup

    path = tmp_path / "x.cache.jsonl"
    calls = []

    def inner(addr):
        calls.append(addr)
        return (1, 10, 0, 1)

    lookup, n = cached_lookup(inner, path)
    assert n == 0
    lookup("a"), lookup("b"), lookup("a")
    assert calls == ["a", "b"]

    with path.open("a") as f:
        f.write('{"address": "c", "tx')  # interrupted write
    lookup, n = cached_lookup(inner, path)
    assert n == 2
    assert lookup("b") == (1, 10, 0, 1) and calls == ["a", "b"]
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_classify():
    from trezorscan import classify

    assert classify(84, 0, 0, 0)[0] == "unused"
    assert classify(84, 1, 500, 0)[0] == "safe"
    assert classify(84, 3, 500, 1)[0] == "EXPOSED"
    assert classify(86, 1, 500, 0)[0] == "EXPOSED"
    assert classify(84, 2, 0, 1)[0] == "revealed"
    assert classify(86, 2, 0, 1)[0] == "revealed"
    assert classify(84, 2, 0, 0)[0] == "empty"


def test_old_cache_rows_kept_only_for_empty_addresses(tmp_path):
    import json
    from trezorscan import load_cache

    path = tmp_path / "old.cache.jsonl"
    path.write_text(
        json.dumps({"address": "empty", "txs": 2, "balance": 0, "spent": 1}) + "\n"
        + json.dumps({"address": "funded", "txs": 1, "balance": 900, "spent": 0}) + "\n"
    )
    cache = load_cache(path)
    assert cache == {"empty": (2, 0, 1, 1)}  # the funded row is dropped and looked up again


def _r(verdict, balance=0, purpose=84, utxos=1, path="m/84h/0h/0h/0/0"):
    from trezorscan import AddressResult

    return AddressResult(path, "addr", 1, balance, 0, verdict, "", purpose, utxos)


def test_plan_address_actions():
    from trezorscan import plan_address

    assert plan_address(_r("EXPOSED", 1_000_000), 5).action == "move now"  # 340 sats of fee
    assert plan_address(_r("EXPOSED", 5_000), 5).action == "move when fees drop"  # 6.8%
    assert plan_address(_r("EXPOSED", 300), 5).action == "not worth moving"
    assert plan_address(_r("revealed"), 5).action == "retire"
    assert plan_address(_r("safe", 10_000), 5).action == "keep"
    assert plan_address(_r("empty"), 5).action == "none"


def test_sweeps_are_grouped_per_account():
    from trezorscan import plan_address, sweep_transactions

    steps = [
        plan_address(_r("EXPOSED", 1_000_000, 86, path="m/86h/0h/0h/0/0"), 5),
        plan_address(_r("EXPOSED", 2_000_000, 86, path="m/86h/0h/0h/0/3"), 5),
        plan_address(_r("EXPOSED", 1_000_000, 84, path="m/84h/0h/1h/0/0"), 5),
    ]
    txs = sweep_transactions(steps, 5)
    assert [t["account"] for t in txs] == ["m/86h/0h/0h", "m/84h/0h/1h"]
    assert txs[0]["value"] == 3_000_000 and txs[0]["vbytes"] == 10.5 + 31 + 2 * 57.5
