# trezorscan

Finds the bitcoin on a Trezor that a future quantum computer could steal, and suggests how to move it.

## Why

Shor's algorithm on a large enough quantum computer derives a private key from its **public key**. An address that has only ever shown its hash on chain is out of reach until it is spent. A UTXO is at risk when it holds coins **and** its public key is already public:

- **Taproot (`bc1p...`) outputs:** the tweaked public key is written in the output itself, from the moment the coins arrive.
- **Reused addresses:** the first spend from an address publishes its public key; any coins still on it, or sent to it later, are exposed.

Empty addresses with a public key are harmless, but must never receive again. Coins behind an unspent hash are safe for now.

## How it works

Three commands, so the device and the network are never needed at the same time:

| Command | Needs | Does |
| --- | --- | --- |
| `scan` | the Trezor, no network | Reads the account xpubs (BIP44, 49, 84, 86) into `xpubs.json`. |
| `check` | the network, no Trezor | Derives the addresses locally, looks each one up on an Esplora server, prints a verdict per address, and writes `xpubs.report.json`. Resumable. |
| `plan` | neither | Reads the report and proposes what to do with each exposed address, priced at a fee rate you give. |

## Install

Requires [uv](https://docs.astral.sh/uv/).

```bash
cd trezorscan
uv sync
```

## Usage

```bash
uv run trezorscan scan                                   # Trezor connected
ESPLORA_URL=http://<your-node>:<port>/api uv run trezorscan check
uv run trezorscan plan --feerate 4                       # current fee rate in sat/vB
```

Run `uv run trezorscan <command> --help` for every option.

### scan

- `--accounts N` exports accounts 0 to N-1 of each address type (default 3). `check` warns when they are all used.
- `-o FILE` writes somewhere else. Use one file per passphrase wallet, for example `-o xpubs-savings.json`.
- PIN and passphrase are asked on the device, or in the terminal on a Model One.

### check

- `--esplora URL` (or `ESPLORA_URL`) is the Esplora API to query. The default, public mempool.space, sees every address you look up and rate-limits hard: prefer your own node (mempool, electrs/esplora).
- `--delay S` waits between lookups. Defaults to 1 second on mempool.space and 0 elsewhere. Rate-limit responses are retried with backoff.
- Every lookup is appended to `xpubs.cache.jsonl`. Interrupt it and run the same command again to resume. `--fresh` discards the cache; use it when coins have moved since.
- `-q` prints only the exposed addresses and the summary.
- Exits with status 1 when anything is exposed.

Verdicts:

| Verdict | Meaning |
| --- | --- |
| `EXPOSED` | Holds coins and its public key is public. Move them. |
| `revealed` | Public key is public, but the address is empty. Never receive here again. |
| `safe` | Holds coins behind a hash. |
| `empty` | Used, emptied, public key never revealed. |
| `unused` | No history. |

### plan

- `--feerate` prices each move (default 5 sat/vB; look up the current rate first).
- Each exposed address gets one of: **move now** (fee at most 2% of its value), **move when fees drop** (with the fee rate where it gets below 2%), or **not worth moving** (the fee exceeds its value, so the risk is capped there).
- Moves are grouped into one sweep transaction per source account, so accounts are not linked on chain, each to a fresh address of an unused Native SegWit account.
- `--retire` also lists the empty addresses whose public key is public.

## Moving exposed coins

1. Point Trezor Suite or Sparrow at your own node first, so the destination account's xpub never leaves your machine.
2. Open a new Native SegWit (`bc1q`, BIP84) account. Never Taproot.
3. For each sweep in the plan, use coin control to select exactly its inputs, including every UTXO on a reused address, and send max so there is no change.
4. Give anyone who still pays to an old address a fresh one.
5. `scan`, `check --fresh` and `plan` again to confirm.

From then on: receive to each address once, and when an address holds several UTXOs, spend them all in the same transaction.

## Private files

`xpubs*.json`, `*.cache.jsonl` and `*.report.json` hold your xpubs, addresses and balances. They are created with mode 600 and ignored by git. An xpub reveals every public key of its account, which is exactly what a quantum attacker needs: do not share them.

## Limits

- Only sees what is on chain. An xpub already shared with a wallet backend (Trezor Suite's default servers), a portfolio tracker or a cosigner exposes its whole account off chain.
- Mainnet, single-signature, standard BIP44/49/84/86 paths only. Multisig, Lightning and custom paths are not covered.
- Confirmed history only: unconfirmed transactions are ignored.
- Fees are estimated from typical input sizes, not built transactions.
- Every spend reveals its public key while it waits in the mempool. Nothing avoids that until Bitcoin has a post-quantum output type (see BIP-360), and then every coin, safe or not, will need to move once more.

## Development

```bash
uv run pytest
```

Address derivation is tested against the official BIP 44, 49, 84 and 86 test vectors.
