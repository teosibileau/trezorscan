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

## Use your own node

`check` defaults to public mempool.space so it works out of the box, but the whole point of the audit is to stop leaking key material, and a public server is a leak of its own. Run it against an Esplora API on top of your own Bitcoin node.

Why:

- **Privacy.** A public server sees every address you look up, from the same IP, seconds apart. That is your whole wallet, clustered and tied to your connection, handed to a third party. The same applies to Trezor Suite and Sparrow: on their default backends they send your xpubs or addresses to Trezor's servers or to public Electrum servers.
- **xpubs are what a quantum attacker needs.** An xpub reveals every public key of its account. A destination account whose xpub was only ever seen by your own node keeps its keys off every server; one opened on a default backend does not.
- **Trust.** The verdicts are only as good as the data. Your own node validates the chain itself; a remote server could be wrong, stale or lying, and a missing UTXO would show up here as "safe" or "empty".
- **Rate limits.** mempool.space throttles hard. Your own instance answers as fast as you ask (`--delay` defaults to 0 off mempool.space), so a full check takes under a minute instead of several.

How:

- **Node-in-a-box** (Umbrel, Start9, RaspiBlitz, myNode): install the mempool app. Its API is usually at `http://<host>:<port>/api`.
- **Bitcoin Core you run yourself:** add [electrs](https://github.com/romanz/electrs) in its Esplora flavour ([Blockstream/electrs](https://github.com/Blockstream/electrs)) or a self-hosted [mempool](https://github.com/mempool/mempool) backend.
- **Wallets:** point Trezor Suite (Settings > Coins > Bitcoin > custom backend) and Sparrow (Preferences > Server) at the same node before opening new accounts or sweeping.
- **No node yet:** reaching mempool.space over Tor hides your IP, but the server still sees and can link every address you query. It is a stopgap, not a substitute.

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

- `--esplora URL` (or `ESPLORA_URL`) is the Esplora API to query. The default is public mempool.space; see [Use your own node](#use-your-own-node).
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
