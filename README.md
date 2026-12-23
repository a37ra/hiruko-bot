<p align="center">
  <img src="docs/assets/hero.svg" alt="Hiruko" width="100%"/>
</p>

<p align="center"><b>Point it at a contract, get a short list of things worth a closer look.</b></p>

<p align="center">
Hiruko is an open-source Rust CLI for smart contract researchers. It collects bug bounty scopes from nine sources, runs 41 read-only checks against live EVM and Solana contracts, and helps you follow the money when something gets drained. It only ever calls <code>eth_call</code> and <code>getAccountInfo</code>. It never sends a transaction.
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-2ea043?style=flat-square"/>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2021-dea584?style=flat-square"/>
  <img alt="Chains" src="https://img.shields.io/badge/chains-ETH%20ARB%20BASE%20OP%20SOL-7c6cf0?style=flat-square"/>
  <img alt="Checks" src="https://img.shields.io/badge/checks-41-5eead4?style=flat-square"/>
  <img alt="Tests" src="https://img.shields.io/badge/cargo%20test-48%20passing-2ea043?style=flat-square"/>
  <img alt="API keys" src="https://img.shields.io/badge/API%20keys-none-ff8fab?style=flat-square"/>
</p>

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> |
  <a href="#what-it-checks">What it checks</a> |
  <a href="#bounty-sources">Bounty sources</a> |
  <a href="#hacks-and-tracing">Hacks and tracing</a> |
  <a href="#telegram-bot">Telegram bot</a> |
  <a href="#ci">CI</a> |
  <a href="#limits">Limits</a>
</p>

<p align="center">
  <img src="docs/assets/terminal.svg" alt="hiruko terminal session" width="860"/>
</p>

## Why

When you start on a new bug bounty target you do the same boring things every time. Find which contracts are actually in scope, check who can upgrade them, see if the oracle setup is sane, look at the vault math. Hiruko does that first pass for you so you can spend your time on the interesting part.

It started as a scope tracker and grew from there. The scanner is the main thing now, but the scope index, the hack feed and the tracer all share the same SQLite database, so they work well together.

<p align="center">
  <img src="docs/assets/pipeline.svg" alt="Hiruko pipeline" width="100%"/>
</p>

## Quickstart

```bash
git clone https://github.com/a37ra/hiruko-bot.git
cd hiruko-bot
cp .env.example .env
cargo build --release
```

Everything works with the free public RPCs that ship in `.env.example`. If you hit rate limits, put your own RPC URLs in `.env`.

```bash
# audit a single contract (EVM address or Solana program/account)
./target/release/hiruko audit ethereum 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2
./target/release/hiruko audit solana KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD

# machine readable output
./target/release/hiruko audit base 0x... --json
./target/release/hiruko audit base 0x... --sarif > hiruko.sarif

# bug bounty scopes
./target/release/hiruko sync
./target/release/hiruko bounties --free-only --chain solana

# recent hacks and fund tracing
./target/release/hiruko hacks --sync
./target/release/hiruko trace ethereum 0x...
```

| Command | What it does |
| :--- | :--- |
| `audit <chain> <addr>` | One-off audit of a single address, no database needed. |
| `sync` | Pull scopes from all sources into SQLite, resolve proxies. `--deep-github` and `--expand-factories` dig further. |
| `bounties` | Search the local index. Filters: `--source`, `--chain`, `--free-only`, `--search`. |
| `scan` | Run all checks over every indexed contract and update `FINDINGS_JOURNAL.md`. |
| `findings` | Show what the last scan found. |
| `hacks` | Latest hacks with exact dates, or the history of one protocol with `--project`. |
| `trace <chain> <addr>` | Where did the gas come from, where did the funds go. |
| `diff <chain> <old> <new>` | Compare source and selectors of two implementations. |
| `run` | Daemon: upgrade watchers, drain watchers, periodic scan, Telegram bot. |

## What it checks

Chains: Ethereum, Arbitrum, Base, Optimism, Solana. A finding is a lead, not a verdict. Read the evidence and the code before you write anything up.

| Group | Codes | Examples |
| :--- | :--- | :--- |
| Oracles | `ORA-001..007` | Spot-price AMM reads without TWAP, stale Chainlink rounds, missing L2 sequencer feed, Uniswap V3 pools with cardinality 1, Chainlink min/max clipping, unsafe Pyth getters. |
| ERC-4626 and vaults | `VLT-001..005` | First-depositor inflation, live preview/redeem rounding loss, `totalAssets` vs `balanceOf` drift, read-only reentrancy surface, fee-on-transfer accounting. |
| EVM bytecode | `EVM-001..010` | Payable multicall reusing `msg.value`, `tx.origin == msg.sender` checks and EIP-7702 delegated EOAs, transient storage with delegatecall, uninitialized implementations, open UUPS upgrade, unauthenticated callbacks, 1-of-N Safes, metamorphic CREATE2. |
| Cross-chain | `HRK-001..003` | Same implementation initialized on one chain and not on another, EOA-controlled admin on a big protocol, staking contracts that owe more than they hold. |
| Solana | `SOL-001..016` | Upgrade authority and Squads thresholds, open buffers, on-chain Anchor IDL with unguarded admin instructions, unpinned CPI programs, Pyth and Switchboard quality, Token-2022 extensions, vault delegates, lookup tables, non-canonical bumps. |

<details>
<summary>Full list of codes</summary>

**Oracles**

| Code | What it looks for |
| :--- | :--- |
| `ORA-001` | Reads `getReserves()` or `slot0()` as a price without an `observe()` TWAP. |
| `ORA-002` | Chainlink `latestRoundData()` returning a non-positive answer, an incomplete round or a stale heartbeat. |
| `ORA-003` | Chainlink consumer on an L2 with no sequencer uptime check. |
| `ORA-004` | Oracle decimals that do not match the scaling the contract assumes. |
| `ORA-005` | Uniswap V3 pool with `observationCardinality == 1`. |
| `ORA-006` | Aggregator whose `minAnswer` / `maxAnswer` can clip the price in a crash. |
| `ORA-007` | Pyth `getPriceUnsafe` or no max-age on the price. |

**Vaults**

| Code | What it looks for |
| :--- | :--- |
| `VLT-001` | Empty or dust ERC-4626 vault holding assets with no dead shares. |
| `VLT-002` | `previewDeposit` then `previewRedeem` returning more than was put in. |
| `VLT-003` | `totalAssets()` that just reads `balanceOf(this)` and can be donated to. |
| `VLT-004` | LP price readers (Curve, Balancer) with no reentrancy guard. |
| `VLT-005` | Vault accepting rebasing or fee-on-transfer tokens without balance deltas. |

**EVM bytecode**

| Code | What it looks for |
| :--- | :--- |
| `EVM-001` | Payable `multicall` with `DELEGATECALL`, so `msg.value` can be spent more than once. |
| `EVM-002` | `ORIGIN == CALLER` as an EOA check, and `0xef0100` delegated accounts. |
| `EVM-003` | `TLOAD` / `TSTORE` next to `DELEGATECALL` or multicall. |
| `EVM-004` | Implementation behind a proxy that anyone can still `initialize()`. |
| `EVM-005` | UUPS `upgradeTo` that does not revert for a random caller. |
| `EVM-006` | Swap and flash loan callbacks that do not authenticate the caller. |
| `EVM-007` | Contract with a balance and an unrestricted external call. |
| `EVM-008` | `ecrecover` with no zero-address check. |
| `EVM-009` | Safe with threshold 1 as admin. |
| `EVM-010` | `CREATE2` plus `SELFDESTRUCT`, code can be swapped. |
| `HRK-001` | Admin or implementation uninitialized on a sibling chain. |
| `HRK-002` | High value protocol controlled by a single EOA. |
| `HRK-003` | `StakingRewards` where reward balance is below what is owed. |

**Solana**

| Code | What it looks for |
| :--- | :--- |
| `SOL-001` | Upgrade authority is a plain wallet, and whether the program was upgraded in the last 48 hours. |
| `SOL-002` | Squads v3/v4 multisig with threshold 1 or no timelock. |
| `SOL-003` | Missing ProgramData, or an open upgrade buffer. |
| `SOL-004` | Anchor IDL (read from the on-chain IDL account) with admin instructions that need no signer. |
| `SOL-005` | `load_instruction_at` without the checked variant or a pinned sysvar. |
| `SOL-006` | `*_program` accounts that are not pinned to an address. |
| `SOL-007` | `mint` / `borrow` / `withdraw` taking collateral accounts with no PDA seeds or relations. |
| `SOL-008` | Pyth `PriceUpdateV2` with partial verification, wide confidence or old publish time. |
| `SOL-009` | Switchboard aggregator that accepts a single oracle result. |
| `SOL-010` | Token-2022 mint with PermanentDelegate, TransferHook or a mutable transfer fee. |
| `SOL-011` | Protocol vault holding a Token-2022 mint that takes a transfer fee. |
| `SOL-012` | Vault token account with an active delegate or an outside close authority. |
| `SOL-013` | `init_if_needed` alongside close handlers. |
| `SOL-014` | Writable tick or bin arrays with no PDA pin. |
| `SOL-015` | Active lookup table whose authority is a plain wallet. |
| `SOL-016` | `sol_create_program_address` without `sol_try_find_program_address`, or a `bump: u8` argument on init. |

</details>

## Bounty sources

`hiruko sync` merges scopes from:

1. Immunefi
2. Cantina
3. Spearbit
4. Sherlock
5. Code4rena
6. HackenProof
7. CodeHawks
8. `bounties_registry.toml` and `custom_scopes.toml` (programs that run their own bounty, add yours here)
9. A crawl of `SECURITY.md` and `/.well-known/security.txt` for protocols above $2M TVL on DefiLlama

For programs that only list a GitHub repo, Hiruko reads `Anchor.toml`, `declare_id!`, Foundry `broadcast/` files and Hardhat `deployments/` to get mainnet addresses, and confirms each one has code on chain before indexing it. Factories can be expanded into their biggest child pools with `--expand-factories`.

## Hacks and tracing

`hiruko hacks` keeps a local copy of the DefiLlama hacks list so you can ask "when was this protocol last hit and how".

```text
$ hiruko hacks --sync
Synced 1438 historical DeFi hack records from DefiLlama.

DeFi Hack Intelligence Feed
Latest Verified Exploit: Symbiosis on 2026-12-22 (1 day ago) - $124,993
```

`hiruko trace` walks backward from an address to whoever first funded it with gas, then forward through peel chains to bridges, mixers and exchanges. It uses a small hand-maintained label list for the common ones. It also builds a 24 hour activity histogram of the address, which sometimes hints at the operator's timezone, and lists things like a funding transaction from a KYC exchange.

On Solana, pasting a token account (ATA) resolves it to the owner wallet before tracing.

The daemon can also watch in-scope contracts for large outflows. Each candidate gets a 0-100 confidence score built from reserve depletion, flash loan events, pause or upgrade events in the same transaction, and exits through bridges or mixers. The default floor is `$100k` (`HIRUKO_DRAIN_MIN_USD`).

## Telegram bot

The bot is separate from the alert channel. Alerts go to `TELEGRAM_CHAT_ID`. With public mode on, anyone can talk to the bot, with a per-user cooldown on commands that hit an RPC.

```env
TELEGRAM_BOT_TOKEN=123456:token-from-botfather
TELEGRAM_CHAT_ID=your-alert-chat-id
TELEGRAM_PUBLIC_MODE=true
TELEGRAM_RATE_LIMIT_SECS=10
HIRUKO_ENABLE_PRIVATE_WATCHERS=false
```

Paste an `0x...` address or a Solana key and it replies with buttons for the scan and trace options. Commands: `/scan`, `/trace`, `/hacks [protocol]`, `/bounties [query]`, `/findings`, `/high`, `/incidents`, `/top`, `/recent`, `/status`.

## CI

`--sarif` writes SARIF 2.1.0, so results show up in the GitHub code scanning tab.

```yaml
name: hiruko
on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release --bin hiruko
      - run: ./target/release/hiruko audit ethereum $TARGET --sarif > hiruko.sarif
        env:
          TARGET: "0x..."
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: hiruko.sarif
```

## Limits

- The checks are heuristics. Expect false positives, and expect misses. Bytecode checks in particular look at patterns, not intent.
- Solana IDL checks only run when the program published its IDL on chain.
- Hack data comes from DefiLlama and can lag a day or two behind real events.
- Entity labels (exchanges, bridges, mixers) are a curated list, far from complete.
- The timezone estimate needs at least six timestamped transactions and is only a hint.
- Free public RPCs rate limit. Large scans work better with your own endpoint.

## Layout

| Crate | Role |
| :--- | :--- |
| `hiruko-common` | Shared types and the reconnecting websocket runner. |
| `hiruko-storage` | SQLite storage and migrations. |
| `hiruko-scope` | Bounty sources, GitHub address hydration, proxy and factory resolution. |
| `hiruko-scanner` | The 41 checks and the SARIF exporter. |
| `hiruko-tracer` | Hack feed, fund tracing, drain watcher, labels. |
| `hiruko-telegram` | Bot and alert formatting. |
| `hiruko-watcher` | The `hiruko` binary and the daemon. |

Run the tests with `cargo test --workspace`.

## Roadmap

- [x] Scope index and proxy resolution
- [x] Upgrade watchers with source and selector diff
- [x] 41 read-only checks on EVM and Solana
- [x] Hack feed, tracing, drain watcher
- [x] SARIF output and public Telegram bot
- [ ] Golden fixtures with saved account bytes for every Solana check
- [ ] More EVM chains (BNB, Polygon, Avalanche)
- [ ] Per-protocol notes: which checks make sense for which kind of contract

## Use it responsibly

This is for auditors, protocol teams and whitehats. If you find something real, report it through the protocol's own bounty program.

MIT licensed.
