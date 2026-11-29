# Hiruko

**Multi-Platform DeFi Bug-Bounty Radar, Live Invariant Scanner & ZachXBT-Style Forensic Tracer in Rust.**

Hiruko aggregates deduplicated smart-contract scopes from **Immunefi, Cantina, and Spearbit** across **Ethereum, Arbitrum, Base, Optimism, and Solana**, maps upgradeable proxies on-chain, scans live protocol state for high-severity misconfigurations, generates verified source + 4-byte selector diffs on contract upgrades, and traces anomalous outflows backward to pre-hack gas funders and forward across peel chains and bridges.

---

## Architecture

| Crate | Purpose |
|---|---|
| `hiruko-common` | Domain models (`Chain`, `BountyProgram`, `ScopedContract`, `DiffReport`, `InvariantFinding`, `ForensicTraceReport`, `DrainIncident`, `RadarAlert`) and resilient jittered WebSocket runner. |
| `hiruko-storage` | SQLite WAL persistence for multi-platform bounty scopes, proxy baselines, deduplicated invariant findings, forensic trace dossiers, drain incidents, and gitignored `FINDINGS_JOURNAL.md` exporter. |
| `hiruko-telegram` | Rate-limited Telegram client, alert formatter, and interactive bot (`/status`, `/findings`, `/high`, `/trace`, `/incidents`, `/top`, `/recent`). |
| `hiruko-scope` | **Phase 0**: Deduplicated multi-platform indexer (`Immunefi` + `Cantina` bounties + `Spearbit` live competitions) + batched multi-slot proxy hydrator (`EIP-1967`, `Beacon`, `ZeppelinOS`, `EIP-1822`). |
| `hiruko-scanner` | **Phase 2**: Read-only EVM & Solana state, linear EVM opcode, vault, AMM, oracle, and authority invariant scanner. |
| `hiruko-tracer` | **Phase 3**: Real-time anomalous ERC-20 outflow watcher + ZachXBT-style backward gas-funder graph, sibling wallet clusterer, forward peel-chain tracker, and cross-chain bridge/mixer attribution engine. |
| `hiruko-watcher` | **Phase 1 + Daemon**: Real-time EVM & Solana upgrade watchers, Sourcify/Etherscan source + selector diff engine, post-upgrade auto-scan, and unified CLI. |

---

## Quick Start

```bash
cp .env.example .env
cargo build --release

# Phase 0: sync Immunefi + Cantina + Spearbit scopes without duplicates
./target/release/hiruko sync

# Phase 2: run live invariant & bytecode scan (auto-exports gitignored FINDINGS_JOURNAL.md)
./target/release/hiruko scan --concurrency 12
./target/release/hiruko scan --unscanned --concurrency 12
./target/release/hiruko findings
./target/release/hiruko journal

# Phase 3: run ZachXBT-style forensic gas-funder & peel-chain trace on any EVM or Solana address
./target/release/hiruko trace ethereum <address>
./target/release/hiruko trace solana <pubkey>

# Phase 1: diff any two EVM contract implementations
./target/release/hiruko diff ethereum <old_impl> <new_impl>

# Start full daemon (Upgrade Watchers + Drain Watchers + Periodic Scanner + Telegram Bot)
./target/release/hiruko run
```

---

## Roadmap

- [x] **Phase 0**: Deduplicated live scope sync (`Immunefi` + `Cantina` + `Spearbit` across `Ethereum`, `Arbitrum`, `Base`, `Optimism`, `Solana`) + multi-slot proxy discovery.
- [x] **Phase 1**: Real-time EVM & Solana upgrade watchers + verified source diff (`Sourcify v2` / `Etherscan v2`) + unverified EVM bytecode 4-byte selector diff.
- [x] **Phase 2**: Live state & invariant scanner (`ERC-4626` share inflation, uninitialized implementations, `AccessControl` zero-admin, AMM reserve deficits, oracle health, unverified callbacks, Solana `ProgramData` authority).
- [x] **Phase 3**: Real-time anomalous outflow trigger + backward `pre-hack gas funder` tracer (external + internal mixer/bridge payouts), sibling wallet clustering, forward `peel-chain` tracking, and 4-chain EOA reuse footprint.
