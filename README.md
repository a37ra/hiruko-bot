# Hiruko

**Real-time DeFi Bug-Bounty Radar & On-Chain Upgrade Diff Engine in Rust.**

Hiruko indexes live smart-contract scopes from Immunefi across **Ethereum, Arbitrum, Base, Optimism, and Solana**, maps upgradeable proxies on-chain, watches for live bytecode/implementation upgrades in real time, and generates verified source + 4-byte selector diffs seconds after a block lands.

---

## Architecture

| Crate | Purpose |
|---|---|
| `hiruko-common` | Domain models (`Chain`, `BountyProgram`, `ScopedContract`, `DiffReport`, `RadarAlert`) and resilient jittered WebSocket runner. |
| `hiruko-storage` | SQLite WAL persistence for bounty programs, scoped contracts, EIP-1967 proxy baselines, scope diffs, and upgrade history. |
| `hiruko-telegram` | Rate-limited Telegram client, alert formatter, and interactive bot (`/status`, `/top`, `/recent`). |
| `hiruko-scope` | **Phase 0**: Immunefi public catalog indexer + batched `eth_getStorageAt` EIP-1967 proxy implementation scanner. |
| `hiruko-watcher` | **Phase 1**: Real-time EVM (`Upgraded`, `BeaconUpgraded`, `AdminChanged`) and Solana (`BPFLoaderUpgradeab1e`) watchers + Sourcify/Etherscan source & EVM bytecode selector diff engine. |

---

## Quick Start

```bash
cp .env.example .env
cargo build --release

# Phase 0: sync Immunefi scope & scan EIP-1967 proxy slots
./target/release/hiruko sync

# Test source + bytecode selector diff on any two EVM contracts
./target/release/hiruko diff ethereum <old_impl> <new_impl>

# Phase 1: run real-time multi-chain radar + Telegram bot
./target/release/hiruko run
```

---

## Roadmap

- [x] **Phase 0**: Live Immunefi catalog sync (`Ethereum`, `Arbitrum`, `Base`, `Optimism`, `Solana`), scope diff alerts, batched EIP-1967 proxy discovery.
- [x] **Phase 1**: Real-time EVM & Solana upgrade watchers + verified source diff (Sourcify v2 / Etherscan v2) + unverified EVM bytecode 4-byte selector diff.
- [ ] **Phase 2**: Live state & invariant scanner (`ERC-4626` empty/dust vault inflation, uninitialized implementations, oracle drift, accounting desync).
- [ ] **Phase 3**: Exploit anomaly trigger + peel-chain / bridge taint graph & pre-hack gas-funder tracer.
