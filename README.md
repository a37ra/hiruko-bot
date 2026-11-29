# Hiruko

**Real-time DeFi Bug-Bounty Radar, Live Invariant Scanner & On-Chain Upgrade Diff Engine in Rust.**

Hiruko indexes live smart-contract scopes from Immunefi across **Ethereum, Arbitrum, Base, Optimism, and Solana**, maps upgradeable proxies on-chain, scans live protocol state for high-severity misconfigurations and broken invariants, and generates verified source + 4-byte selector diffs seconds after an upgrade lands.

---

## Architecture

| Crate | Purpose |
|---|---|
| `hiruko-common` | Domain models (`Chain`, `BountyProgram`, `ScopedContract`, `DiffReport`, `InvariantFinding`, `RadarAlert`) and resilient jittered WebSocket runner. |
| `hiruko-storage` | SQLite WAL persistence for bounty programs, scoped contracts, proxy baselines, deduplicated invariant findings, and upgrade history. |
| `hiruko-telegram` | Rate-limited Telegram client, alert formatter, and interactive bot (`/status`, `/findings`, `/high`, `/top`, `/recent`). |
| `hiruko-scope` | **Phase 0**: Immunefi public catalog indexer + batched multi-slot proxy hydrator (`EIP-1967`, `Beacon`, `ZeppelinOS`, `EIP-1822`). |
| `hiruko-scanner` | **Phase 2**: Read-only EVM & Solana state, bytecode, vault, AMM, oracle, and authority invariant scanner. |
| `hiruko-watcher` | **Phase 1 + Daemon**: Real-time EVM & Solana upgrade watchers, Sourcify/Etherscan source + selector diff engine, post-upgrade auto-scan, and CLI entrypoint. |

---

## Phase 2 Invariant & Security Checks

1. **Proxy & Implementation Integrity**:
   - `UNINITIALIZED_IMPLEMENTATION` / `UNLOCKED_IMPLEMENTATION_INITIALIZER`: Inspects OpenZeppelin v4 (`0x0`) and v5 ERC-7201 `Initializable` slots, `owner()`, UUPS `proxiableUUID()`, and linear EVM opcodes (`SELFDESTRUCT`, `DELEGATECALL`, `CALLCODE` after stripping Solc CBOR metadata).
   - `DANGLING_PROXY_IMPLEMENTATION`: Proxy resolves to a non-zero implementation with `0` runtime bytes.
   - `EOA_DIRECT_PROXY_ADMIN`: High-bounty (`>= $500k`) EIP-1967 proxy whose admin slot points directly to an EOA instead of a `ProxyAdmin`, Multisig, or Timelock.
2. **Access Control & Counterfactual Exposure**:
   - `DEFAULT_ADMIN_ZERO_ADDRESS`: Verifies `hasRole(0x00..00, address(0)) == true` paired with a negative canary check.
   - `COUNTERFACTUAL_FUNDED_ADDRESS`: Undeployed in-scope address (`0` code bytes, `nonce == 0`) holding `>= $1,000` in ETH/WETH/USDC/USDT.
3. **ERC-4626 Vault Invariants**:
   - `ERC4626_ORPHAN_BALANCE_EMPTY_SUPPLY`: Empty vault (`totalSupply == 0`, deposits open) already holding unbacked underlying tokens.
   - `ERC4626_EMPTY_NO_VIRTUAL_OFFSET`: Live empty/dust ERC-4626 vault without virtual shares offset (`< 1e3` multiplier).
   - `ERC4626_DONATION_INFLATED`: Skewed share exchange rate where `1` full underlying token rounds down to `0` shares.
   - `ERC4626_ZERO_BACKING` / `ERC4626_INSOLVENT_ACCOUNTING`: Non-zero share supply with `0` `totalAssets()` or `convertToAssets(totalSupply) > totalAssets()`.
4. **AMM & Pool Reserves**:
   - `AMM_RESERVE_DEFICIT`: Live `IERC20.balanceOf(pool)` drops below recorded `getReserves()`.
   - `AMM_SKIMMABLE_SURPLUS`: Pool exposes `skim(address)` while holding `> 5%` unbacked token surplus.
5. **Chainlink & Price Oracles**:
   - `ORACLE_INVALID_PRICE` / `ORACLE_STALE_FEED`: Probes `latestRoundData()` on in-scope contracts and discovered `oracle()` / `priceFeed()` / `aggregator()` feeds.
   - `ORACLE_DEPRECATED_LATEST_ANSWER`: Bytecode embeds `latestAnswer()` (`0x50d25bcd`) without `latestRoundData()` (`0xfeaf968c`).
6. **Unverified High-Risk Callback Surface**:
   - `UNVERIFIED_CALLBACK_SURFACE`: Unverified contract implementing DEX swap or flashloan callbacks (`uniswapV3SwapCallback`, `pancakeV3SwapCallback`, `onFlashLoan`, `executeOperation`, etc.) ranked by held TVL.
7. **Solana BPF Upgradeable Loader**:
   - `SOLANA_MISSING_ACCOUNT` / `SOLANA_MISSING_PROGRAMDATA` / `SOLANA_SINGLE_KEY_UPGRADE_AUTHORITY`: Inspects `Program` and `ProgramData` headers via 64-byte `dataSlice` queries and checks Squads/SPL-Governance control over `upgrade_authority`.

---

## Quick Start

```bash
cp .env.example .env
cargo build --release

# Phase 0: sync Immunefi scope & hydrate multi-standard proxy slots
./target/release/hiruko sync

# Phase 2: run live invariant & bytecode scan (full scope or filtered)
./target/release/hiruko scan --concurrency 12
./target/release/hiruko scan --chain ethereum --project spark
./target/release/hiruko findings

# Phase 1: diff any two EVM contract implementations
./target/release/hiruko diff ethereum <old_impl> <new_impl>

# Start real-time upgrade watchers + periodic scanner + Telegram bot
./target/release/hiruko run
```

---

## Roadmap

- [x] **Phase 0**: Live Immunefi catalog sync (`Ethereum`, `Arbitrum`, `Base`, `Optimism`, `Solana`), scope diff alerts, multi-slot proxy discovery (`EIP-1967`, `Beacon`, `ZeppelinOS`, `EIP-1822`, `EIP-1167`).
- [x] **Phase 1**: Real-time EVM & Solana upgrade watchers + verified source diff (`Sourcify v2` / `Etherscan v2`) + unverified EVM bytecode 4-byte selector diff.
- [x] **Phase 2**: Live state & invariant scanner (`ERC-4626` share inflation, uninitialized implementations, `AccessControl` zero-admin, AMM reserve deficits, oracle health, unverified callbacks, Solana `ProgramData` authority).
- [ ] **Phase 3**: Exploit anomaly trigger + peel-chain / bridge taint graph & pre-hack gas-funder tracer.
