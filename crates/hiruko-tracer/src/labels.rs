//! Curated entity attribution directory for exchanges, instant-swap services,
//! privacy mixers, cross-chain bridges, and whitelisted DeFi routers.

use hiruko_common::EntityCategory;

#[derive(Debug, Clone, Copy)]
pub struct EntityTag {
    pub label: &'static str,
    pub category: EntityCategory,
}

const KNOWN_EVM_ENTITIES: &[(&str, &str, EntityCategory)] = &[
    // --- Major CEX Hot Wallets ---
    ("0x28c6c06298d514db089934071355e5743bf21d60", "Binance 14", EntityCategory::Exchange),
    ("0x21a31ee1afc51d94c2efccaa2092ad1028285549", "Binance 15", EntityCategory::Exchange),
    ("0xdfd5293d8e347dfe59e90efd55b2956a1343963d", "Binance 16", EntityCategory::Exchange),
    ("0x5a52e96bacdabb82fd05763e25335261b270efcb", "Binance 28", EntityCategory::Exchange),
    ("0xb38e8c17e38363af6ebdcb3dae12e0243582891d", "Binance Arbitrum Hot", EntityCategory::Exchange),
    ("0x3304dd027f9fb82612b15180c5b6e2f80b04f4e4", "Binance Base Hot", EntityCategory::Exchange),
    ("0xacd03d601e5bb1b275bb94076ff46ed9d753435a", "Binance Optimism Hot", EntityCategory::Exchange),
    ("0xa9d1e08c7793af67e9d92fe308d5697fb81d3e43", "Coinbase 10", EntityCategory::Exchange),
    ("0x503828976d22510aad0201ac7ec88293211d23da", "Coinbase 2", EntityCategory::Exchange),
    ("0x71660c4005ba85c37ccec55d0c4493e66fe775d3", "Coinbase 1", EntityCategory::Exchange),
    ("0x6cc5f688a315f3dc28a7781717a9a798a59fda7b", "OKX Hot Wallet", EntityCategory::Exchange),
    ("0x98ec059dc3adfbdd63429454aeb0c990fba4a128", "OKX 7", EntityCategory::Exchange),
    ("0xf89d7b9c864f589bbf53a82105107622b35eaa40", "Bybit Hot Wallet", EntityCategory::Exchange),
    ("0x2910543af39aba0cd09dbb2d50200b3e800a63d2", "Kraken 13", EntityCategory::Exchange),
    ("0xeb2629a2734e272bcc07bda959863f316f4bd4cf", "Coinbase Base Hot", EntityCategory::Exchange),
    ("0x75e89d5979e4f6fba9f97c104c2f0afb3f1dcb88", "MEXC Hot Wallet", EntityCategory::Exchange),
    ("0x0d0707963952f2fba59dd06f2b425ace40b492fe", "Gate.io Hot Wallet", EntityCategory::Exchange),
    ("0xd6216fc19db775df9774a6e33526131da7d19a2c", "KuCoin Hot Wallet", EntityCategory::Exchange),
    ("0xab5c66752a9e8167967685f1450532fb96d5d24f", "HTX Hot Wallet", EntityCategory::Exchange),
    ("0x1ab4973a48dc892cd9971ece8e01dcc7688f8f23", "Bitget Hot Wallet", EntityCategory::Exchange),
    ("0x6262998ced04146fa42253a5c0af90ca02dfd2a3", "Crypto.com Hot Wallet", EntityCategory::Exchange),
    // --- No-KYC Instant Swaps (High-Frequency Exploiter Gas Funders & Exit Ramps) ---
    ("0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f", "FixedFloat", EntityCategory::InstantSwap),
    ("0x077d360f11d220e4d5d831430c81c26c9be7c4a4", "ChangeNOW", EntityCategory::InstantSwap),
    ("0x5be9a4959308a0d0c7bc0870e319314d8d957dbb", "SideShift", EntityCategory::InstantSwap),
    ("0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146", "THORChain Router", EntityCategory::InstantSwap),
    ("0xc145990e84155416144c532e31f89b840ca8c2ce", "THORChain Router v4", EntityCategory::InstantSwap),
    ("0xf5e10380213880111522dd0efd3dbb45b9f62bcc", "Chainflip Vault", EntityCategory::InstantSwap),
    ("0x2f79d7b818a74667f7c9f239d12c71f95f97d0b2", "eXch Instant Swap", EntityCategory::InstantSwap),
    ("0x8eb8a3b98659cce290402893d0123abb75e3ab28", "Avalanche/Cross Instant Pool", EntityCategory::InstantSwap),
    // --- Mixers & Privacy Pools ---
    ("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", "Tornado Cash Router", EntityCategory::MixerPrivacy),
    ("0x722122df12d4e14e13ac3b6895a86e84145b6967", "Tornado Cash Proxy", EntityCategory::MixerPrivacy),
    ("0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc", "Tornado Cash 0.1 ETH", EntityCategory::MixerPrivacy),
    ("0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936", "Tornado Cash 1 ETH", EntityCategory::MixerPrivacy),
    ("0x910cbd523d972eb0a6f4cae4618ad62622b39dbf", "Tornado Cash 10 ETH", EntityCategory::MixerPrivacy),
    ("0xa160cdab225685da1d56aa342ad8841c3b53f291", "Tornado Cash 100 ETH", EntityCategory::MixerPrivacy),
    ("0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9", "Railgun Smart Wallet", EntityCategory::MixerPrivacy),
    // --- Cross-Chain Bridges ---
    ("0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5", "Across SpokePool (ETH)", EntityCategory::Bridge),
    ("0xe35e9842fceaca96570b734083f4a58e8f7c5f2a", "Across SpokePool (ARB)", EntityCategory::Bridge),
    ("0x09aea4b2242abc8bb4bb78d537a67a245a7bec64", "Across SpokePool (BASE)", EntityCategory::Bridge),
    ("0x6f26bf09b1c792e3228e5467807a900a503c0281", "Across SpokePool (OP)", EntityCategory::Bridge),
    ("0xbd3fa81b58ba92a82136038b25adec7066af3155", "Circle CCTP TokenMessenger", EntityCategory::Bridge),
    ("0xef4fb24ad0916217251f553c0596f8edc630eb66", "deBridge DlnSource", EntityCategory::Bridge),
    ("0x3ee18b2214aff97000d974cf647e7c347e8fa585", "Wormhole TokenBridge", EntityCategory::Bridge),
    ("0xc38e4e6a15593f908255214653d3d947ca1c2338", "Mayan Swift Bridge", EntityCategory::Bridge),
    ("0x8731d54e9d02c286767d56ac03e8037c07e01e98", "Stargate Router", EntityCategory::Bridge),
    ("0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae", "LI.FI Diamond Bridge", EntityCategory::Bridge),
    ("0x80c67432656d59144ceff962e8faf8926599bcf8", "Orbiter Maker", EntityCategory::Bridge),
    ("0xf70da97812cb96acdf810712aa562db8dfa3dbef", "Relay Depository", EntityCategory::Bridge),
    ("0x4cd00e387622c35bddb9b4c962c136462338bc31", "Relay Depository", EntityCategory::Bridge),
    ("0x0729e2a4716d9f7dd17858d5d504426d228697f7", "Relay Router", EntityCategory::Bridge),
    ("0xca7ded7e4f4ba8ab3b10009236ae6d1b95094589", "Relay Solver", EntityCategory::Bridge),
    ("0x5a58505a96d1dbf8df91cb21b54419fc36e93fde", "Symbiosis Portal", EntityCategory::Bridge),
    ("0x5427fefa711eff984124bfbb1ab6fbf5e3da1820", "Celer cBridge", EntityCategory::Bridge),
    ("0x2796317b0ff8538f253012862c06787adfb8ceb6", "Synapse Bridge", EntityCategory::Bridge),
    ("0x3a23f943181408eac424116af7b7790c94cb97a5", "Socket Bungee Gateway", EntityCategory::Bridge),
    ("0x2cff890f0378a11913b6129b2e97417a2c302680", "NEAR Intents: Bridge Hot Wallet", EntityCategory::Bridge),
    // --- Whitelisted High-Volume DeFi Routers (Suppress False Drain Alerts) ---
    ("0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", "Uniswap UniversalRouter", EntityCategory::DefiRouter),
    ("0x66a9893cc07d91d95644aedd05d03f95e1dba8af", "Uniswap V4 UniversalRouter", EntityCategory::DefiRouter),
    ("0x000000000004444c5dc75cb358380d2e3de08a90", "Uniswap V4 PoolManager", EntityCategory::DefiRouter),
    ("0xe592427a0aece92de3edee1f18e0157c05861564", "Uniswap V3 SwapRouter", EntityCategory::DefiRouter),
    ("0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", "Uniswap SwapRouter02", EntityCategory::DefiRouter),
    ("0x1111111254eeb25477b68fb85ed929f73a960582", "1inch AggregationRouterV5", EntityCategory::DefiRouter),
    ("0x111111125421ca6dc452d289314280a0f8842a65", "1inch AggregationRouterV6", EntityCategory::DefiRouter),
    ("0x9008d19f58aabd9ed0d60971565aa8510560ab41", "CoW Protocol GPv2Settlement", EntityCategory::DefiRouter),
    ("0xba12222222228d8ba445958a75a0704d566bf2c8", "Balancer V2 Vault", EntityCategory::DefiRouter),
    ("0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb", "Morpho Blue", EntityCategory::DefiRouter),
    ("0xdef171fe48cf0115b1d80b88dc8eab59176fee57", "ParaSwap Augustus", EntityCategory::DefiRouter),
    ("0xcf5540fffcdc3d510b18bfca6d2b9987b0772559", "Odos Router V2", EntityCategory::DefiRouter),
    ("0x888888888889758f76e7103c6cbf23abbf58f946", "Pendle Router V4", EntityCategory::DefiRouter),
];

const KNOWN_SOLANA_ENTITIES: &[(&str, &str, EntityCategory)] = &[
    ("5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9", "Binance Solana Hot 2", EntityCategory::Exchange),
    ("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", "Binance Solana Hot 3", EntityCategory::Exchange),
    ("H8sMJSCQxfKiFTCfDR3DUMLPwcRbM61LGFJ8N4dK3WjS", "Coinbase Solana Hot 1", EntityCategory::Exchange),
    ("2AQdpHJ2JpcEgPiATUXjQxA8QmafFegfQwSLWSprPicm", "Coinbase Solana Hot 2", EntityCategory::Exchange),
    ("5VCwKtCXgCJ6kit5FybXjvriW3xELsFDhYrPSqtJNmcD", "OKX Solana Hot", EntityCategory::Exchange),
    ("AC5RDfQFmDS1deWZos921JfqscXdByf8BKHs5ACWjtW2", "Bybit Solana Hot", EntityCategory::Exchange),
    ("FWznbcNXWQuHTawe9RxvQ2LdCENssh12dsznf4RiouN5", "Kraken Solana Hot", EntityCategory::Exchange),
    ("wormDTUJ6AWPNvk59vGQbDvGJmqbDTdgWgAqcLBCgUb", "Wormhole TokenBridge", EntityCategory::Bridge),
    ("worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth", "Wormhole Core", EntityCategory::Bridge),
    ("BLZRi6frs4X4DNLw56V4EXai1b6QVESN1BhHBTYM9VcY", "Mayan Swift Bridge", EntityCategory::Bridge),
    ("src5qyZHqTqecJV4aY6Cb6zDZLMDzrDKKezs22MPHr4", "deBridge DLN Source", EntityCategory::Bridge),
    ("dst5MGcFPoBeREFAA5E3tU5ij8m5uVYwkzkSAbsLbNo", "deBridge DLN Destination", EntityCategory::Bridge),
    ("BrdgN2RPzEMWF96ZbnnJaUtQDQx7VRXYaHHbYCBvceWB", "Allbridge Core", EntityCategory::Bridge),
    ("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4", "Jupiter Aggregator v6", EntityCategory::DefiRouter),
];

pub fn lookup_entity(address: &str) -> Option<EntityTag> {
    if address.starts_with("0x") || address.starts_with("0X") {
        let lc = address.to_ascii_lowercase();
        for &(addr, label, cat) in KNOWN_EVM_ENTITIES {
            if addr == lc {
                return Some(EntityTag {
                    label,
                    category: cat,
                });
            }
        }
        None
    } else {
        for &(addr, label, cat) in KNOWN_SOLANA_ENTITIES {
            if addr == address {
                return Some(EntityTag {
                    label,
                    category: cat,
                });
            }
        }
        None
    }
}

pub fn is_terminal_attribution(cat: EntityCategory) -> bool {
    matches!(
        cat,
        EntityCategory::Exchange
            | EntityCategory::InstantSwap
            | EntityCategory::MixerPrivacy
            | EntityCategory::Bridge
    )
}
