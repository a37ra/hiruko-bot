use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Ethereum,
    Arbitrum,
    Base,
    Optimism,
    Solana,
}

impl Chain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Chain::Ethereum => "ethereum",
            Chain::Arbitrum => "arbitrum",
            Chain::Base => "base",
            Chain::Optimism => "optimism",
            Chain::Solana => "solana",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Chain::Ethereum => "ETH",
            Chain::Arbitrum => "ARB",
            Chain::Base => "BASE",
            Chain::Optimism => "OP",
            Chain::Solana => "SOL",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ethereum" | "eth" | "mainnet" => Some(Chain::Ethereum),
            "arbitrum" | "arb" | "arbitrum-one" => Some(Chain::Arbitrum),
            "base" => Some(Chain::Base),
            "optimism" | "op" | "opt" | "optimistic-ethereum" => Some(Chain::Optimism),
            "solana" | "sol" => Some(Chain::Solana),
            _ => None,
        }
    }

    pub fn evm_chain_id(&self) -> Option<u64> {
        match self {
            Chain::Ethereum => Some(1),
            Chain::Arbitrum => Some(42161),
            Chain::Base => Some(8453),
            Chain::Optimism => Some(10),
            Chain::Solana => None,
        }
    }

    pub fn from_evm_chain_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Chain::Ethereum),
            42161 => Some(Chain::Arbitrum),
            8453 => Some(Chain::Base),
            10 => Some(Chain::Optimism),
            _ => None,
        }
    }

    pub fn evm_chains() -> &'static [Chain] {
        &[Chain::Ethereum, Chain::Arbitrum, Chain::Base, Chain::Optimism]
    }

    pub fn rpc_url(&self) -> String {
        let (env_key, default_url) = match self {
            Chain::Ethereum => ("ETH_RPC_URL", "https://ethereum-rpc.publicnode.com"),
            Chain::Arbitrum => ("ARB_RPC_URL", "https://arb1.arbitrum.io/rpc"),
            Chain::Base => ("BASE_RPC_URL", "https://base-rpc.publicnode.com"),
            Chain::Optimism => ("OPT_RPC_URL", "https://optimism-rpc.publicnode.com"),
            Chain::Solana => ("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com"),
        };
        std::env::var(env_key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| default_url.to_string())
    }

    pub fn fallback_rpc_url(&self) -> Option<&'static str> {
        match self {
            Chain::Ethereum => Some("https://eth.merkle.io"),
            Chain::Arbitrum => Some("https://arbitrum-one-rpc.publicnode.com"),
            Chain::Base => Some("https://mainnet.base.org"),
            Chain::Optimism => Some("https://mainnet.optimism.io"),
            Chain::Solana => Some("https://api.mainnet-beta.solana.com"),
        }
    }

    pub fn ws_url(&self) -> String {
        let (env_key, default_url) = match self {
            Chain::Ethereum => ("ETH_WS_URL", "wss://ethereum-rpc.publicnode.com"),
            Chain::Arbitrum => ("ARB_WS_URL", "wss://arbitrum-one-rpc.publicnode.com"),
            Chain::Base => ("BASE_WS_URL", "wss://base-rpc.publicnode.com"),
            Chain::Optimism => ("OPT_WS_URL", "wss://optimism-rpc.publicnode.com"),
            Chain::Solana => ("SOLANA_WS_URL", "wss://api.mainnet-beta.solana.com"),
        };
        std::env::var(env_key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| default_url.to_string())
    }

    pub fn explorer_address_url(&self, addr: &str) -> String {
        match self {
            Chain::Ethereum => format!("https://etherscan.io/address/{addr}"),
            Chain::Arbitrum => format!("https://arbiscan.io/address/{addr}"),
            Chain::Base => format!("https://basescan.org/address/{addr}"),
            Chain::Optimism => format!("https://optimistic.etherscan.io/address/{addr}"),
            Chain::Solana => format!("https://solscan.io/account/{addr}"),
        }
    }

    pub fn explorer_tx_url(&self, tx_hash: &str) -> String {
        match self {
            Chain::Ethereum => format!("https://etherscan.io/tx/{tx_hash}"),
            Chain::Arbitrum => format!("https://arbiscan.io/tx/{tx_hash}"),
            Chain::Base => format!("https://basescan.org/tx/{tx_hash}"),
            Chain::Optimism => format!("https://optimistic.etherscan.io/tx/{tx_hash}"),
            Chain::Solana => format!("https://solscan.io/tx/{tx_hash}"),
        }
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` only when `HIRUKO_ENABLE_PRIVATE_WATCHERS` is explicitly enabled (`1`, `true`, `yes`).
pub fn private_watchers_enabled() -> bool {
    std::env::var("HIRUKO_ENABLE_PRIVATE_WATCHERS")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

pub fn bounty_program_url(slug: &str) -> String {
    if let Some(id) = slug.strip_prefix("cantina:") {
        format!("https://cantina.xyz/bounties/{id}")
    } else if let Some(id) = slug.strip_prefix("spearbit:") {
        format!("https://cantina.xyz/competitions/{id}")
    } else if let Some(id) = slug.strip_prefix("sherlock:") {
        format!("https://audits.sherlock.xyz/contests/{id}")
    } else if let Some(id) = slug.strip_prefix("code4rena:") {
        format!("https://code4rena.com/audits/{id}")
    } else if let Some(id) = slug.strip_prefix("hackenproof:") {
        format!("https://hackenproof.com/programs/{id}")
    } else if let Some(_id) = slug.strip_prefix("hats:") {
        "https://app.hats.finance/vulnerability".to_string()
    } else if let Some(id) = slug.strip_prefix("codehawks:") {
        format!("https://codehawks.cyfrin.io/c/{id}")
    } else if let Some(rest) = slug.strip_prefix("self:") {
        if rest.starts_with("http://") || rest.starts_with("https://") {
            rest.to_string()
        } else {
            format!("https://{rest}")
        }
    } else if let Some(rest) = slug.strip_prefix("custom:") {
        format!("custom://{rest}")
    } else {
        format!("https://immunefi.com/bug-bounty/{slug}/")
    }
}

pub fn format_fee_badge(pay_to_submit: bool, submission_fee_usd: i64) -> String {
    if submission_fee_usd > 0 {
        format!("[PAID ${submission_fee_usd}]")
    } else if pay_to_submit {
        "[PAID FEE]".to_string()
    } else {
        "[FREE $0]".to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorCategory {
    Oracle,
    VaultLending,
    EvmBytecodeProxy,
    HirukoSignature,
    SolanaRuntime,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BountyProgram {
    pub slug: String,
    pub project: String,
    pub max_bounty_usd: i64,
    pub kyc_required: bool,
    #[serde(default)]
    pub pay_to_submit: bool,
    #[serde(default)]
    pub submission_fee_usd: i64,
    pub ecosystems: String,
    pub updated_date: String,
    /// Comma-separated platforms where this bounty is active (e.g. `"immunefi,cantina,self-hosted"`).
    #[serde(default)]
    pub sources: String,
    /// Direct submission or policy URL (e.g. `SECURITY.md`, `security.txt`, or platform page).
    #[serde(default)]
    pub submission_url: String,
    /// True when the program is self-hosted directly by the protocol outside bounty marketplaces.
    #[serde(default)]
    pub is_self_hosted: bool,
    /// Comma-separated GitHub repository URLs discovered for mainnet address hydration.
    #[serde(default)]
    pub github_repos: String,
}

impl BountyProgram {
    pub fn effective_url(&self) -> String {
        if !self.submission_url.trim().is_empty() {
            self.submission_url.clone()
        } else {
            bounty_program_url(&self.slug)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedContract {
    pub chain: Chain,
    /// Lowercase `0x...` for EVM chains, exact base58 for Solana.
    pub address: String,
    pub program_slug: String,
    pub project_name: String,
    pub max_bounty_usd: i64,
    #[serde(default)]
    pub pay_to_submit: bool,
    #[serde(default)]
    pub submission_fee_usd: i64,
    pub description: String,
    pub source_url: String,
    pub proxy_impl: Option<String>,
    /// Populated when this contract was auto-expanded from an in-scope Factory / Registry.
    #[serde(default)]
    pub parent_factory: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffReport {
    pub verified_old: bool,
    pub verified_new: bool,
    #[serde(default)]
    pub is_immutable_only_redeploy: bool,
    #[serde(default)]
    pub estimated_tvl_usd: i64,
    pub contract_name: Option<String>,
    pub files_changed: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub added_functions: Vec<String>,
    pub added_selectors: Vec<String>,
    pub removed_selectors: Vec<String>,
    pub old_code_bytes: usize,
    pub new_code_bytes: usize,
    pub preview_lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FindingSeverity {
    Info,
    Medium,
    High,
    Critical,
}

impl FindingSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingSeverity::Critical => "CRITICAL",
            FindingSeverity::High => "HIGH",
            FindingSeverity::Medium => "MEDIUM",
            FindingSeverity::Info => "INFO",
        }
    }

    pub fn rank(&self) -> i64 {
        match self {
            FindingSeverity::Critical => 4,
            FindingSeverity::High => 3,
            FindingSeverity::Medium => 2,
            FindingSeverity::Info => 1,
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => FindingSeverity::Critical,
            "HIGH" => FindingSeverity::High,
            "MEDIUM" => FindingSeverity::Medium,
            _ => FindingSeverity::Info,
        }
    }
}

impl fmt::Display for FindingSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantFinding {
    pub id: String,
    pub chain: Chain,
    pub program_slug: String,
    pub project_name: String,
    pub max_bounty_usd: i64,
    pub scoped_address: String,
    pub target_address: String,
    pub severity: FindingSeverity,
    pub check_code: String,
    pub title: String,
    pub summary: String,
    pub evidence_json: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityCategory {
    Exchange,
    InstantSwap,
    MixerPrivacy,
    Bridge,
    DefiRouter,
    KnownIdentity,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEdge {
    pub direction: String,
    pub hop: u32,
    pub chain: Chain,
    pub from: String,
    pub to: String,
    pub from_label: Option<String>,
    pub to_label: Option<String>,
    pub asset: String,
    pub amount_display: String,
    pub tx_hash: String,
    pub timestamp: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossChainFootprint {
    pub chain: Chain,
    pub native_balance: String,
    pub tx_count: u64,
    pub is_contract: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForensicTraceReport {
    pub subject_address: String,
    pub primary_chain: Option<Chain>,
    pub is_contract: bool,
    pub subject_label: Option<String>,
    pub ens_name: Option<String>,
    pub contract_deployer: Option<String>,
    pub creation_tx: Option<String>,
    pub origin_gas_funder: Option<String>,
    pub origin_entity_label: Option<String>,
    pub sibling_wallets: Vec<String>,
    pub backward_hops: Vec<TraceEdge>,
    pub forward_hops: Vec<TraceEdge>,
    pub detected_patterns: Vec<String>,
    pub cross_chain_presence: Vec<CrossChainFootprint>,
    /// 24-hour UTC transaction distribution (`0..24`) for operator timezone estimation.
    #[serde(default)]
    pub utc_hour_histogram: Vec<u32>,
    #[serde(default)]
    pub estimated_operator_tz: Option<String>,
    #[serde(default)]
    pub opsec_leaks: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExploitConfidence {
    pub score: u8,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainIncident {
    pub id: String,
    pub chain: Chain,
    pub program_slug: String,
    pub project_name: String,
    pub max_bounty_usd: i64,
    pub victim_contract: String,
    pub suspect_recipient: String,
    pub token_symbol: String,
    pub amount_usd: i64,
    pub tx_hash: String,
    pub block_num: u64,
    pub trace: ForensicTraceReport,
    #[serde(default)]
    pub confidence_score: u8,
    #[serde(default)]
    pub confidence_signals: Vec<String>,
}

/// Verified historical or live DeFi exploit record with exact date, loss USD, and attack vector.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtocolHack {
    pub id: String,
    pub project_name: String,
    pub canonical_key: String,
    pub hack_date_utc: i64,
    pub date_iso: String,
    pub amount_usd: i64,
    pub chains: String,
    pub classification: String,
    pub technique: String,
    pub target_type: String,
    pub bridge_hack: bool,
    pub source_url: String,
    #[serde(default)]
    pub attacker_address: String,
    #[serde(default)]
    pub victim_address: String,
    #[serde(default)]
    pub attack_tx: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RadarAlert {
    NewBountyProgram {
        slug: String,
        project: String,
        max_bounty_usd: i64,
        #[serde(default)]
        pay_to_submit: bool,
        #[serde(default)]
        submission_fee_usd: i64,
        contracts_count: usize,
    },
    NewScopedContracts {
        slug: String,
        project: String,
        max_bounty_usd: i64,
        #[serde(default)]
        pay_to_submit: bool,
        #[serde(default)]
        submission_fee_usd: i64,
        contracts: Vec<(Chain, String)>,
    },
    ContractUpgraded {
        chain: Chain,
        project: String,
        program_slug: String,
        max_bounty_usd: i64,
        #[serde(default)]
        pay_to_submit: bool,
        #[serde(default)]
        submission_fee_usd: i64,
        proxy_address: String,
        event_kind: String,
        old_impl: Option<String>,
        new_impl: String,
        tx_hash: String,
        block_or_slot: u64,
        diff: DiffReport,
    },
    InvariantTriggered(InvariantFinding),
    AnomalousDrainDetected(Box<DrainIncident>),
    RobinhoodPriorityAlert {
        title: String,
        details: String,
    },
    CustomWatchAlert {
        tag: String,
        title: String,
        details: String,
    },
}
