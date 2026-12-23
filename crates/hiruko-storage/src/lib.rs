use anyhow::Result;
use hiruko_common::{
    bounty_program_url, BountyProgram, Chain, DrainIncident, FindingSeverity, ForensicTraceReport,
    InvariantFinding, ProtocolHack, RadarAlert, ScopedContract,
};
use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;

#[derive(Clone)]
pub struct Storage {
    pool: SqlitePool,
}

#[derive(Debug, Clone)]
pub struct ScopeStats {
    pub total_programs: i64,
    pub self_hosted_programs: i64,
    pub total_contracts: i64,
    pub known_proxies: i64,
    pub recorded_upgrades: i64,
    pub total_findings: i64,
    pub high_crit_findings: i64,
    pub recorded_incidents: i64,
    pub indexed_hacks: i64,
    pub latest_hack_date: Option<String>,
    pub latest_hack_project: Option<String>,
    pub latest_hack_amount_usd: i64,
    pub by_chain: Vec<(String, i64)>,
}

impl Storage {
    pub async fn connect(db_url: &str) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(db_url)?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePool::connect_with(opts).await?;
        let s = Self { pool };
        s.init_schema().await?;
        Ok(s)
    }

    async fn init_schema(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS bounty_programs (
                slug TEXT PRIMARY KEY NOT NULL,
                project TEXT NOT NULL,
                max_bounty_usd INTEGER NOT NULL,
                kyc_required INTEGER NOT NULL DEFAULT 0,
                ecosystems TEXT NOT NULL DEFAULT '',
                updated_date TEXT NOT NULL DEFAULT '',
                first_seen_utc INTEGER NOT NULL,
                last_seen_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scoped_contracts (
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                program_slug TEXT NOT NULL,
                project_name TEXT NOT NULL,
                max_bounty_usd INTEGER NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                source_url TEXT NOT NULL DEFAULT '',
                proxy_impl TEXT,
                first_seen_utc INTEGER NOT NULL,
                last_seen_utc INTEGER NOT NULL,
                last_scanned_utc INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (chain, address)
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        // Backfill column on existing SQLite DBs created before Phase 2.1 / Phase 4
        let _ = sqlx::query(
            "ALTER TABLE scoped_contracts ADD COLUMN last_scanned_utc INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN pay_to_submit INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN submission_fee_usd INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE scoped_contracts ADD COLUMN pay_to_submit INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE scoped_contracts ADD COLUMN submission_fee_usd INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN sources TEXT NOT NULL DEFAULT 'immunefi'",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN submission_url TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN is_self_hosted INTEGER NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE bounty_programs ADD COLUMN github_repos TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE scoped_contracts ADD COLUMN parent_factory TEXT",
        )
        .execute(&self.pool)
        .await;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS upgrade_events (
                id TEXT PRIMARY KEY NOT NULL,
                chain TEXT NOT NULL,
                proxy_address TEXT NOT NULL,
                program_slug TEXT NOT NULL,
                project_name TEXT NOT NULL,
                max_bounty_usd INTEGER NOT NULL,
                event_kind TEXT NOT NULL,
                old_impl TEXT,
                new_impl TEXT NOT NULL,
                tx_hash TEXT NOT NULL,
                block_or_slot INTEGER NOT NULL,
                diff_json TEXT NOT NULL,
                detected_at_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS invariant_findings (
                id TEXT PRIMARY KEY NOT NULL,
                chain TEXT NOT NULL,
                program_slug TEXT NOT NULL,
                project_name TEXT NOT NULL,
                max_bounty_usd INTEGER NOT NULL,
                scoped_address TEXT NOT NULL,
                target_address TEXT NOT NULL,
                severity TEXT NOT NULL,
                severity_rank INTEGER NOT NULL,
                check_code TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                first_seen_utc INTEGER NOT NULL,
                last_seen_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS drain_incidents (
                id TEXT PRIMARY KEY NOT NULL,
                chain TEXT NOT NULL,
                program_slug TEXT NOT NULL,
                project_name TEXT NOT NULL,
                max_bounty_usd INTEGER NOT NULL,
                victim_contract TEXT NOT NULL,
                suspect_recipient TEXT NOT NULL,
                token_symbol TEXT NOT NULL,
                amount_usd INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                block_num INTEGER NOT NULL,
                trace_json TEXT NOT NULL,
                detected_at_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        let _ = sqlx::query(
            "ALTER TABLE drain_incidents ADD COLUMN confidence_score INTEGER NOT NULL DEFAULT 75",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE drain_incidents ADD COLUMN confidence_signals_json TEXT NOT NULL DEFAULT '[]'",
        )
        .execute(&self.pool)
        .await;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS protocol_hacks (
                id TEXT PRIMARY KEY NOT NULL,
                project_name TEXT NOT NULL,
                canonical_key TEXT NOT NULL,
                hack_date_utc INTEGER NOT NULL,
                date_iso TEXT NOT NULL,
                amount_usd INTEGER NOT NULL,
                chains TEXT NOT NULL DEFAULT '',
                classification TEXT NOT NULL DEFAULT '',
                technique TEXT NOT NULL DEFAULT '',
                target_type TEXT NOT NULL DEFAULT '',
                bridge_hack INTEGER NOT NULL DEFAULT 0,
                source_url TEXT NOT NULL DEFAULT '',
                attacker_address TEXT NOT NULL DEFAULT '',
                victim_address TEXT NOT NULL DEFAULT '',
                attack_tx TEXT NOT NULL DEFAULT '',
                indexed_at_utc INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_protocol_hacks_date ON protocol_hacks(hack_date_utc DESC);
            CREATE INDEX IF NOT EXISTS idx_protocol_hacks_key ON protocol_hacks(canonical_key);
            "#,
        )
        .execute(&self.pool)
        .await?;

        let _ = sqlx::query(
            "ALTER TABLE protocol_hacks ADD COLUMN attacker_address TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE protocol_hacks ADD COLUMN victim_address TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "ALTER TABLE protocol_hacks ADD COLUMN attack_tx TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS forensic_traces (
                id TEXT PRIMARY KEY NOT NULL,
                chain TEXT NOT NULL,
                subject_address TEXT NOT NULL,
                origin_funder TEXT,
                origin_label TEXT,
                report_json TEXT NOT NULL,
                traced_at_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY NOT NULL,
                value_json TEXT NOT NULL,
                updated_at_utc INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_kv(&self, key: &str) -> Result<Option<String>> {
        let val = sqlx::query_scalar::<_, String>("SELECT value_json FROM kv_state WHERE key = ?1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(val)
    }

    pub async fn set_kv(&self, key: &str, value_json: &str) -> Result<()> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            r#"
            INSERT INTO kv_state (key, value_json, updated_at_utc)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at_utc = excluded.updated_at_utc
            "#,
        )
        .bind(key)
        .bind(value_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Saves a fresh Immunefi snapshot and returns diff alerts (only if DB already had a baseline).
    pub async fn upsert_scope_snapshot(
        &self,
        programs: &[BountyProgram],
        contracts: &[ScopedContract],
    ) -> Result<Vec<RadarAlert>> {
        let now = chrono::Utc::now().timestamp();
        let existing_progs: HashSet<String> =
            sqlx::query_scalar("SELECT slug FROM bounty_programs")
                .fetch_all(&self.pool)
                .await?
                .into_iter()
                .collect();
        let existing_contracts: HashSet<(String, String)> =
            sqlx::query_as::<_, (String, String)>("SELECT chain, address FROM scoped_contracts")
                .fetch_all(&self.pool)
                .await?
                .into_iter()
                .collect();

        let is_bootstrap = existing_progs.is_empty();
        let mut alerts = Vec::new();

        let mut tx = self.pool.begin().await?;
        for p in programs {
            let srcs = if p.sources.is_empty() {
                "immunefi"
            } else {
                p.sources.as_str()
            };
            let sub_url = if p.submission_url.is_empty() {
                bounty_program_url(&p.slug)
            } else {
                p.submission_url.clone()
            };
            sqlx::query(
                r#"
                INSERT INTO bounty_programs (
                    slug, project, max_bounty_usd, kyc_required, pay_to_submit, submission_fee_usd,
                    ecosystems, updated_date, sources, submission_url, is_self_hosted, github_repos,
                    first_seen_utc, last_seen_utc
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
                ON CONFLICT(slug) DO UPDATE SET
                    project = excluded.project,
                    max_bounty_usd = excluded.max_bounty_usd,
                    kyc_required = excluded.kyc_required,
                    pay_to_submit = excluded.pay_to_submit,
                    submission_fee_usd = excluded.submission_fee_usd,
                    ecosystems = excluded.ecosystems,
                    updated_date = excluded.updated_date,
                    sources = excluded.sources,
                    submission_url = excluded.submission_url,
                    is_self_hosted = excluded.is_self_hosted,
                    github_repos = excluded.github_repos,
                    last_seen_utc = excluded.last_seen_utc
                "#,
            )
            .bind(&p.slug)
            .bind(&p.project)
            .bind(p.max_bounty_usd)
            .bind(if p.kyc_required { 1i64 } else { 0i64 })
            .bind(if p.pay_to_submit { 1i64 } else { 0i64 })
            .bind(p.submission_fee_usd)
            .bind(&p.ecosystems)
            .bind(&p.updated_date)
            .bind(srcs)
            .bind(&sub_url)
            .bind(if p.is_self_hosted { 1i64 } else { 0i64 })
            .bind(&p.github_repos)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        let mut new_by_prog: HashMap<String, Vec<(Chain, String)>> = HashMap::new();
        for c in contracts {
            let key = (c.chain.as_str().to_string(), c.address.clone());
            if !is_bootstrap && !existing_contracts.contains(&key) {
                new_by_prog
                    .entry(c.program_slug.clone())
                    .or_default()
                    .push((c.chain, c.address.clone()));
            }
            sqlx::query(
                r#"
                INSERT INTO scoped_contracts (
                    chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit,
                    submission_fee_usd, description, source_url, proxy_impl, parent_factory,
                    first_seen_utc, last_seen_utc
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                ON CONFLICT(chain, address) DO UPDATE SET
                    program_slug = excluded.program_slug,
                    project_name = excluded.project_name,
                    max_bounty_usd = excluded.max_bounty_usd,
                    pay_to_submit = excluded.pay_to_submit,
                    submission_fee_usd = excluded.submission_fee_usd,
                    description = excluded.description,
                    source_url = excluded.source_url,
                    parent_factory = COALESCE(excluded.parent_factory, scoped_contracts.parent_factory),
                    last_seen_utc = excluded.last_seen_utc
                "#,
            )
            .bind(c.chain.as_str())
            .bind(&c.address)
            .bind(&c.program_slug)
            .bind(&c.project_name)
            .bind(c.max_bounty_usd)
            .bind(if c.pay_to_submit { 1i64 } else { 0i64 })
            .bind(c.submission_fee_usd)
            .bind(&c.description)
            .bind(&c.source_url)
            .bind(&c.proxy_impl)
            .bind(&c.parent_factory)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        if !is_bootstrap {
            for p in programs {
                if !existing_progs.contains(&p.slug) {
                    let cnt = new_by_prog.remove(&p.slug).map(|v| v.len()).unwrap_or(0);
                    alerts.push(RadarAlert::NewBountyProgram {
                        slug: p.slug.clone(),
                        project: p.project.clone(),
                        max_bounty_usd: p.max_bounty_usd,
                        pay_to_submit: p.pay_to_submit,
                        submission_fee_usd: p.submission_fee_usd,
                        contracts_count: cnt,
                    });
                }
            }
            let prog_map: HashMap<&str, &BountyProgram> =
                programs.iter().map(|p| (p.slug.as_str(), p)).collect();
            for (slug, list) in new_by_prog {
                if let Some(p) = prog_map.get(slug.as_str()) {
                    alerts.push(RadarAlert::NewScopedContracts {
                        slug,
                        project: p.project.clone(),
                        max_bounty_usd: p.max_bounty_usd,
                        pay_to_submit: p.pay_to_submit,
                        submission_fee_usd: p.submission_fee_usd,
                        contracts: list,
                    });
                }
            }
        }

        Ok(alerts)
    }

    pub async fn load_scoped_contracts(&self) -> Result<Vec<ScopedContract>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                i64,
                i64,
                String,
                String,
                Option<String>,
                Option<String>,
            ),
        >(
            r#"
            SELECT chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit, submission_fee_usd, description, source_url, proxy_impl, parent_factory
            FROM scoped_contracts
            ORDER BY pay_to_submit ASC, max_bounty_usd DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (ch, addr, slug, proj, max_b, paid, fee_usd, desc, url, impl_addr, parent_fac) in rows {
            if let Some(chain) = Chain::from_slug(&ch) {
                out.push(ScopedContract {
                    chain,
                    address: addr,
                    program_slug: slug,
                    project_name: proj,
                    max_bounty_usd: max_b,
                    pay_to_submit: paid != 0,
                    submission_fee_usd: fee_usd,
                    description: desc,
                    source_url: url,
                    proxy_impl: impl_addr,
                    parent_factory: parent_fac,
                });
            }
        }
        Ok(out)
    }

    pub async fn load_unscanned_contracts(&self) -> Result<Vec<ScopedContract>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                i64,
                i64,
                String,
                String,
                Option<String>,
                Option<String>,
            ),
        >(
            r#"
            SELECT chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit, submission_fee_usd, description, source_url, proxy_impl, parent_factory
            FROM scoped_contracts
            WHERE last_scanned_utc = 0
            ORDER BY pay_to_submit ASC, max_bounty_usd DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (ch, addr, slug, proj, max_b, paid, fee_usd, desc, url, impl_addr, parent_fac) in rows {
            if let Some(chain) = Chain::from_slug(&ch) {
                out.push(ScopedContract {
                    chain,
                    address: addr,
                    program_slug: slug,
                    project_name: proj,
                    max_bounty_usd: max_b,
                    pay_to_submit: paid != 0,
                    submission_fee_usd: fee_usd,
                    description: desc,
                    source_url: url,
                    proxy_impl: impl_addr,
                    parent_factory: parent_fac,
                });
            }
        }
        Ok(out)
    }

    pub async fn mark_contract_scanned(&self, chain: Chain, address: &str) -> Result<()> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "UPDATE scoped_contracts SET last_scanned_utc = ?1 WHERE chain = ?2 AND address = ?3",
        )
        .bind(now)
        .bind(chain.as_str())
        .bind(address)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_proxy_impl(
        &self,
        chain: Chain,
        address: &str,
        impl_addr: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE scoped_contracts SET proxy_impl = ?1 WHERE chain = ?2 AND address = ?3",
        )
        .bind(impl_addr)
        .bind(chain.as_str())
        .bind(address)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Records an upgrade event; returns `true` if inserted (not seen before).
    pub async fn record_upgrade_event(
        &self,
        chain: Chain,
        proxy_address: &str,
        program_slug: &str,
        project_name: &str,
        max_bounty_usd: i64,
        event_kind: &str,
        old_impl: Option<&str>,
        new_impl: &str,
        tx_hash: &str,
        block_or_slot: u64,
        diff_json: &str,
    ) -> Result<bool> {
        let id = format!("{}:{}:{}:{}", chain.as_str(), tx_hash, proxy_address, event_kind);
        let now = chrono::Utc::now().timestamp();
        let res = sqlx::query(
            r#"
            INSERT OR IGNORE INTO upgrade_events
            (id, chain, proxy_address, program_slug, project_name, max_bounty_usd, event_kind, old_impl, new_impl, tx_hash, block_or_slot, diff_json, detected_at_utc)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
        )
        .bind(&id)
        .bind(chain.as_str())
        .bind(proxy_address)
        .bind(program_slug)
        .bind(project_name)
        .bind(max_bounty_usd)
        .bind(event_kind)
        .bind(old_impl)
        .bind(new_impl)
        .bind(tx_hash)
        .bind(block_or_slot as i64)
        .bind(diff_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn stats(&self) -> Result<ScopeStats> {
        let total_programs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bounty_programs")
            .fetch_one(&self.pool)
            .await?;
        let self_hosted_programs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM bounty_programs WHERE is_self_hosted != 0",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap_or(0);
        let total_contracts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scoped_contracts")
            .fetch_one(&self.pool)
            .await?;
        let known_proxies: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scoped_contracts WHERE proxy_impl IS NOT NULL AND proxy_impl != ''",
        )
        .fetch_one(&self.pool)
        .await?;
        let recorded_upgrades: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM upgrade_events")
            .fetch_one(&self.pool)
            .await?;
        let total_findings: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invariant_findings")
            .fetch_one(&self.pool)
            .await?;
        let high_crit_findings: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM invariant_findings WHERE severity_rank >= 3",
        )
        .fetch_one(&self.pool)
        .await?;
        let recorded_incidents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM drain_incidents")
            .fetch_one(&self.pool)
            .await?;
        let indexed_hacks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM protocol_hacks")
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0);
        let latest_hack = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT date_iso, project_name, amount_usd FROM protocol_hacks ORDER BY hack_date_utc DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .unwrap_or(None);
        let by_chain = sqlx::query_as::<_, (String, i64)>(
            "SELECT chain, COUNT(*) FROM scoped_contracts GROUP BY chain ORDER BY COUNT(*) DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(ScopeStats {
            total_programs,
            self_hosted_programs,
            total_contracts,
            known_proxies,
            recorded_upgrades,
            total_findings,
            high_crit_findings,
            recorded_incidents,
            indexed_hacks,
            latest_hack_date: latest_hack.as_ref().map(|h| h.0.clone()),
            latest_hack_project: latest_hack.as_ref().map(|h| h.1.clone()),
            latest_hack_amount_usd: latest_hack.as_ref().map(|h| h.2).unwrap_or(0),
            by_chain,
        })
    }

    /// Inserts or refreshes an invariant finding. Returns `true` if newly discovered or escalated in severity.
    pub async fn upsert_finding(&self, f: &InvariantFinding) -> Result<bool> {
        let now = chrono::Utc::now().timestamp();
        let prev_rank: Option<i64> = sqlx::query_scalar(
            "SELECT severity_rank FROM invariant_findings WHERE id = ?1",
        )
        .bind(&f.id)
        .fetch_optional(&self.pool)
        .await?;

        let new_rank = f.severity.rank();
        sqlx::query(
            r#"
            INSERT INTO invariant_findings (
                id, chain, program_slug, project_name, max_bounty_usd,
                scoped_address, target_address, severity, severity_rank,
                check_code, title, summary, evidence_json, first_seen_utc, last_seen_utc
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
            ON CONFLICT(id) DO UPDATE SET
                max_bounty_usd = excluded.max_bounty_usd,
                severity = excluded.severity,
                severity_rank = excluded.severity_rank,
                title = excluded.title,
                summary = excluded.summary,
                evidence_json = excluded.evidence_json,
                last_seen_utc = excluded.last_seen_utc
            "#,
        )
        .bind(&f.id)
        .bind(f.chain.as_str())
        .bind(&f.program_slug)
        .bind(&f.project_name)
        .bind(f.max_bounty_usd)
        .bind(&f.scoped_address)
        .bind(&f.target_address)
        .bind(f.severity.as_str())
        .bind(new_rank)
        .bind(&f.check_code)
        .bind(&f.title)
        .bind(&f.summary)
        .bind(&f.evidence_json)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(match prev_rank {
            None => true,
            Some(old) => new_rank > old,
        })
    }

    pub async fn top_findings(&self, min_rank: i64, limit: i64) -> Result<Vec<InvariantFinding>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                String,
                String,
                String,
                String,
                String,
                String,
                String,
            ),
        >(
            r#"
            SELECT id, chain, program_slug, project_name, max_bounty_usd,
                   scoped_address, target_address, severity, check_code,
                   title, summary, evidence_json
            FROM invariant_findings
            WHERE severity_rank >= ?1
            ORDER BY severity_rank DESC, max_bounty_usd DESC, last_seen_utc DESC
            LIMIT ?2
            "#,
        )
        .bind(min_rank)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (id, ch, slug, proj, max_b, scoped, target, sev, code, title, summary, ev) in rows {
            if let Some(chain) = Chain::from_slug(&ch) {
                out.push(InvariantFinding {
                    id,
                    chain,
                    program_slug: slug,
                    project_name: proj,
                    max_bounty_usd: max_b,
                    scoped_address: scoped,
                    target_address: target,
                    severity: FindingSeverity::from_str_lossy(&sev),
                    check_code: code,
                    title,
                    summary,
                    evidence_json: ev,
                });
            }
        }
        Ok(out)
    }

    pub async fn reset_unchecked_proxies(&self) -> Result<()> {
        sqlx::query("UPDATE scoped_contracts SET proxy_impl = NULL WHERE proxy_impl = ''")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn record_drain_incident(&self, inc: &DrainIncident) -> Result<bool> {
        let now = chrono::Utc::now().timestamp();
        let trace_json = serde_json::to_string(&inc.trace).unwrap_or_else(|_| "{}".to_string());
        let sig_json =
            serde_json::to_string(&inc.confidence_signals).unwrap_or_else(|_| "[]".to_string());
        let res = sqlx::query(
            r#"
            INSERT OR IGNORE INTO drain_incidents (
                id, chain, program_slug, project_name, max_bounty_usd,
                victim_contract, suspect_recipient, token_symbol, amount_usd,
                tx_hash, block_num, trace_json, confidence_score, confidence_signals_json,
                detected_at_utc
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            "#,
        )
        .bind(&inc.id)
        .bind(inc.chain.as_str())
        .bind(&inc.program_slug)
        .bind(&inc.project_name)
        .bind(inc.max_bounty_usd)
        .bind(&inc.victim_contract)
        .bind(&inc.suspect_recipient)
        .bind(&inc.token_symbol)
        .bind(inc.amount_usd)
        .bind(&inc.tx_hash)
        .bind(inc.block_num as i64)
        .bind(&trace_json)
        .bind(inc.confidence_score as i64)
        .bind(&sig_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn save_trace_report(&self, chain: Chain, rep: &ForensicTraceReport) -> Result<()> {
        let id = format!("{}:{}", chain.as_str(), rep.subject_address);
        let now = chrono::Utc::now().timestamp();
        let json_str = serde_json::to_string(rep).unwrap_or_else(|_| "{}".to_string());
        sqlx::query(
            r#"
            INSERT INTO forensic_traces (id, chain, subject_address, origin_funder, origin_label, report_json, traced_at_utc)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                origin_funder = excluded.origin_funder,
                origin_label = excluded.origin_label,
                report_json = excluded.report_json,
                traced_at_utc = excluded.traced_at_utc
            "#,
        )
        .bind(&id)
        .bind(chain.as_str())
        .bind(&rep.subject_address)
        .bind(&rep.origin_gas_funder)
        .bind(&rep.origin_entity_label)
        .bind(&json_str)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn recent_incidents(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String, String, String, String, i64, String, i64)>> {
        let rows = sqlx::query_as::<
            _,
            (String, String, String, String, String, i64, String, i64),
        >(
            r#"
            SELECT chain, project_name, victim_contract, suspect_recipient, token_symbol, amount_usd, tx_hash, detected_at_utc
            FROM drain_incidents
            ORDER BY detected_at_utc DESC
            LIMIT ?1
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Writes a local gitignored Markdown triage journal (`FINDINGS_JOURNAL.md`) from SQLite findings & incidents,
    /// preserving any existing `<!-- MANUAL_TRIAGE_START --> ... <!-- MANUAL_TRIAGE_END -->` block.
    pub async fn export_markdown_journal(&self, path: &Path) -> Result<usize> {
        let preserved_manual = std::fs::read_to_string(path)
            .ok()
            .and_then(|existing| {
                let s_tag = "<!-- MANUAL_TRIAGE_START -->";
                let e_tag = "<!-- MANUAL_TRIAGE_END -->";
                let start = existing.find(s_tag)?;
                let end = existing.find(e_tag)? + e_tag.len();
                (end > start).then(|| existing[start..end].to_string())
            });

        let findings = self.top_findings(1, 1000).await?;
        let incidents = self.recent_incidents(50).await?;

        let mut out = String::new();
        out.push_str("# Hiruko - Private Whitehat Findings & Forensics Journal\n\n");
        out.push_str("> PRIVATE LOCAL FILE (gitignored - NEVER commit or publish unpatched findings).\n");
        out.push_str(&format!(
            "> Last refreshed: {} UTC\n\n",
            chrono::Utc::now().format("%Y-%m-%d %H:%M:%S")
        ));

        if let Some(manual_block) = preserved_manual {
            out.push_str(&manual_block);
            out.push_str("\n\n");
        }

        let highs: Vec<&InvariantFinding> = findings
            .iter()
            .filter(|f| f.severity.rank() >= 3)
            .collect();
        let meds: Vec<&InvariantFinding> = findings
            .iter()
            .filter(|f| f.severity.rank() == 2)
            .collect();
        let infos: usize = findings.iter().filter(|f| f.severity.rank() == 1).count();

        out.push_str(&format!(
            "## Summary ({} findings, {} drain incidents)\n\n- **CRITICAL / HIGH**: {}\n- **MEDIUM**: {}\n- **INFO (Watchlist)**: {}\n- **Recorded Drain Incidents**: {}\n\n",
            findings.len(),
            incidents.len(),
            highs.len(),
            meds.len(),
            infos,
            incidents.len()
        ));

        out.push_str("## 1. High-Priority Triage Queue (HIGH / CRITICAL)\n\n");
        if highs.is_empty() {
            out.push_str("_No HIGH/CRITICAL findings recorded yet._\n\n");
        } else {
            for (i, f) in highs.iter().enumerate() {
                out.push_str(&format!(
                    "### 1.{} [{}] {} ({}) - `{}` (Max Bounty: ${})\n",
                    i + 1,
                    f.severity,
                    f.project_name,
                    f.chain,
                    f.check_code,
                    f.max_bounty_usd
                ));
                out.push_str(&format!("- **Program**: {}\n", bounty_program_url(&f.program_slug)));
                out.push_str(&format!(
                    "- **In-Scope Address**: [{}]({})\n",
                    f.scoped_address,
                    f.chain.explorer_address_url(&f.scoped_address)
                ));
                out.push_str(&format!(
                    "- **Target Address**: [{}]({})\n",
                    f.target_address,
                    f.chain.explorer_address_url(&f.target_address)
                ));
                out.push_str(&format!("- **Summary**: {}\n", f.summary));
                out.push_str(&format!("- **Evidence**: `{}`\n\n", f.evidence_json));
            }
        }

        out.push_str("## 2. Medium-Severity & Architectural Observations\n\n");
        out.push_str("| Severity | Project | Chain | Max Bounty | Check Code | Scoped Address | Target Address |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for f in &meds {
            let short_t = if f.target_address.len() > 12 {
                format!("{}..", &f.target_address[..10])
            } else {
                f.target_address.clone()
            };
            out.push_str(&format!(
                "| `{}` | {} | `{}` | ${} | `{}` | `{}` | [{}]({}) |\n",
                f.severity,
                f.project_name,
                f.chain,
                f.max_bounty_usd,
                f.check_code,
                f.scoped_address,
                short_t,
                f.chain.explorer_address_url(&f.target_address)
            ));
        }

        if !incidents.is_empty() {
            out.push_str("\n## 3. Anomalous Outflow / Drain Incidents\n\n");
            for (ch, proj, victim, suspect, sym, usd, tx, _ts) in &incidents {
                out.push_str(&format!(
                    "- **{}** (`{}`): ~${} `{}` from `{}` -> suspect `{}` (tx `{}`)\n",
                    proj, ch, usd, sym, victim, suspect, tx
                ));
            }
        }

        std::fs::write(path, out)?;
        Ok(findings.len())
    }

    pub async fn top_programs(&self, limit: i64) -> Result<Vec<(String, String, i64, i64)>> {
        let rows = sqlx::query_as::<_, (String, String, i64, i64)>(
            r#"
            SELECT p.project, p.slug, p.max_bounty_usd, COUNT(c.address)
            FROM bounty_programs p
            LEFT JOIN scoped_contracts c ON c.program_slug = p.slug
            GROUP BY p.slug
            HAVING COUNT(c.address) > 0
            ORDER BY p.max_bounty_usd DESC
            LIMIT ?1
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn recent_upgrades(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String, String, String, String, i64)>> {
        let rows = sqlx::query_as::<_, (String, String, String, String, String, i64)>(
            r#"
            SELECT chain, project_name, proxy_address, new_impl, tx_hash, detected_at_utc
            FROM upgrade_events
            ORDER BY detected_at_utc DESC
            LIMIT ?1
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn upsert_protocol_hacks(&self, hacks: &[ProtocolHack]) -> Result<usize> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin().await?;
        let mut inserted = 0usize;
        for h in hacks {
            sqlx::query(
                r#"
                INSERT INTO protocol_hacks (
                    id, project_name, canonical_key, hack_date_utc, date_iso,
                    amount_usd, chains, classification, technique, target_type,
                    bridge_hack, source_url, attacker_address, victim_address, attack_tx, indexed_at_utc
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                ON CONFLICT(id) DO UPDATE SET
                    amount_usd = MAX(protocol_hacks.amount_usd, excluded.amount_usd),
                    chains = CASE WHEN excluded.chains != '' THEN excluded.chains ELSE protocol_hacks.chains END,
                    classification = CASE WHEN excluded.classification != '' THEN excluded.classification ELSE protocol_hacks.classification END,
                    technique = CASE WHEN excluded.technique != '' THEN excluded.technique ELSE protocol_hacks.technique END,
                    source_url = CASE WHEN excluded.source_url != '' THEN excluded.source_url ELSE protocol_hacks.source_url END,
                    attacker_address = CASE WHEN excluded.attacker_address != '' THEN excluded.attacker_address ELSE protocol_hacks.attacker_address END,
                    victim_address = CASE WHEN excluded.victim_address != '' THEN excluded.victim_address ELSE protocol_hacks.victim_address END,
                    attack_tx = CASE WHEN excluded.attack_tx != '' THEN excluded.attack_tx ELSE protocol_hacks.attack_tx END,
                    indexed_at_utc = excluded.indexed_at_utc
                "#,
            )
            .bind(&h.id)
            .bind(&h.project_name)
            .bind(&h.canonical_key)
            .bind(h.hack_date_utc)
            .bind(&h.date_iso)
            .bind(h.amount_usd)
            .bind(&h.chains)
            .bind(&h.classification)
            .bind(&h.technique)
            .bind(&h.target_type)
            .bind(if h.bridge_hack { 1i64 } else { 0i64 })
            .bind(&h.source_url)
            .bind(&h.attacker_address)
            .bind(&h.victim_address)
            .bind(&h.attack_tx)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            inserted += 1;
        }
        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn clear_findings(&self, filter: Option<&str>) -> Result<u64> {
        let mode = filter.unwrap_or("all").trim();
        let res = match mode.to_ascii_lowercase().as_str() {
            "" | "all" => {
                sqlx::query("DELETE FROM invariant_findings")
                    .execute(&self.pool)
                    .await?
            }
            "high" | "critical" => {
                sqlx::query("DELETE FROM invariant_findings WHERE severity_rank >= 3")
                    .execute(&self.pool)
                    .await?
            }
            "medium" | "med" | "low" | "info" => {
                sqlx::query("DELETE FROM invariant_findings WHERE severity_rank <= 2")
                    .execute(&self.pool)
                    .await?
            }
            other => {
                let pat = format!("%{}%", other);
                sqlx::query(
                    "DELETE FROM invariant_findings WHERE LOWER(project_name) LIKE ?1 OR LOWER(target_address) LIKE ?1 OR LOWER(check_code) LIKE ?1",
                )
                .bind(pat)
                .execute(&self.pool)
                .await?
            }
        };
        Ok(res.rows_affected())
    }

    pub async fn latest_hacks(&self, limit: i64) -> Result<Vec<ProtocolHack>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                i64,
                String,
                i64,
                String,
                String,
                String,
                String,
                i64,
                String,
                String,
                String,
                String,
            ),
        >(
            r#"
            SELECT id, project_name, canonical_key, hack_date_utc, date_iso,
                   amount_usd, chains, classification, technique, target_type,
                   bridge_hack, source_url, attacker_address, victim_address, attack_tx
            FROM protocol_hacks
            ORDER BY hack_date_utc DESC, amount_usd DESC
            LIMIT ?1
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, proj, key, ts, iso, usd, chains, cls, tech, ttype, br, url, atk, vic, tx)| {
                    ProtocolHack {
                        id,
                        project_name: proj,
                        canonical_key: key,
                        hack_date_utc: ts,
                        date_iso: iso,
                        amount_usd: usd,
                        chains,
                        classification: cls,
                        technique: tech,
                        target_type: ttype,
                        bridge_hack: br != 0,
                        source_url: url,
                        attacker_address: atk,
                        victim_address: vic,
                        attack_tx: tx,
                    }
                },
            )
            .collect())
    }

    pub async fn hacks_for_project(&self, query: &str, limit: i64) -> Result<Vec<ProtocolHack>> {
        let q_clean: String = query
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        let pattern = format!("%{}%", query.trim().to_ascii_lowercase());
        let key_pat = format!("%{}%", q_clean);
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                i64,
                String,
                i64,
                String,
                String,
                String,
                String,
                i64,
                String,
                String,
                String,
                String,
            ),
        >(
            r#"
            SELECT id, project_name, canonical_key, hack_date_utc, date_iso,
                   amount_usd, chains, classification, technique, target_type,
                   bridge_hack, source_url, attacker_address, victim_address, attack_tx
            FROM protocol_hacks
            WHERE LOWER(project_name) LIKE ?1 OR canonical_key LIKE ?2
            ORDER BY hack_date_utc DESC, amount_usd DESC
            LIMIT ?3
            "#,
        )
        .bind(pattern)
        .bind(key_pat)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, proj, key, ts, iso, usd, chains, cls, tech, ttype, br, url, atk, vic, tx)| {
                    ProtocolHack {
                        id,
                        project_name: proj,
                        canonical_key: key,
                        hack_date_utc: ts,
                        date_iso: iso,
                        amount_usd: usd,
                        chains,
                        classification: cls,
                        technique: tech,
                        target_type: ttype,
                        bridge_hack: br != 0,
                        source_url: url,
                        attacker_address: atk,
                        victim_address: vic,
                        attack_tx: tx,
                    }
                },
            )
            .collect())
    }

    pub async fn search_bounty_programs(
        &self,
        source_filter: Option<&str>,
        chain_filter: Option<Chain>,
        free_only: bool,
        search_query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(BountyProgram, i64)>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                i64,
                i64,
                i64,
                i64,
                String,
                String,
                String,
                String,
                i64,
                String,
                i64,
            ),
        >(
            r#"
            SELECT p.slug, p.project, p.max_bounty_usd, p.kyc_required, p.pay_to_submit,
                   p.submission_fee_usd, p.ecosystems, p.updated_date, p.sources,
                   p.submission_url, p.is_self_hosted, p.github_repos,
                   COUNT(c.address) as cnt
            FROM bounty_programs p
            LEFT JOIN scoped_contracts c ON c.program_slug = p.slug
            GROUP BY p.slug
            ORDER BY p.max_bounty_usd DESC, cnt DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let chain_contracts: Option<HashSet<String>> = if let Some(ch) = chain_filter {
            let slugs = sqlx::query_scalar::<_, String>(
                "SELECT DISTINCT program_slug FROM scoped_contracts WHERE chain = ?1",
            )
            .bind(ch.as_str())
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .collect();
            Some(slugs)
        } else {
            None
        };

        let src_lc = source_filter.map(|s| s.trim().to_ascii_lowercase());
        let q_lc = search_query.map(|s| s.trim().to_ascii_lowercase());

        let mut out = Vec::new();
        for (
            slug,
            project,
            max_b,
            kyc,
            paid,
            fee,
            eco,
            upd,
            srcs,
            sub_url,
            self_h,
            repos,
            cnt,
        ) in rows
        {
            if free_only && paid != 0 {
                continue;
            }
            if let Some(ref allowed_slugs) = chain_contracts {
                let eco_match = chain_filter
                    .map(|ch| eco.to_ascii_lowercase().contains(ch.as_str()))
                    .unwrap_or(false);
                if !allowed_slugs.contains(&slug) && !eco_match {
                    continue;
                }
            }
            if let Some(ref sf) = src_lc {
                if sf == "self-hosted" || sf == "self" || sf == "direct" {
                    if self_h == 0 && !srcs.to_ascii_lowercase().contains("self") {
                        continue;
                    }
                } else if !srcs.to_ascii_lowercase().contains(sf)
                    && !slug.to_ascii_lowercase().starts_with(sf)
                {
                    continue;
                }
            }
            if let Some(ref q) = q_lc {
                if !project.to_ascii_lowercase().contains(q)
                    && !slug.to_ascii_lowercase().contains(q)
                    && !eco.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
            }
            out.push((
                BountyProgram {
                    slug,
                    project,
                    max_bounty_usd: max_b,
                    kyc_required: kyc != 0,
                    pay_to_submit: paid != 0,
                    submission_fee_usd: fee,
                    ecosystems: eco,
                    updated_date: upd,
                    sources: srcs,
                    submission_url: sub_url,
                    is_self_hosted: self_h != 0,
                    github_repos: repos,
                },
                cnt,
            ));
            if out.len() >= limit as usize {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn schema_migrates_and_persists_multi_source_bounties_and_hacks() {
        let storage = Storage::connect("sqlite::memory:").await.unwrap();
        let progs = vec![
            BountyProgram {
                slug: "self:hyperliquid.xyz".to_string(),
                project: "Hyperliquid".to_string(),
                max_bounty_usd: 1_000_000,
                kyc_required: false,
                pay_to_submit: false,
                submission_fee_usd: 0,
                ecosystems: "ethereum,arbitrum".to_string(),
                updated_date: "2026-12-01".to_string(),
                sources: "self-hosted".to_string(),
                submission_url: "https://hyperliquid.gitbook.io/hyperliquid-docs/bug-bounty".to_string(),
                is_self_hosted: true,
                github_repos: "https://github.com/hyperliquid-dex/node".to_string(),
            },
            BountyProgram {
                slug: "morpho".to_string(),
                project: "Morpho".to_string(),
                max_bounty_usd: 2_500_000,
                kyc_required: true,
                pay_to_submit: false,
                submission_fee_usd: 0,
                ecosystems: "ethereum,base".to_string(),
                updated_date: "2026-12-10".to_string(),
                sources: "cantina,immunefi".to_string(),
                submission_url: "https://cantina.xyz/bounties/morpho".to_string(),
                is_self_hosted: false,
                github_repos: "https://github.com/morpho-org/morpho-blue".to_string(),
            },
        ];
        let contracts = vec![ScopedContract {
            chain: Chain::Base,
            address: "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb".to_string(),
            program_slug: "morpho".to_string(),
            project_name: "Morpho".to_string(),
            max_bounty_usd: 2_500_000,
            pay_to_submit: false,
            submission_fee_usd: 0,
            description: "Morpho Blue Singleton".to_string(),
            source_url: "https://basescan.org/address/0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb".to_string(),
            proxy_impl: None,
            parent_factory: None,
        }];
        storage.upsert_scope_snapshot(&progs, &contracts).await.unwrap();

        let hacks = vec![ProtocolHack {
            id: "euler-2023-03-13".to_string(),
            project_name: "Euler Finance".to_string(),
            canonical_key: "eulerfinance".to_string(),
            hack_date_utc: 1678665600,
            date_iso: "2023-03-13".to_string(),
            amount_usd: 197_000_000,
            chains: "Ethereum".to_string(),
            classification: "Flashloan".to_string(),
            technique: "DonateToReserves Health Check Bypass".to_string(),
            target_type: "DeFi Lending".to_string(),
            bridge_hack: false,
            source_url: "https://rekt.news/euler-rekt/".to_string(),
            attacker_address: "0xb66cd966670d962c227b3eaba30a872dbfb995db".to_string(),
            victim_address: "0x27182842e098f60e3d576794a5bffb0777e025d3".to_string(),
            attack_tx: "0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d".to_string(),
        }];
        storage.upsert_protocol_hacks(&hacks).await.unwrap();

        let st = storage.stats().await.unwrap();
        assert_eq!(st.total_programs, 2);
        assert_eq!(st.self_hosted_programs, 1);
        assert_eq!(st.indexed_hacks, 1);
        assert_eq!(st.latest_hack_date.as_deref(), Some("2023-03-13"));

        let sh = storage
            .search_bounty_programs(Some("self-hosted"), None, true, None, 10)
            .await
            .unwrap();
        assert_eq!(sh.len(), 1);
        assert_eq!(sh[0].0.project, "Hyperliquid");

        let eh = storage.hacks_for_project("Euler", 5).await.unwrap();
        assert_eq!(eh.len(), 1);
        assert_eq!(eh[0].amount_usd, 197_000_000);
    }
}
