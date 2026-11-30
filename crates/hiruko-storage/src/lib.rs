use anyhow::Result;
use hiruko_common::{
    bounty_program_url, BountyProgram, Chain, DrainIncident, FindingSeverity, ForensicTraceReport,
    InvariantFinding, RadarAlert, ScopedContract,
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
    pub total_contracts: i64,
    pub known_proxies: i64,
    pub recorded_upgrades: i64,
    pub total_findings: i64,
    pub high_crit_findings: i64,
    pub recorded_incidents: i64,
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
            sqlx::query(
                r#"
                INSERT INTO bounty_programs (slug, project, max_bounty_usd, kyc_required, pay_to_submit, submission_fee_usd, ecosystems, updated_date, first_seen_utc, last_seen_utc)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
                ON CONFLICT(slug) DO UPDATE SET
                    project = excluded.project,
                    max_bounty_usd = excluded.max_bounty_usd,
                    kyc_required = excluded.kyc_required,
                    pay_to_submit = excluded.pay_to_submit,
                    submission_fee_usd = excluded.submission_fee_usd,
                    ecosystems = excluded.ecosystems,
                    updated_date = excluded.updated_date,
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
                INSERT INTO scoped_contracts (chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit, submission_fee_usd, description, source_url, proxy_impl, first_seen_utc, last_seen_utc)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
                ON CONFLICT(chain, address) DO UPDATE SET
                    program_slug = excluded.program_slug,
                    project_name = excluded.project_name,
                    max_bounty_usd = excluded.max_bounty_usd,
                    pay_to_submit = excluded.pay_to_submit,
                    submission_fee_usd = excluded.submission_fee_usd,
                    description = excluded.description,
                    source_url = excluded.source_url,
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
            ),
        >(
            r#"
            SELECT chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit, submission_fee_usd, description, source_url, proxy_impl
            FROM scoped_contracts
            ORDER BY pay_to_submit ASC, max_bounty_usd DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (ch, addr, slug, proj, max_b, paid, fee_usd, desc, url, impl_addr) in rows {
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
            ),
        >(
            r#"
            SELECT chain, address, program_slug, project_name, max_bounty_usd, pay_to_submit, submission_fee_usd, description, source_url, proxy_impl
            FROM scoped_contracts
            WHERE last_scanned_utc = 0
            ORDER BY pay_to_submit ASC, max_bounty_usd DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (ch, addr, slug, proj, max_b, paid, fee_usd, desc, url, impl_addr) in rows {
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
        let by_chain = sqlx::query_as::<_, (String, i64)>(
            "SELECT chain, COUNT(*) FROM scoped_contracts GROUP BY chain ORDER BY COUNT(*) DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(ScopeStats {
            total_programs,
            total_contracts,
            known_proxies,
            recorded_upgrades,
            total_findings,
            high_crit_findings,
            recorded_incidents,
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
        let res = sqlx::query(
            r#"
            INSERT OR IGNORE INTO drain_incidents (
                id, chain, program_slug, project_name, max_bounty_usd,
                victim_contract, suspect_recipient, token_symbol, amount_usd,
                tx_hash, block_num, trace_json, detected_at_utc
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
}
