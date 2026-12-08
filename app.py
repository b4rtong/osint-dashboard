import sqlite3
from pathlib import Path
import pandas as pd
import streamlit as st

DB_PATH = Path("data/threat_intel.db")

st.set_page_config(
    page_title="OSINT Dashboard | Fusing Information Into Intelligence",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_data(ttl=300)
def load_table(table_name: str, order_by: str) -> pd.DataFrame:
    if not DB_PATH.exists():
        return pd.DataFrame()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?;",
            (table_name,),
        )
        if not cursor.fetchone():
            return pd.DataFrame()

        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table_name});").fetchall()}
        valid_clauses = [
            clause.strip()
            for clause in order_by.split(",")
            if clause.strip().split()[0] in cols
        ]
        order_sql = f" ORDER BY {', '.join(valid_clauses)}" if valid_clauses else ""
        return pd.read_sql_query(f"SELECT * FROM {table_name}{order_sql};", conn)


def render_cyber_tab(df: pd.DataFrame) -> None:
    st.subheader("Cyber & Vulnerability Triage (CISA Known Exploited Vulnerabilities)")
    if df.empty:
        st.warning("No CISA KEV records found. Run `python ingest.py` to populate `vulnerabilities`.")
        return

    with st.expander("Filter Cyber Vulnerability Queue", expanded=True):
        f1, f2, f3, f4 = st.columns(4)
        priorities = sorted(df["triage_priority"].unique().tolist())
        selected_priorities = f1.multiselect(
            "Triage Priority Tier",
            options=priorities,
            default=priorities,
            key="kev_priority",
        )

        ransomware_options = sorted(df["known_ransomware_use"].unique().tolist())
        selected_ransomware = f2.multiselect(
            "Known Ransomware Use",
            options=ransomware_options,
            default=ransomware_options,
            key="kev_ransomware",
        )

        vendors = sorted(df["vendor_project"].unique().tolist())
        selected_vendors = f3.multiselect(
            "Vendor / Project",
            options=vendors,
            default=[],
            key="kev_vendors",
        )

        keyword = f4.text_input(
            "Keyword / CVE Search",
            placeholder="e.g., CVE-2026, Ivanti, Cisco...",
            key="kev_keyword",
        ).strip()

    filtered = df[
        df["triage_priority"].isin(selected_priorities)
        & df["known_ransomware_use"].isin(selected_ransomware)
    ]
    if selected_vendors:
        filtered = filtered[filtered["vendor_project"].isin(selected_vendors)]
    if keyword:
        mask = (
            filtered["cve_id"].str.contains(keyword, case=False, na=False)
            | filtered["vendor_project"].str.contains(keyword, case=False, na=False)
            | filtered["product"].str.contains(keyword, case=False, na=False)
            | filtered["vulnerability_name"].str.contains(keyword, case=False, na=False)
            | filtered["short_description"].str.contains(keyword, case=False, na=False)
        )
        filtered = filtered[mask]

    c1, c2, c3, c4 = st.columns(4)
    critical_count = int((filtered["triage_priority"].str.startswith("CRITICAL")).sum())
    elevated_count = int((filtered["triage_priority"].str.startswith("ELEVATED")).sum())
    ransomware_count = int((filtered["known_ransomware_use"].str.lower() == "known").sum())

    c1.metric("Filtered CVEs", f"{len(filtered):,}")
    c2.metric("Critical (Active Ransomware 30d)", f"{critical_count:,}")
    c3.metric("Elevated (Newly Added 14d)", f"{elevated_count:,}")
    c4.metric("Total Ransomware-Linked", f"{ransomware_count:,}")

    st.divider()

    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.markdown("#### Triage Priority Distribution")
        priority_counts = (
            filtered["triage_priority"]
            .value_counts()
            .rename_axis("Priority Tier")
            .reset_index(name="Count")
        )
        st.bar_chart(priority_counts, x="Priority Tier", y="Count", width="stretch")
        st.caption(
            "Source: CISA Known Exploited Vulnerabilities (KEV) Catalog (cisa.gov) • "
            "Derived via deterministic age & ransomware triage logic"
        )

    with chart_right:
        st.markdown("#### Top 10 Affected Vendors")
        top_vendors = (
            filtered["vendor_project"]
            .value_counts()
            .head(10)
            .rename_axis("Vendor")
            .reset_index(name="Vulnerabilities")
        )
        st.bar_chart(top_vendors, x="Vendor", y="Vulnerabilities", width="stretch")
        st.caption("Source: CISA Known Exploited Vulnerabilities (KEV) Catalog (cisa.gov)")

    st.divider()

    st.markdown("#### Prioritized Vulnerability Queue")

    display_cols = [
        "triage_priority",
        "cve_id",
        "vendor_project",
        "product",
        "vulnerability_name",
        "date_added",
        "due_date",
        "known_ransomware_use",
    ]
    st.dataframe(filtered[display_cols], width="stretch", hide_index=True)
    st.caption(
        "Source: CISA Known Exploited Vulnerabilities (KEV) Catalog (cisa.gov) • "
        "Select any CVE in the drill-down below for NIST NVD & remediation details"
    )

    if not filtered.empty:
        st.markdown("#### Vulnerability Assessment & Remediation Drill-Down")
        selected_cve = st.selectbox(
            "Select a CVE to inspect analytical summary and required action:",
            options=filtered["cve_id"].tolist(),
            key="kev_drilldown",
        )
        record = filtered[filtered["cve_id"] == selected_cve].iloc[0]
        with st.container(border=True):
            st.markdown(f"### {record['cve_id']} — {record['vulnerability_name']}")
            m1, m2, m3, m4 = st.columns(4)
            m1.markdown(f"**Vendor:** {record['vendor_project']}")
            m2.markdown(f"**Product:** {record['product']}")
            m3.markdown(f"**Triage Tier:** {record['triage_priority']}")
            m4.markdown(f"**Remediation Due:** {record['due_date']}")
            st.markdown(f"**Analytical Summary:** {record['short_description']}")
            st.info(f"**Required Action:** {record['required_action']}")


def apply_stressor_ranking(df: pd.DataFrame) -> pd.DataFrame:
    """Rank Workforce Stressors:
    1. 🚨 Breaking: first_seen_utc within last 24 hours (newest first)
    2. ▲ Trending Up: >24h old AND new article added on last ingest run (last_run_increment > 0)
    3. — Steady: >24h old, no new articles last run, but active within last 48 hours
    4. ▼ Cooling: no new articles added in last 48 hours
    """
    if df.empty:
        return df

    work = df.copy()
    now = pd.Timestamp.now(tz="UTC")

    first_seen = pd.to_datetime(
        work.get("first_seen_utc", work.get("last_updated_utc")),
        utc=True,
        errors="coerce",
    ).fillna(now)

    last_seen = pd.to_datetime(
        work.get("last_seen_utc", work.get("last_updated_utc")),
        utc=True,
        errors="coerce",
    ).fillna(first_seen)

    inc = pd.to_numeric(work.get("last_run_increment", 0), errors="coerce").fillna(0)

    is_breaking = (now - first_seen) <= pd.Timedelta(hours=24)
    is_stale_48h = (now - last_seen) > pd.Timedelta(hours=48)
    is_trending_up = (~is_breaking) & (inc > 0)

    def _classify(idx):
        if is_breaking.loc[idx]:
            return 1, "🚨 Breaking"
        if is_trending_up.loc[idx]:
            return 2, "▲"
        if is_stale_48h.loc[idx]:
            return 4, "▼"
        return 3, "—"

    classified = [_classify(i) for i in work.index]
    work["_tier_rank"] = [c[0] for c in classified]
    work["Trend"] = [c[1] for c in classified]
    work["Date First Seen"] = first_seen.dt.strftime("%Y-%m-%d %H:%M UTC")
    work["_sort_ts"] = last_seen

    work = work.sort_values(
        by=["_tier_rank", "_sort_ts"],
        ascending=[True, False],
    )
    return work


def apply_stressor_ranking(df: pd.DataFrame) -> pd.DataFrame:
    """Rank Workforce Stressors & Espionage Triggers:
    1. 🚨 Breaking: first_seen_utc within last 24 hours (newest first)
    2. ▲ Trending Up: >24h old AND new article added on last ingest run (last_run_increment > 0)
    3. — Steady: >24h old, no new articles last run, but active within last 48 hours
    4. ▼ Cooling: no new articles added in last 48 hours
    """
    if df.empty:
        return df

    work = df.copy()
    now = pd.Timestamp.now(tz="UTC")

    fallback_series = (
        work["last_updated_utc"]
        if "last_updated_utc" in work.columns
        else pd.Series(now, index=work.index)
    )
    first_raw = work["first_seen_utc"] if "first_seen_utc" in work.columns else fallback_series
    last_raw = work["last_seen_utc"] if "last_seen_utc" in work.columns else first_raw

    first_seen = pd.to_datetime(first_raw, utc=True, errors="coerce").fillna(now)
    last_seen = pd.to_datetime(last_raw, utc=True, errors="coerce").fillna(first_seen)

    inc_raw = (
        work["last_run_increment"]
        if "last_run_increment" in work.columns
        else pd.Series(0, index=work.index)
    )
    inc = pd.to_numeric(inc_raw, errors="coerce").fillna(0)

    is_breaking = (now - first_seen) <= pd.Timedelta(hours=24)
    is_stale_48h = (now - last_seen) > pd.Timedelta(hours=48)
    is_trending_up = (~is_breaking) & (inc > 0)

    def _classify(idx):
        if is_breaking.loc[idx]:
            return 1, "🚨 Breaking"
        if is_trending_up.loc[idx]:
            return 2, "▲"
        if is_stale_48h.loc[idx]:
            return 4, "▼"
        return 3, "—"

    classified = [_classify(i) for i in work.index]
    work["_tier_rank"] = [c[0] for c in classified]
    work["Trend"] = [c[1] for c in classified]
    work["Date First Seen"] = first_seen.dt.strftime("%Y-%m-%d %H:%M UTC")
    work["_sort_ts"] = last_seen

    return work.sort_values(
        by=["_tier_rank", "_sort_ts"],
        ascending=[True, False],
    )


def render_economic_risk_tab(
    targets_df: pd.DataFrame,
    triggers_df: pd.DataFrame,
    kev_df: pd.DataFrame,
    rank_df: pd.DataFrame | None = None,
) -> None:
    st.subheader("Strategic Insider Threat & Economic Espionage Risk Model")
    st.caption(
        "Fusing high-value federal R&D/defense contract exposure (USAspending.gov) with emerging technology vectors, "
        "workforce stress indicators, and trade-secret enforcement telemetry (Google News RSS)."
    )

    if targets_df.empty and triggers_df.empty:
        st.warning("Economic risk tables are empty. Run `python ingest.py` to populate data.")
        return

    # --- Analyst BLUF Synthesis Box ---
    with st.container(border=True):
        st.markdown("#### Analyst BLUF Assessment (All-Source Synthesis)")
        default_bluf = (
            "BLUF: Foreign intelligence and economic espionage collection risk remains highest across prime defense "
            "and dual-use contractors holding concentrated R&D obligations in Artificial Intelligence, Aerospace, and "
            "Semiconductors. Overlapping workforce restructuring indicators with high-value IP portfolios elevates "
            "pre-departure insider exfiltration risk—warranting heightened DLP monitoring, exit-interview rigor, and "
            "supply-chain vetting across Tier 1 targets."
        )
        st.text_area(
            "Executive Takeaway (Editable live for briefings & portfolio walkthroughs):",
            value=default_bluf,
            height=105,
            key="analyst_bluf_note",
        )

    # --- Filters ---
    with st.expander("Filter Economic Targets & Insider Risk Signals", expanded=True):
        ef1, ef2, ef3 = st.columns(3)
        all_sectors = sorted(
            list(
                set(targets_df["tech_sector"].dropna().tolist() if not targets_df.empty else [])
                | set(triggers_df["tech_sector"].dropna().tolist() if not triggers_df.empty else [])
            )
        )
        selected_sectors = ef1.multiselect(
            "Emerging Technology Sector",
            options=all_sectors,
            default=all_sectors,
            key="econ_sectors",
        )

        tiers = (
            sorted(targets_df["targeting_risk_tier"].unique().tolist())
            if not targets_df.empty
            else []
        )
        selected_tiers = ef2.multiselect(
            "Targeting Risk Tier",
            options=tiers,
            default=tiers,
            key="econ_tiers",
        )

        econ_keyword = ef3.text_input(
            "Entity / Technology Keyword",
            placeholder="e.g., Lockheed, Raytheon, AI, Semiconductor...",
            key="econ_keyword",
        ).strip()

    f_targets = targets_df.copy()
    if not f_targets.empty:
        f_targets = f_targets[
            f_targets["tech_sector"].isin(selected_sectors)
            & f_targets["targeting_risk_tier"].isin(selected_tiers)
        ]
        if econ_keyword:
            mask = (
                f_targets["recipient_name"].str.contains(econ_keyword, case=False, na=False)
                | f_targets["awarding_agency"].str.contains(econ_keyword, case=False, na=False)
                | f_targets["description"].str.contains(econ_keyword, case=False, na=False)
            )
            f_targets = f_targets[mask]

    f_triggers = triggers_df.copy()
    if not f_triggers.empty:
        f_triggers = f_triggers[f_triggers["tech_sector"].isin(selected_sectors)]
        if econ_keyword:
            mask = f_triggers["title"].str.contains(econ_keyword, case=False, na=False)
            f_triggers = f_triggers[mask]

    # --- KPI Strip ---
    k1, k2, k3, k4 = st.columns(4)
    total_obligations = f_targets["award_amount"].sum() if not f_targets.empty else 0.0
    tier1_targets = (
        int((f_targets["targeting_risk_tier"].str.startswith("TIER 1")).sum())
        if not f_targets.empty
        else 0
    )
    stress_signals = (
        int((f_triggers["signal_category"] == "Workforce Stress & Restructuring").sum())
        if not f_triggers.empty
        else 0
    )
    espionage_signals = (
        int((f_triggers["signal_category"] == "Trade Secret & Espionage Enforcement").sum())
        if not f_triggers.empty
        else 0
    )

    k1.metric("Tracked R&D / Defense Obligations", f"${total_obligations / 1e9:,.2f}B")
    k2.metric("Tier 1 Prime Espionage Targets", f"{tier1_targets:,}")
    k3.metric("Workforce Stress / Layoff Signals", f"{stress_signals:,}")
    k4.metric("Trade Secret / Espionage Cases", f"{espionage_signals:,}")

    st.divider()

    # --- Visual Analytics: Top 10 Most Lucrative Targets & Emerging Tech Concentration ---
    col_left, col_right = st.columns(2)


    with col_left:
        st.markdown("#### Top 10 Most Lucrative Prime Targets (Federal R&D / Defense)")
        if not f_targets.empty:
            top_companies = (
                f_targets.groupby("recipient_name", as_index=False)
                .agg({"award_amount": "sum"})
                .sort_values(by="award_amount", ascending=False)
                .head(10)
            )
            top_companies["Obligations ($M)"] = (top_companies["award_amount"] / 1e6).round(1)
            st.bar_chart(
                top_companies,
                x="recipient_name",
                y="Obligations ($M)",
                width="stretch",
            )
            st.caption(
                "Source: USAspending.gov Award Search API (api.usaspending.gov) • "
                "Federal prime R&D & defense contracts (FY2025–FY2026)"
            )
        else:
            st.info("No target awards match current filters.")

    with col_right:
        st.markdown("#### Emerging Technologies Driving Collection Interest")
        if not f_targets.empty:
            sector_obligations = (
                f_targets.groupby("tech_sector", as_index=False)
                .agg({"award_amount": "sum"})
                .sort_values(by="award_amount", ascending=False)
            )
            sector_obligations["Obligations ($M)"] = (
                sector_obligations["award_amount"] / 1e6
            ).round(1)
            st.bar_chart(
                sector_obligations,
                x="tech_sector",
                y="Obligations ($M)",
                width="stretch",
            )
            st.caption(
                "Source: USAspending.gov Award Search API (api.usaspending.gov) • "
                "Classified by emerging technology vertical"
            )
        else:
            st.info("No target awards match current filters.")


    st.divider()

    # --- Cross-Thread Correlation Check ---
    st.markdown("#### Cross-Thread Convergence Matrix (High-Value Targets vs. External Risk Signals)")
    if not f_targets.empty:
        company_summary = (
            f_targets.groupby(["recipient_name", "tech_sector", "targeting_risk_tier"], as_index=False)
            .agg(
                total_awards=("award_id", "count"),
                total_obligations=("award_amount", "sum"),
                primary_agency=("awarding_agency", "first"),
            )
            .sort_values(by="total_obligations", ascending=False)
        )

        # Separate news trigger headlines by signal category for distinct column matching
        if not f_triggers.empty:
            stress_titles = (
                f_triggers[f_triggers["signal_category"] == "Workforce Stress & Restructuring"][
                    "title"
                ]
                .dropna()
                .tolist()
            )
            espionage_titles = (
                f_triggers[f_triggers["signal_category"] == "Trade Secret & Espionage Enforcement"][
                    "title"
                ]
                .dropna()
                .tolist()
            )
        else:
            stress_titles = []
            espionage_titles = []

        # Pre-sort KEV records newest-first so any matched CVE link points to the most recent vulnerability
        kev_sorted = (
            kev_df.sort_values(by=["date_added", "cve_id"], ascending=False)
            if not kev_df.empty
            else pd.DataFrame()
        )

        # Common corporate suffixes to ignore when extracting the primary company match token
        corporate_noise = {
            "the", "inc", "corp", "corporation", "company", "technologies",
            "technology", "systems", "solutions", "group", "holdings", "international",
        }

        def get_entity_token(name: str) -> str:
            for raw_word in name.split():
                cleaned = raw_word.lower().strip(",.&()")
                if len(cleaned) >= 4 and cleaned not in corporate_noise:
                    return cleaned
            return ""

        def evaluate_convergence(name: str) -> tuple[str, str, str]:
            token = get_entity_token(name)
            if not token:
                return "", "None", "None"

            matched_cve_url = ""
            if not kev_sorted.empty:
                vendor_matches = kev_sorted[
                    kev_sorted["vendor_project"].str.lower().str.contains(token, regex=False, na=False)
                ]
                if not vendor_matches.empty:
                    latest_cve = vendor_matches.iloc[0]["cve_id"]
                    matched_cve_url = f"https://nvd.nist.gov/vuln/detail/{latest_cve}"

            # Find highest-ranked matching headline (titles are pre-sorted by source_count DESC)
            stressor_hit = next(
                (t for t in stress_titles if token in t.lower()),
                "None",
            )
            espionage_hit = next(
                (t for t in espionage_titles if token in t.lower()),
                "None",
            )

            return matched_cve_url, stressor_hit, espionage_hit

        convergence_results = company_summary["recipient_name"].apply(evaluate_convergence)
        company_summary["Matched CVE Link"] = [res[0] for res in convergence_results]
        company_summary["Matched Stressor"] = [res[1] for res in convergence_results]
        company_summary["Matched Economic Espionage"] = [res[2] for res in convergence_results]
        company_summary["Indicator Count"] = (
            (company_summary["Matched CVE Link"] != "").astype(int)
            + (company_summary["Matched Stressor"] != "None").astype(int)
            + (company_summary["Matched Economic Espionage"] != "None").astype(int)
        )

        if rank_df is not None and not rank_df.empty and "trend_symbol" in rank_df.columns:
            company_summary = company_summary.merge(
                rank_df[["recipient_name", "trend_symbol"]],
                on="recipient_name",
                how="left",
            )
            company_summary["Trend"] = company_summary["trend_symbol"].fillna("—")
        else:
            company_summary["Trend"] = "—"

        obligations_col = "Obligations ($)" if "Obligations ($)" in company_summary.columns else "total_obligations"
        company_summary = company_summary.sort_values(
            by=["Indicator Count", obligations_col, "recipient_name"],
            ascending=[False, False, True],
        )

        if "Obligations ($)" not in company_summary.columns and "total_obligations" in company_summary.columns:
            company_summary["Obligations ($)"] = company_summary["total_obligations"]

        if "Trend" not in company_summary.columns:
            company_summary["Trend"] = "—"

        desired_cols = [
            "Trend",
            "recipient_name",
            "Indicator Count",
            "Obligations ($)",
            "Matched CVE Link",
            "Matched Stressor",
            "Matched Economic Espionage",
        ]
        available_cols = [c for c in desired_cols if c in company_summary.columns]
        display_targets = company_summary[available_cols].copy()
        
        st.dataframe(
            display_targets,
            width="stretch",
            hide_index=True,
            column_order=[
                "Trend",
                "Indicator Count",
                "recipient_name",
                "Obligations ($M)",
                "Matched CVE Link",
                "Matched Stressor",
                "Matched Economic Espionage",
            ],
            column_config={
                "Trend": st.column_config.TextColumn("Trend"),
                "Indicator Count": st.column_config.NumberColumn("Indicators", format="%d"),
                "recipient_name": st.column_config.TextColumn("Prime Target / Entity"),
                "Obligations ($M)": st.column_config.TextColumn("Obligations"),
                "Matched CVE Link": st.column_config.LinkColumn(
                    "Matched CVE",
                    display_text=r"https://nvd\.nist\.gov/vuln/detail/(CVE-\d+-\d+)",
                ),
                "Matched Stressor": st.column_config.TextColumn("Matched Stressor"),
                "Matched Economic Espionage": st.column_config.TextColumn(
                    "Matched Economic Espionage"
                ),
            },
        )
        company_summary["Obligations ($M)"] = (
            company_summary["total_obligations"] / 1e6
        ).map(lambda x: f"${x:,.1f}M")

        display_targets = company_summary[
            [
                "recipient_name",
                "Obligations ($M)",
                "Matched CVE Link",
                "Matched Stressor",
                "Matched Economic Espionage",
                "targeting_risk_tier",
                "tech_sector",
                "primary_agency",
            ]
        ]
        
        st.caption(
            "Entities are ranked first by total converged indicators (KEV CVE match, workforce stressor, "
            "or economic espionage signal) and second by total federal obligations."
        )

    st.divider()

    # --- Live Insider Threat & Economic Espionage Trigger Feed ---
    st.markdown("#### Workforce Stressors & Economic Espionage Enforcement Telemetry")
    if not f_triggers.empty:

        f_triggers = f_triggers.copy()
        if "source_count" not in f_triggers.columns:
            f_triggers["source_count"] = 1

        f_triggers["source_link"] = (
            f_triggers["article_url"].str.strip()
            + "#"
            + f_triggers["source_domain"].str.strip()
        )
        f_triggers = f_triggers.sort_values(
            by=["source_count", "published_utc"], ascending=[False, False]
        )

        t_left, t_right = st.columns(2)
        with t_left:
            st.markdown("**Organizational & Workforce Stressors (Layoffs / Restructuring)**")
            stress_df = apply_stressor_ranking(
                f_triggers[f_triggers["signal_category"] == "Workforce Stress & Restructuring"]
            )
            display_stress = stress_df[
                ["Trend", "Date First Seen", "tech_sector", "title", "source_count", "source_link"]
            ]
            st.dataframe(
                display_stress,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Trend": st.column_config.TextColumn("Trend", width="small"),
                    "Date First Seen": st.column_config.TextColumn("First Seen", width="medium"),
                    "tech_sector": st.column_config.TextColumn("Sector", width="medium"),
                    "title": st.column_config.TextColumn("Headline", width="large"),
                    "source_count": st.column_config.NumberColumn("Sources", width="small"),
                    "source_link": st.column_config.LinkColumn("Source", display_text="Open"),
                },
            )
            st.caption(
                "Source: Google News RSS (news.google.com) • "
                "Deduplicated via canonical token-overlap clustering"
            )

        with t_right:
            st.markdown("**Trade Secret & Espionage Enforcement**")
            espionage_df = apply_stressor_ranking(
                f_triggers[f_triggers["signal_category"] == "Trade Secret & Espionage Enforcement"]
            )
            display_espionage = espionage_df[
                ["Trend", "Date First Seen", "tech_sector", "title", "source_count", "source_link"]
            ]
            st.dataframe(
                display_espionage,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Trend": st.column_config.TextColumn("Trend", width="small"),
                    "Date First Seen": st.column_config.TextColumn("First Seen", width="medium"),
                    "tech_sector": st.column_config.TextColumn("Sector", width="medium"),
                    "title": st.column_config.TextColumn("Headline", width="large"),
                    "source_count": st.column_config.NumberColumn("Sources", width="small"),
                    "source_link": st.column_config.LinkColumn("Source", display_text="Open"),
                },
            )
            st.caption(
                "Source: Google News RSS (news.google.com) • "
                "Deduplicated via content-token overlap clustering"
            )
    else:
        st.info("No news trigger signals match current filters.")


def main() -> None:
    st.title("OSINT Dashboard — Fusing Information Into Intelligence")

    kev_df = load_table("vulnerabilities", "date_added DESC, cve_id DESC")
    targets_df = load_table("economic_targets", "award_amount DESC")
    triggers_df = load_table("insider_risk_triggers", "source_count DESC, published_utc DESC")
    rank_df = load_table("entity_rank_history", "curr_rank ASC")

    sync_times = []
    for df in (kev_df, targets_df, triggers_df):
        if not df.empty and "last_updated_utc" in df.columns:
            sync_times.append(df["last_updated_utc"].max())

    last_sync = max(sync_times) if sync_times else "Unknown"
    st.markdown(
        f"**Last Automated Multi-Source Sync (UTC):** `{last_sync}` | "
        "**Feeds:** CISA KEV • USAspending.gov • Google News RSS"
    )

    tab_econ, tab_cyber = st.tabs(
        [
            "🎯 Strategic Insider & Economic Risk",
            "🛡️ Cyber & Vulnerability Triage (CISA KEV)",
        ]
    )

    with tab_econ:
        render_economic_risk_tab(targets_df, triggers_df, kev_df, rank_df)

    with tab_cyber:
        render_cyber_tab(kev_df)


if __name__ == "__main__":
    main()