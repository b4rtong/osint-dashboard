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
def load_data() -> pd.DataFrame:
    if not DB_PATH.exists():
        return pd.DataFrame()
    with sqlite3.connect(DB_PATH) as conn:
        query = """
            SELECT
                cve_id,
                vendor_project,
                product,
                vulnerability_name,
                date_added,
                due_date,
                known_ransomware_use,
                short_description,
                required_action,
                triage_priority,
                last_updated_utc
            FROM vulnerabilities
            ORDER BY date_added DESC, cve_id DESC
        """
        return pd.read_sql_query(query, conn)


def main() -> None:
    st.title("OSINT Dashboard — Fusing Information Into Intelligence")
    st.caption(
        "Automated CISA Known Exploited Vulnerabilities (KEV) ingestion, deterministic triage scoring, and executive decision support."
    )

    df = load_data()
    if df.empty:
        st.error("Database not found or empty. Run `python ingest.py` to populate `data/threat_intel.db`.")
        st.stop()

    last_sync = df["last_updated_utc"].max()
    st.markdown(f"**Last Automated Feed Sync (UTC):** `{last_sync}` | **Source:** CISA KEV Catalog")

    # --- Sidebar Analytical Filters ---
    st.sidebar.header("Analytical Triage Filters")

    priorities = sorted(df["triage_priority"].unique().tolist())
    selected_priorities = st.sidebar.multiselect(
        "Triage Priority Tier",
        options=priorities,
        default=priorities,
    )

    ransomware_options = sorted(df["known_ransomware_use"].unique().tolist())
    selected_ransomware = st.sidebar.multiselect(
        "Known Ransomware Campaign Use",
        options=ransomware_options,
        default=ransomware_options,
    )

    vendors = sorted(df["vendor_project"].unique().tolist())
    selected_vendors = st.sidebar.multiselect(
        "Filter by Vendor / Project (Optional)",
        options=vendors,
        default=[],
    )

    keyword = st.sidebar.text_input(
        "Keyword / CVE Search",
        placeholder="e.g., CVE-2026, Ivanti, Cisco, RCE...",
    ).strip()

    # Apply filters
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

    # --- Executive KPI Strip ---
    col1, col2, col3, col4 = st.columns(4)
    critical_count = int((filtered["triage_priority"].str.startswith("CRITICAL")).sum())
    ransomware_count = int((filtered["known_ransomware_use"].str.lower() == "known").sum())
    elevated_count = int((filtered["triage_priority"].str.startswith("ELEVATED")).sum())

    col1.metric("Filtered Records", f"{len(filtered):,}")
    col2.metric("Critical (Active Ransomware 30d)", f"{critical_count:,}")
    col3.metric("Elevated (Newly Added 14d)", f"{elevated_count:,}")
    col4.metric("Total Ransomware-Linked", f"{ransomware_count:,}")

    st.divider()

    # --- Analytical Breakdown Charts ---
    chart_left, chart_right = st.columns(2)

    with chart_left:
        st.subheader("Triage Priority Distribution")
        priority_counts = (
            filtered["triage_priority"]
            .value_counts()
            .rename_axis("Priority Tier")
            .reset_index(name="Count")
        )
        st.bar_chart(priority_counts, x="Priority Tier", y="Count", use_container_width=True)

    with chart_right:
        st.subheader("Top 10 Affected Vendors (Filtered)")
        top_vendors = (
            filtered["vendor_project"]
            .value_counts()
            .head(10)
            .rename_axis("Vendor")
            .reset_index(name="Vulnerabilities")
        )
        st.bar_chart(top_vendors, x="Vendor", y="Vulnerabilities", use_container_width=True)

    st.divider()

    # --- Intelligence Triage Queue ---
    st.subheader("Prioritized Intelligence Queue")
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
    st.dataframe(
        filtered[display_cols],
        use_container_width=True,
        hide_index=True,
    )

    # --- Executive Assessment Drill-Down ---
    if not filtered.empty:
        st.subheader("Vulnerability Assessment & Required Action Drill-Down")
        selected_cve = st.selectbox(
            "Select a CVE to inspect analytical summary and remediation guidance:",
            options=filtered["cve_id"].tolist(),
        )
        record = filtered[filtered["cve_id"] == selected_cve].iloc[0]

        with st.container(border=True):
            st.markdown(f"### {record['cve_id']} — {record['vulnerability_name']}")
            meta1, meta2, meta3, meta4 = st.columns(4)
            meta1.markdown(f"**Vendor:** {record['vendor_project']}")
            meta2.markdown(f"**Product:** {record['product']}")
            meta3.markdown(f"**Triage Tier:** {record['triage_priority']}")
            meta4.markdown(f"**Remediation Due:** {record['due_date']}")

            st.markdown(f"**Analytical Summary:** {record['short_description']}")
            st.info(f"**Required Action:** {record['required_action']}")


if __name__ == "__main__":
    main()